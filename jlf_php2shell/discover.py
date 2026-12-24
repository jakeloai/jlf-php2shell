"""Bounded attack-surface discovery (non-destructive in scan; active verification in chains).

Finds:
  - live PHP / application endpoints (filtering soft-404 pages)
  - endpoints where multipart upload_progress probes are accepted
  - ranked LFI parameter templates from REAL HTML links/forms (via HTMLParser) + common params
"""
from __future__ import annotations

import uuid
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urljoin, urlsplit

from .chains.session_lfi import build_multipart
from .targets import url_origin

# Compact high-signal PHP paths (deliberately not a 10k brute-force wordlist).
COMMON_PHP_PATHS = [
    "/index.php", "/login.php", "/admin/login.php", "/admin/index.php", "/admin/",
    "/upload.php", "/api/index.php", "/api/upload.php", "/user/login.php", "/register.php",
    "/wp-login.php", "/wp-admin/admin-ajax.php", "/xmlrpc.php", "/view.php", "/view.php?page=home",
    "/file.php", "/download.php", "/include.php", "/main.php", "/home.php", "/app.php",
    "/info.php", "/phpinfo.php", "/dashboard.php", "/panel.php", "/user.php", "/api/",
]

PRIORITY_LFI_PARAMS = ["page", "file", "path", "view", "include", "template", "doc", "content", "lang"]
PARAM_PRIORITY_SET = {
    "page": 10, "file": 10, "path": 9, "view": 8, "include": 8, "template": 8,
    "doc": 7, "content": 6, "layout": 6, "template_path": 8, "url": 4, "cat": 3,
    "lang": 5, "module": 5, "action": 4, "p": 4, "id": 2,
}


class _SurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[str, list[str]]] = []
        self._cur_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a" and a.get("href"):
            self.links.append(a["href"])
        elif t == "form":
            self._cur_form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif t == "input" and self._cur_form is not None and a.get("name"):
            self._cur_form["inputs"].append(a["name"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur_form is not None:
            f = self._cur_form
            if f["method"] != "post":  # GET forms map cleanly to URL query LFI templates
                self.forms.append((f["action"], f["inputs"]))
            self._cur_form = None


def _set_query_param(base_url: str, param: str, value_template: str) -> str:
    sp = urlsplit(base_url)
    pairs = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True) if k != param]
    qs_other = "&".join(f"{quote_plus(k)}={quote_plus(v)}" for k, v in pairs)
    tail = f"{quote_plus(param)}={value_template}"
    q = f"{qs_other}&{tail}" if qs_other else tail
    return f"{sp.scheme}://{sp.netloc}{sp.path or '/'}?{q}"


def _templates_from_html(base_url: str, html: str, origin: str) -> tuple[list[str], list[str]]:
    """Extract ranked LFI templates from real links and GET forms on the same origin."""
    parser = _SurfaceParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    templates: list[tuple[int, str]] = []
    script_urls: list[str] = []

    def add_tpl(tpl: str, score: int) -> None:
        templates.append((score, tpl))

    for raw_link in parser.links[:300]:
        abs_u = urljoin(base_url, raw_link.replace("&amp;", "&"))
        sp = urlsplit(abs_u)
        if f"{sp.scheme}://{sp.netloc}" != origin or sp.scheme not in ("http", "https"):
            continue
        clean = f"{sp.scheme}://{sp.netloc}{sp.path or '/'}"
        if sp.path.endswith(".php") and clean not in script_urls:
            script_urls.append(clean)
        if sp.query:
            for k, v in parse_qsl(sp.query, keep_blank_values=True):
                score = PARAM_PRIORITY_SET.get(k.lower(), 3)
                if ".php" in v or "/" in v or "\\" in v:
                    score += 4
                if score >= 4:
                    add_tpl(_set_query_param(abs_u, k, "{path}"), score)

    for action, inputs in parser.forms[:80]:
        abs_u = urljoin(base_url, action or base_url)
        sp = urlsplit(abs_u)
        if f"{sp.scheme}://{sp.netloc}" != origin:
            continue
        clean = f"{sp.scheme}://{sp.netloc}{sp.path or '/'}"
        if sp.path.endswith(".php") and clean not in script_urls:
            script_urls.append(clean)
        for name in inputs:
            score = PARAM_PRIORITY_SET.get(name.lower(), 3)
            if score >= 4:
                add_tpl(_set_query_param(abs_u, name, "{path}"), score)

    # Deduplicate keeping highest score then first-seen order
    best: dict[str, tuple[int, int]] = {}
    for idx, (sc, tpl) in enumerate(templates):
        if tpl not in best or sc > best[tpl][0]:
            best[tpl] = (sc, idx)
    ordered = sorted(best.items(), key=lambda kv: (-kv[1][0], kv[1][1]))
    return [tpl for tpl, _ in ordered], script_urls


def _is_soft_404(status: int, body: bytes, nf_status: int, nf_len: int) -> bool:
    if status == 404:
        return True
    if nf_status == 404 or nf_status == 0:
        # Baseline 404 behaves normally; still check if status 200 body contains explicit 404 title
        return False
    if status == nf_status and nf_len > 0:
        if abs(len(body) - nf_len) <= max(64, int(nf_len * 0.06)):
            return True
    return False


def discover_attack_surface(client, base_url: str, *,
                            max_endpoints: int = 30,
                            max_post_probes: int = 8) -> dict[str, Any]:
    origin = url_origin(base_url)
    sp = urlsplit(base_url)
    input_path = sp.path or "/"
    # If input path has query string, include clean path without query in candidates
    path_only = origin + input_path

    # 1. Soft-404 baseline (random non-existent path)
    nf_status, nf_len = 0, 0
    try:
        r_nf = client.request("GET", f"{origin}/jlf-not-found-{uuid.uuid4().hex[:10]}")
        nf_status, nf_len = r_nf.status, len(r_nf.body)
    except Exception:
        pass

    # 2. Gather candidate paths
    cand_paths: list[str] = [input_path, "/"]
    html_pages: list[tuple[str, str]] = []

    # Initial GETs on input URL and root for HTML link/form extraction
    for u in dict.fromkeys([base_url, origin + "/"]):
        try:
            r = client.request("GET", u)
        except Exception:
            continue
        if r.body and ("text/html" in r.header("content-type").lower() or b"<html" in r.body[:2048].lower() or b"href=" in r.body[:8192]):
            html_pages.append((u, r.text[:524288]))

    crawled_links: list[str] = []
    for u, html in html_pages:
        p = _SurfaceParser()
        try:
            p.feed(html)
        except Exception:
            pass
        for l in p.links[:200]:
            abs_u = urljoin(u, l.replace("&amp;", "&"))
            lsp = urlsplit(abs_u)
            if f"{lsp.scheme}://{lsp.netloc}" == origin:
                rel = lsp.path or "/"
                if rel not in crawled_links:
                    crawled_links.append(rel)

    robots_paths: list[str] = []
    try:
        rr = client.request("GET", origin + "/robots.txt")
        if rr.status == 200 and rr.text:
            for ln in rr.text.splitlines()[:200]:
                s = ln.strip()
                if s.lower().startswith(("allow:", "disallow:")):
                    val = s.split(":", 1)[1].strip().split()[0] if len(s.split(":", 1)) > 1 and s.split(":", 1)[1].strip() else ""
                    if val.startswith("/") and not val.startswith("/:") and ("*" not in val) and val != "/":
                        if val.endswith(".php") or "admin" in val.lower() or "login" in val.lower() or "upload" in val.lower():
                            if val not in robots_paths:
                                robots_paths.append(val)
    except Exception:
        pass

    # Ordered candidate paths: explicit input path first, real links, robots, built-ins
    ordered_paths: list[str] = []
    for p in ([input_path] + [p for p in crawled_links if p.endswith(".php")] + robots_paths
              + [p for p in crawled_links] + COMMON_PHP_PATHS):
        if not p:
            continue
        path_only_p = p.split("?", 1)[0] if not p.startswith("/") else p
        full_u = urljoin(origin + "/", path_only_p)
        if f"{urlsplit(full_u).scheme}://{urlsplit(full_u).netloc}" != origin:
            continue
        clean = full_u if "?" in full_u and full_u not in ordered_paths else full_u
        if clean not in ordered_paths:
            ordered_paths.append(clean)
        if len(ordered_paths) >= max_endpoints:
            break

    # 3. GET probes on candidate paths (soft-404 filtered)
    found_endpoints: list[dict[str, Any]] = []
    for u in ordered_paths:
        try:
            r = client.request("GET", u)
        except Exception:
            continue
        if r.status == 0 or _is_soft_404(r.status, r.body, nf_status, nf_len):
            continue
        if r.status in (404, 410, 500, 502, 503, 504):
            continue
        set_c = r.header("set-cookie").lower()
        found_endpoints.append({
            "url": r.url or u,
            "status": r.status,
            "php_banner": "php/" in r.header("x-powered-by").lower() or "php" in r.header("server").lower(),
            "session_cookie_on_get": "phpsessid" in set_c,
        })

    # Also if user explicitly supplied a path that returned 404 due to soft-404 filtering? Keep explicit input URL in writers anyway.

    # 4. Small non-code multipart upload_progress probes on promising endpoints (max_post_probes)
    post_targets: list[str] = []
    input_clean = path_only
    post_targets.append(input_clean)
    sorted_eps = sorted(found_endpoints, key=lambda e: (
        0 if e["session_cookie_on_get"] else 1,
        0 if urlsplit(e["url"]).path.endswith(".php") else 1,
        0 if e["status"] == 200 else 1))
    for e in sorted_eps:
        if e["url"] not in post_targets:
            post_targets.append(e["url"])
    post_targets = post_targets[:max_post_probes]

    multipart_results: list[dict[str, Any]] = []
    for u in post_targets:
        b = "JLF" + uuid.uuid4().hex[:10]
        sid = "jlf" + uuid.uuid4().hex[:23]
        body = build_multipart([
            ("PHP_SESSION_UPLOAD_PROGRESS", None, b"jlfscan"),
            ("file", "probe.txt", b"X"),
        ], b)
        try:
            r = client.request("POST", u, body=body, headers={
                "Content-Type": f"multipart/form-data; boundary={b}",
                "Cookie": f"PHPSESSID={sid}",
            })
        except Exception:
            continue
        multipart_results.append({
            "url": u,
            "status": r.status,
            "multipart_accepted": r.status in (200, 201, 202, 302, 303, 401, 403),
            "session_cookie_on_multipart": "phpsessid" in r.header("set-cookie").lower(),
        })

    # 5. Rank LFI candidate templates (from HTML links/forms first, then common params)
    html_templates: list[str] = []
    php_scripts: list[str] = []
    for u, html in html_pages:
        ts, ss = _templates_from_html(u, html, origin)
        for t in ts:
            if t not in html_templates:
                html_templates.append(t)
        for s in ss:
            if s not in php_scripts:
                php_scripts.append(s)

    # Add LFI templates from GET query URLs found in discovered endpoint URLs too
    ranked_templates = list(html_templates)
    script_pool = list(php_scripts)
    for u in input_clean, origin + "/index.php":
        clean = u.split("?", 1)[0]
        if clean.endswith(".php") and clean not in script_pool:
            script_pool.insert(0, clean)

    for script in script_pool[:5]:
        for p in PRIORITY_LFI_PARAMS[:7]:
            tpl = _set_query_param(script, p, "{path}")
            if tpl not in ranked_templates:
                ranked_templates.append(tpl)

    # Writer candidate ordering: endpoints with session cookies on multipart first, then endpoints
    # whose multipart POST returned HTTP 200 (note: scripts without session_start still write session
    # files even without Set-Cookie - verified on PHP 8.2.32), then other found PHP endpoints.
    writer_urls: list[str] = []

    def _add_writer(u: str) -> None:
        if u and u not in writer_urls:
            writer_urls.append(u)

    _add_writer(input_clean)
    for m in multipart_results:
        if m["session_cookie_on_multipart"] and m["multipart_accepted"]:
            _add_writer(m["url"])
    for m in multipart_results:
        if m["status"] == 200 and m["multipart_accepted"]:
            _add_writer(m["url"])
    for e in found_endpoints:
        if e["status"] == 200 and (e["php_banner"] or urlsplit(e["url"]).path.endswith(".php")):
            _add_writer(e["url"])
    writer_urls = writer_urls[:8]

    php_eps = [e for e in found_endpoints if e["php_banner"] or urlsplit(e["url"]).path.endswith(".php")]

    return {
        "endpoints_probed": len(ordered_paths),
        "php_endpoints_found": [e["url"] for e in php_eps][:15],
        "session_endpoints_found": [m["url"] for m in multipart_results if m["session_cookie_on_multipart"]],
        "writer_endpoint_candidates": writer_urls,
        "lfi_candidates": ranked_templates[:30],
        "multipart_probe_summary": [
            {"url": m["url"], "status": m["status"], "session_cookie": m["session_cookie_on_multipart"]}
            for m in multipart_results
        ],
        "soft_404_filter_applied": nf_status != 0,
        "note": ("Safe scan lists candidate LFI templates from real links/forms without exploiting LFI. "
                 "Writer candidates include non-session PHP scripts (upload_progress runs pre-script, even without Set-Cookie). "
                 "Run `confirm` on authorized scope to verify which combinations actually execute."),
    }
