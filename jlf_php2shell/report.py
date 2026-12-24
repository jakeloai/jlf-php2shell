from __future__ import annotations

import csv
import datetime as dt
import html
import json
import os
from pathlib import Path
from typing import Any


REMEDIATION_PLAN = [
    "1. Patch PHP: upgrade to the fixed upstream releases (PHP 8.2.35+, 8.3.36+, 8.4.27+, or 8.5.12+; use vendor-patched packages on Debian/Ubuntu/RHEL after confirming the backport changelog), then RESTART all PHP-FPM / Apache workers.",
    "2. Temporary mitigation (not a full patch): set session.upload_progress.enabled = Off in the active php.ini / pool config if the application does not use upload progress bars, and restart PHP workers. (If Chain A LFI session poisoning is reported, also keep session.upload_progress.cleanup = On - the PHP default - and check no legacy pool override sets it Off.)",
    "3. Fix application LFI sinks: never pass user-controlled values directly into include/require/include_once/require_once; map allowed page keys to a fixed allowlist of templates, and disable or restrict remote/local file inclusion where possible.",
    "4. Reduce information leakage: set display_errors = Off in production and keep expose_php = Off where compatible; restrict large multipart POST bodies at the reverse proxy / WAF where uploads are not needed.",
    "5. Re-test after remediation: re-run jlf-php2shell scan and jlf-php2shell confirm against the same endpoints to verify the fix, and confirm no test session files remain (review cleanup section).",
]


def _chmod600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_json_file(path: str | Path, obj: Any) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    _chmod600(p)
    return str(p)


def _rows_from_payload(payload: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    if kind == "scan":
        rows = []
        for r in payload.get("results", []):
            pr = r.get("primitives") or {}
            rows.append({
                "target": r.get("target"),
                "cve_verdict": r.get("cve_verdict"),
                "confidence": r.get("confidence"),
                "version": r.get("version") or "",
                "sapi_hint": r.get("sapi_hint") or "",
                "upload_progress_reachable": pr.get("upload_progress_reachable"),
                "session_fixation_post_body": pr.get("session_fixation_post_body"),
                "active_oom_tested": (r.get("active_oom") or {}).get("tested", False),
                "php_endpoints_found": len((r.get("attack_surface") or {}).get("php_endpoints_found") or []),
                "lfi_candidates_found": len((r.get("attack_surface") or {}).get("lfi_candidates") or []),
                "caveats": " | ".join(r.get("caveats") or []),
                "error": r.get("error") or "",
            })
        return rows
    items = payload.get("results")
    if items is None:
        items = [payload]
    rows = []
    for r in items:
        cl = r.get("cleanup") or {}
        rows.append({
            "run_id": r.get("run_id", payload.get("run_id", "")),
            "target": r.get("target"),
            "chain": r.get("chain"),
            "upload_endpoint": r.get("upload_endpoint") or "",
            "matched_lfi_template": r.get("matched_lfi_template") or "",
            "status": r.get("status"),
            "verdict": r.get("verdict", "RCE_CONFIRMED" if r.get("rce_confirmed") else "NOT_CONFIRMED"),
            "rce_confirmed": r.get("rce_confirmed"),
            "command": r.get("command") or "",
            "proof": (r.get("proof") or "")[:500],
            "cleanup_verified_removed": cl.get("verified_removed"),
            "residual_session_id": cl.get("residual_session_id") or "",
            "attempts": r.get("attempts", 0),
            "requests_made": r.get("requests_made", 0),
            "details": r.get("details", ""),
        })
    return rows


def write_csv_file(path: str | Path, payload: dict[str, Any], kind: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rows = _rows_from_payload(payload, kind)
    fields = list(rows[0].keys()) if rows else ["target"]
    with open(p, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    _chmod600(p)
    return str(p)


def write_html_file(path: str | Path, title: str, payload: dict[str, Any], kind: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rows = _rows_from_payload(payload, kind)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if kind == "scan":
        heads = ["Target", "CVE Verdict", "Confidence", "Version", "PHP Endpoints Found", "LFI Candidates", "Caveats"]
        trs = []
        for r in payload.get("results", []):
            surf = r.get("attack_surface") or {}
            eps = surf.get("php_endpoints_found") or []
            lfi = surf.get("lfi_candidates") or []
            v = str(r.get("cve_verdict"))
            cls = "bad" if v in ("VULNERABLE", "LIKELY_VULNERABLE") else ("ok" if v == "PATCHED" else "warn")
            cand_html = "<br>".join(html.escape(x) for x in lfi[:5])
            trs.append(
                "<tr>"
                f"<td>{html.escape(str(r.get('target')))}</td>"
                f"<td><span class='pill {cls}'>{html.escape(v)}</span></td>"
                f"<td>{html.escape(str(r.get('confidence')))}</td>"
                f"<td>{html.escape(str(r.get('version') or 'hidden'))}</td>"
                f"<td>{len(eps)}<br><small>{html.escape('<br>'.join(eps[:5]))}</small></td>"
                f"<td>{cand_html or '-'}</td>"
                f"<td>{html.escape(' | '.join(r.get('caveats') or []))}</td></tr>")
        table = ("<table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) + "</tr></thead><tbody>"
                 + "".join(trs) + "</tbody></table>")
    else:
        trs = []
        for r in (payload.get("results") or [payload]):
            v = str(r.get("verdict", "RCE_CONFIRMED" if r.get("rce_confirmed") else "NOT_CONFIRMED"))
            cls = "bad" if r.get("rce_confirmed") else "warn"
            cl = r.get("cleanup") or {}
            trs.append(
                "<tr>"
                f"<td>{html.escape(str(r.get('target')))}</td>"
                f"<td>{html.escape(str(r.get('chain', '')))}</td>"
                f"<td><span class='pill {cls}'>{html.escape(v)}</span></td>"
                f"<td><pre>{html.escape(str(r.get('proof') or r.get('details') or ''))}</pre></td>"
                f"<td>{html.escape(str(cl.get('verified_removed')))} - {html.escape(str(cl.get('note', '')))}</td></tr>")
        table = ("<table><thead><tr><th>Target</th><th>Chain</th><th>Verdict</th><th>Proof / Details</th><th>Verified Cleanup</th></tr></thead><tbody>"
                 + "".join(trs) + "</tbody></table>")

    rem_lis = "".join(f"<li>{html.escape(x)}</li>" for x in REMEDIATION_PLAN)
    remediation_block = ("<div class='card'><h2>Remediation &amp; Next Steps (Client Handoff)</h2><ol style='padding-left:20px'>"
                         + rem_lis + "</ol></div>")
    raw_json = html.escape(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
body{{font:14px/1.5 system-ui,-apple-system,sans-serif;background:#f6f8fa;color:#1f2328;margin:0;padding:32px}}
h1{{margin-top:0}}.box{{background:#fff8c5;border:1px solid #d4a72c;padding:12px 16px;border-radius:6px;margin-bottom:20px}}
.card{{background:#fff;border:1px solid #d1d9e0;border-radius:8px;padding:20px;margin-bottom:20px}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;border-bottom:1px solid #d1d9e0;padding:9px;vertical-align:top}}
th{{background:#f0f3f6}}.pill{{padding:2px 8px;border-radius:10px;font-weight:600;font-size:12px}}
.pill.bad{{background:#ffebe9;color:#cf222e}}.pill.ok{{background:#dafbe1;color:#116329}}.pill.warn{{background:#fff8c5;color:#9a6700}}
pre{{white-space:pre-wrap;word-break:break-word;margin:0;font-size:12px}}details pre{{max-height:420px;overflow:auto;background:#0d1117;color:#e6edf3;padding:14px;border-radius:6px}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<div class="box"><b>Authorized Security Assessment Report</b> - generated {html.escape(now)} by jlf-php2shell.
Exploit proofs and residual session identifiers (if any) are sensitive; handle and share only with the client asset owner.</div>
<div class="card">{table}</div>
{remediation_block}
<div class="card"><details><summary><b>Full machine-readable evidence JSON</b></summary><pre>{raw_json}</pre></details></div>
</body></html>"""
    p.write_text(doc, encoding="utf-8")
    _chmod600(p)
    return str(p)


def emit_reports(*, args: Any, payload: dict[str, Any], kind: str, title: str) -> list[str]:
    written: list[str] = []
    if getattr(args, "json_out", None):
        written.append(write_json_file(args.json_out, payload))
    if getattr(args, "csv_out", None):
        written.append(write_csv_file(args.csv_out, payload, kind))
    if getattr(args, "html_out", None):
        written.append(write_html_file(args.html_out, title, payload, kind))
    if written and not getattr(args, "json", False):
        import sys
        for w in written:
            print(f"[report] saved: {w}", file=sys.stderr)
    return written
