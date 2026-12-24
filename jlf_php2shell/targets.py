from __future__ import annotations

from urllib.parse import urlsplit

from .http_client import HttpClient


def input_candidates(raw: str) -> list[str]:
    """Turn IP, IP:port, host, host:port/path, or full URL into ordered candidate URLs.

    Explicit http:// or https:// inputs are respected as-is (single candidate).
    Bare inputs default to HTTP first (HTTPS first for 443/8443/9443), with automatic
    fallback to the other scheme if the first does not answer HTTP.
    """
    s = (raw or "").strip()
    if not s:
        return []
    if s.startswith("http://") or s.startswith("https://"):
        return [s]

    rest = s
    suffix = ""
    if "/" in s:
        hostpart, pathpart = s.split("/", 1)
        rest, suffix = hostpart, "/" + pathpart
    # Format IPv6 literals with brackets if not already bracketed
    if rest.count(":") >= 2 and not rest.startswith("["):
        # Check if trailing :port is intended (unbracketed IPv6 with port is ambiguous;
        # only treat pure hex-colon string without port as address)
        rest = f"[{rest}]"
    elif rest.startswith("[") and "]" not in rest:
        rest = f"[{rest}]"

    https_first = False
    if rest.startswith("[") and "]" in rest:
        after = rest.split("]", 1)[1]
        if after.startswith(":") and after[1:].isdigit():
            https_first = int(after[1:]) in (443, 8443, 9443)
    elif ":" in rest:
        port_str = rest.rsplit(":", 1)[1]
        if port_str.isdigit():
            https_first = int(port_str) in (443, 8443, 9443)

    schemes = ("https", "http") if https_first else ("http", "https")
    return [f"{sch}://{rest}{suffix}" for sch in schemes]


def select_working_url(client: HttpClient, raw_input: str) -> tuple[str, bool]:
    """Probe candidate URLs in order; return (working_url, used_fallback).

    A candidate is considered working if it returns ANY HTTP status (>0), meaning
    the host speaks HTTP(S) on that scheme/port. Redirects to HTTPS are also honored:
    if HTTP returns a 3xx Location to https:// and direct HTTPS answers, HTTPS wins.
    """
    cands = input_candidates(raw_input)
    if not cands:
        raise ValueError("Empty target input")
    if len(cands) == 1:
        return cands[0], False

    first_resp = None
    for idx, cand in enumerate(cands):
        try:
            r = client.request("GET", cand)
        except Exception:
            continue
        if r.status == 0:
            continue
        if first_resp is None:
            first_resp = (cand, r)
        # If HTTP redirected to an HTTPS URL on the same host, prefer trying HTTPS directly.
        if cand.startswith("http://") and r.status in (301, 302, 307, 308):
            loc = r.header("location")
            if loc.startswith("https://"):
                alt_https = cands[1] if cands[1].startswith("https://") else loc
                try:
                    r2 = client.request("GET", alt_https)
                    if r2.status > 0:
                        return (r2.url or alt_https), True
                except Exception:
                    pass
        return (r.url or cand), idx > 0

    return cands[0], False


def url_origin(u: str) -> str:
    sp = urlsplit(u)
    return f"{sp.scheme}://{sp.netloc}"
