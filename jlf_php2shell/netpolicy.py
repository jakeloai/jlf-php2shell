from __future__ import annotations

import ipaddress
import json
import socket
from pathlib import Path
from urllib.parse import urlsplit, urljoin

from .models import ResolvedTarget

METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
METADATA_HOSTNAMES = {"metadata.google.internal", "metadata"}


class PolicyError(Exception):
    """Raised when a target or redirect violates scope or network policy."""


def normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def is_private_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def is_metadata_ip(ip_str: str) -> bool:
    return ipaddress.ip_address(ip_str) in METADATA_IPS


class Scope:
    """Hard target allowlist of exact hosts, *.domain wildcards, and CIDR ranges."""

    def __init__(self, rules: list[str] | tuple[str, ...], *, allow_private: bool = False,
                 note: str = "") -> None:
        self.rules = tuple(str(r).strip() for r in rules if str(r).strip())
        self.allow_private = bool(allow_private)
        self.note = note
        if not self.rules:
            raise ValueError("Scope must contain at least one allow rule")

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        p = Path(path)
        raw = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".json" or raw.lstrip().startswith(("{", "[")):
            data = json.loads(raw)
            if isinstance(data, list):
                return cls([str(x) for x in data])
            return cls([str(x) for x in data.get("allow", [])],
                       allow_private=bool(data.get("allow_private", False)),
                       note=str(data.get("note", "")))
        lines = [ln.strip() for ln in raw.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        return cls(lines)

    def _rule_matches(self, host: str, ips: list[str] | None) -> bool:
        h = normalize_host(host)
        for rule in self.rules:
            r = normalize_host(rule)
            if "/" in r:
                try:
                    net = ipaddress.ip_network(r, strict=False)
                except ValueError:
                    continue
                candidates = list(ips or [])
                try:
                    candidates.append(str(ipaddress.ip_address(h)))
                except ValueError:
                    pass
                if any(ipaddress.ip_address(ip) in net for ip in candidates):
                    return True
            elif r.startswith("*."):
                suffix = r[1:]
                if h.endswith(suffix) and h != suffix.lstrip("."):
                    return True
            elif h == r:
                return True
        return False

    def allows(self, host: str, ips: list[str] | None = None) -> bool:
        return self._rule_matches(host, ips)


def normalize_url(url: str, default_scheme: str | None = None) -> str:
    u = (url or "").strip()
    if not u:
        raise PolicyError("Empty target URL")
    if "://" not in u:
        if default_scheme is None:
            # Smart scheme default for bare inputs: HTTP first (HTTPS first for 443/8443/9443).
            # Full automatic HTTP/HTTPS probing is done by targets.select_working_url().
            from .targets import input_candidates
            cands = input_candidates(u)
            u = cands[0] if cands else f"http://{u}"
        else:
            u = f"{default_scheme}://{u}"
    parts = urlsplit(u)
    if parts.scheme not in ("http", "https"):
        raise PolicyError(f"Unsupported URL scheme in {url!r}; only http/https allowed")
    if not parts.hostname:
        raise PolicyError(f"URL has no hostname: {url!r}")
    return u


def resolve_and_check(url: str, *, scope: Scope | None = None,
                      allow_private: bool = False) -> ResolvedTarget:
    u = normalize_url(url)
    parts = urlsplit(u)
    if parts.username or parts.password or "@" in parts.netloc:
        raise PolicyError("Credentials embedded in URLs are refused; pass an Authorization header explicitly instead")
    host = parts.hostname or ""
    hnorm = normalize_host(host)
    scheme = parts.scheme
    port = parts.port or (443 if scheme == "https" else 80)

    if hnorm in METADATA_HOSTNAMES:
        raise PolicyError(f"Cloud metadata hostname is always blocked: {host}")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PolicyError(f"DNS resolution failed for {host}: {exc}") from exc

    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise PolicyError(f"No IP addresses resolved for {host}")

    for ip in ips:
        if is_metadata_ip(ip):
            raise PolicyError(f"Target {host} resolves to blocked cloud metadata IP {ip}")

    effective_allow_private = allow_private or (scope.allow_private if scope else False)
    if not effective_allow_private:
        non_private = [ip for ip in ips if not is_private_ip(ip)]
        if not non_private:
            raise PolicyError(
                f"{host} resolves only to private/loopback/reserved addresses ({', '.join(ips)}). "
                "Pass --allow-private (or allow_private in scope file) for local/private targets."
            )
        chosen_ip = non_private[0]
    else:
        chosen_ip = ips[0]

    if scope is not None and not scope.allows(host, ips):
        raise PolicyError(f"Target host {host} is outside the configured scope allowlist")

    return ResolvedTarget(
        url=u, scheme=scheme, host=host, port=port,
        path=parts.path or "/", query=parts.query,
        connect_ip=chosen_ip, resolved_ips=ips,
    )


def resolve_redirect(current_url: str, location: str, *,
                     redirect_mode: str = "off", scope: Scope | None = None,
                     allow_private: bool = False) -> ResolvedTarget | None:
    if redirect_mode == "off":
        return None
    nxt = urljoin(current_url, location)
    cur_p, nxt_p = urlsplit(current_url), urlsplit(nxt)
    if cur_p.scheme == "https" and nxt_p.scheme == "http":
        raise PolicyError(f"Refused HTTPS -> HTTP redirect downgrade to {nxt}")
    if redirect_mode == "same-host":
        if normalize_host(nxt_p.hostname or "") != normalize_host(cur_p.hostname or ""):
            raise PolicyError(f"Cross-host redirect refused (mode=same-host): {nxt}")
    elif redirect_mode == "same-origin":
        cur_port = cur_p.port or (443 if cur_p.scheme == "https" else 80)
        nxt_port = nxt_p.port or (443 if nxt_p.scheme == "https" else 80)
        if (normalize_host(nxt_p.hostname or ""), nxt_p.scheme, nxt_port) != (
                normalize_host(cur_p.hostname or ""), cur_p.scheme, cur_port):
            raise PolicyError(f"Cross-origin redirect refused: {nxt}")
    elif redirect_mode == "scope":
        if scope is None:
            raise PolicyError("redirect_mode='scope' requires a configured scope allowlist")
    else:
        raise PolicyError(f"Unknown redirect_mode: {redirect_mode}")
    return resolve_and_check(nxt, scope=scope, allow_private=allow_private)


def redact_url(url: str) -> str:
    try:
        p = urlsplit(url)
        if p.username or p.password:
            hostport = p.netloc.split("@")[-1]
            return f"{p.scheme}://<redacted>@{hostport}{p.path}"
    except Exception:
        pass
    return url
