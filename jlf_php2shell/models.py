from __future__ import annotations

from dataclasses import dataclass, field
import re

FIX_FLOORS: dict[tuple[int, int], tuple[int, int, int]] = {
    (8, 2): (8, 2, 35),
    (8, 3): (8, 3, 36),
    (8, 4): (8, 4, 27),
    (8, 5): (8, 5, 12),
}
VULN_FLOOR = (5, 4, 0)


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: float = 0.0
    url: str = ""
    error: str | None = None
    policy_blocked: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


@dataclass
class ResolvedTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    connect_ip: str
    resolved_ips: list[str]

    @property
    def tls(self) -> bool:
        return self.scheme == "https"

    @property
    def request_target(self) -> str:
        p = self.path or "/"
        return f"{p}?{self.query}" if self.query else p

    @property
    def origin(self) -> str:
        default_port = 443 if self.tls else 80
        suffix = "" if self.port == default_port else f":{self.port}"
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host_fmt}{suffix}"

    def with_path_query(self, path_q: str) -> str:
        if path_q.startswith("http://") or path_q.startswith("https://"):
            return path_q
        if not path_q.startswith("/"):
            path_q = "/" + path_q
        return f"{self.origin}{path_q}"


def parse_version(text: str) -> tuple[int, int, int] | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def version_status(ver: tuple[int, int, int] | None) -> str:
    if ver is None:
        return "unknown"
    if ver < VULN_FLOOR:
        return "not_applicable_pre_5_4"
    floor = FIX_FLOORS.get(ver[:2])
    if floor is None:
        return "eol_unpatched"
    return "vulnerable_range" if ver < floor else "patched"
