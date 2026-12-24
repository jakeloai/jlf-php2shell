from __future__ import annotations

import base64
import http.client
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from .models import HttpResponse, ResolvedTarget
from .netpolicy import (PolicyError, Scope, normalize_url, resolve_and_check,
                        resolve_redirect)

_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailers", "transfer-encoding", "upgrade"}


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, connect_ip: str, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._connect_ip, self.port), timeout=self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, *, connect_ip: str, timeout: float,
                 context: ssl.SSLContext) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._connect_ip, self.port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _ProxyHTTPConnection(http.client.HTTPConnection):
    def __init__(self, proxy_host: str, proxy_port: int, *, timeout: float) -> None:
        super().__init__(proxy_host, port=proxy_port, timeout=timeout)


class _ProxyHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, proxy_host: str, proxy_port: int, *, target_host: str, target_port: int,
                 timeout: float, context: ssl.SSLContext, proxy_auth: str | None) -> None:
        super().__init__(target_host, port=target_port, timeout=timeout, context=context)
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port
        self._target_host = target_host
        self._target_port = target_port
        self._proxy_auth = proxy_auth

    def connect(self) -> None:
        sock = socket.create_connection((self._proxy_host, self._proxy_port), timeout=self.timeout)
        headers = f"CONNECT {self._target_host}:{self._target_port} HTTP/1.1\r\nHost: {self._target_host}:{self._target_port}\r\n"
        if self._proxy_auth:
            headers += f"Proxy-Authorization: Basic {self._proxy_auth}\r\n"
        headers += "\r\n"
        sock.sendall(headers.encode("latin-1"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 65536:
                sock.close()
                raise OSError("Proxy CONNECT response header too large")
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if " 200 " not in f" {status_line} ":
            sock.close()
            raise OSError(f"Proxy CONNECT refused: {status_line}")
        self.sock = self._context.wrap_socket(sock, server_hostname=self._target_host)


class HttpClient:
    """One HTTP transport used by scanning AND exploitation.

    Supports pinned DNS IPs, proxy on every request (including chains), TLS verify
    by default, chunked responses via http.client, redirect policy, and request
    budget accounting via an optional shared counter.
    """

    def __init__(self, *, timeout: float = 10.0, insecure: bool = False,
                 proxy: str | None = None, scope: Scope | None = None,
                 allow_private: bool = False, redirect_mode: str = "off",
                 max_redirects: int = 3, user_agent: str = "",
                 extra_headers: dict[str, str] | None = None,
                 delay: float = 0.0, max_response_bytes: int = 2_097_152,
                 budget: dict[str, int] | None = None, max_requests: int | None = None) -> None:
        self.timeout = timeout
        self.insecure = insecure
        self.scope = scope
        self.allow_private = allow_private
        self.redirect_mode = redirect_mode
        self.max_redirects = max(0, max_redirects) if redirect_mode != "off" else 0
        self.user_agent = user_agent or "Mozilla/5.0 (compatible; jlf-php2shell/0.1; authorized-assessment)"
        self.extra_headers = dict(extra_headers or {})
        self.delay = max(0.0, delay)
        self.max_response_bytes = max_response_bytes
        self.budget = budget
        self.max_requests = max_requests
        self._lock = threading.Lock()
        self._last_request_ts = 0.0
        self.requests_sent = 0
        self.max_body_bytes_sent = 0

        self._proxy_host: str | None = None
        self._proxy_port: int | None = None
        self._proxy_auth: str | None = None
        if proxy:
            pu = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
            if pu.scheme not in ("http", "https"):
                raise ValueError("Only http(s) proxies are supported")
            self._proxy_host = pu.hostname or "127.0.0.1"
            self._proxy_port = pu.port or 8080
            if pu.username is not None:
                cred = f"{pu.username}:{pu.password or ''}".encode()
                self._proxy_auth = base64.b64encode(cred).decode()

        self._tls_ctx = (ssl._create_unverified_context() if insecure
                         else ssl.create_default_context())

    def close(self) -> None:
        return None

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _throttle_and_budget(self) -> None:
        with self._lock:
            if self.budget is not None and self.max_requests is not None:
                if self.budget["count"] >= self.max_requests:
                    raise PolicyError(f"Request budget exhausted ({self.max_requests} requests)")
                self.budget["count"] += 1
            if self.delay > 0:
                now = time.monotonic()
                wait = self.delay - (now - self._last_request_ts)
                if wait > 0:
                    time.sleep(wait)
            self._last_request_ts = time.monotonic()

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None,
                body: bytes | None = None, max_bytes: int | None = None,
                timeout: float | None = None) -> HttpResponse:
        current = normalize_url(url)
        method_u = method.upper()
        for redirect_hop in range(self.max_redirects + 1):
            rt = resolve_and_check(current, scope=self.scope, allow_private=self.allow_private)
            resp = self._single(method_u, rt, headers=headers or {}, body=body,
                                max_bytes=max_bytes or self.max_response_bytes,
                                timeout=timeout or self.timeout)
            if (resp.status in (301, 302, 303, 307, 308) and resp.header("location")
                    and redirect_hop < self.max_redirects):
                nxt = resolve_redirect(
                    rt.url, resp.header("location"), redirect_mode=self.redirect_mode,
                    scope=self.scope, allow_private=self.allow_private)
                if nxt is None:
                    return resp
                current = nxt.url
                if resp.status == 303 or (resp.status in (301, 302) and method_u == "POST"):
                    method_u = "GET"
                    body = None
                continue
            return resp
        return resp  # pragma: no cover

    def _single(self, method: str, rt: ResolvedTarget, *, headers: dict[str, str],
                body: bytes | None, max_bytes: int, timeout: float) -> HttpResponse:
        self._throttle_and_budget()
        hdrs = {"Host": (f"[{rt.host}]" if ":" in rt.host else rt.host) +
                         (f":{rt.port}" if rt.port != (443 if rt.tls else 80) else ""),
                "User-Agent": self.user_agent, "Accept": "*/*",
                "Accept-Encoding": "identity", "Connection": "close"}
        for k, v in self.extra_headers.items():
            hdrs[k] = v
        for k, v in headers.items():
            hdrs[k] = v
        if body is not None:
            hdrs["Content-Length"] = str(len(body))

        req_target = rt.request_target
        conn: http.client.HTTPConnection | None = None
        t0 = time.monotonic()
        try:
            if self._proxy_host and self._proxy_port:
                if rt.tls:
                    conn = _ProxyHTTPSConnection(
                        self._proxy_host, self._proxy_port, target_host=rt.host,
                        target_port=rt.port, timeout=timeout, context=self._tls_ctx,
                        proxy_auth=self._proxy_auth)
                    # Request target for tunneled HTTPS is origin-form.
                else:
                    conn = _ProxyHTTPConnection(self._proxy_host, self._proxy_port, timeout=timeout)
                    req_target = rt.url
                    if self._proxy_auth:
                        hdrs["Proxy-Authorization"] = f"Basic {self._proxy_auth}"
            elif rt.tls:
                conn = _PinnedHTTPSConnection(rt.host, rt.port, connect_ip=rt.connect_ip,
                                              timeout=timeout, context=self._tls_ctx)
            else:
                conn = _PinnedHTTPConnection(rt.host, rt.port, connect_ip=rt.connect_ip,
                                             timeout=timeout)

            conn.request(method, req_target, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw_body = resp.read(max_bytes + 1)
            truncated = len(raw_body) > max_bytes
            if truncated:
                raw_body = raw_body[:max_bytes]
            out_headers: dict[str, str] = {}
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in out_headers:
                    out_headers[kl] += ", " + v
                else:
                    out_headers[kl] = v
            if truncated:
                out_headers["x-jlf-body-truncated"] = "1"
            elapsed = (time.monotonic() - t0) * 1000.0
            with self._lock:
                self.requests_sent += 1
                self.max_body_bytes_sent = max(self.max_body_bytes_sent, len(body or b""))
            return HttpResponse(status=resp.status, headers=out_headers, body=raw_body,
                                elapsed_ms=round(elapsed, 1), url=rt.url)
        except (socket.error, ssl.SSLError, OSError, http.client.HTTPException) as exc:
            elapsed = (time.monotonic() - t0) * 1000.0
            with self._lock:
                self.requests_sent += 1
            return HttpResponse(status=0, headers={}, body=b"", elapsed_ms=round(elapsed, 1),
                                url=rt.url, error=f"{type(exc).__name__}: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
