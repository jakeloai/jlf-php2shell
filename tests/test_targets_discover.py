from __future__ import annotations

import http.server
import threading
import unittest

from jlf_php2shell.netpolicy import normalize_url
from jlf_php2shell.targets import input_candidates, select_working_url
from jlf_php2shell.http_client import HttpClient
from jlf_php2shell.discover import discover_attack_surface


class _Handler(http.server.BaseHTTPRequestHandler):
    seen_requests: list[tuple[str, str]] = []

    def _serve(self, method: str, body: bytes = b"") -> None:
        _Handler.seen_requests.append((method, self.path))
        path_only = self.path.split("?", 1)[0]
        if path_only == "/":
            data = (b'<html><a href="/pure.php?page=welcome">View</a>'
                    b'<a href="/missing.php">Broken link</a>'
                    b'<form action="/fileview.php" method="get"><input name="file"></form></html>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "PHP/8.2.34")
        elif path_only == "/robots.txt":
            data = b"User-agent: *\nDisallow: /secret-admin/\nAllow: /panel.php\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        elif path_only in ("/pure.php", "/fileview.php", "/panel.php", "/index.php"):
            data = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "PHP/8.2.34")
            self.send_header("Set-Cookie", "PHPSESSID=abcdef123456; path=/")
        else:
            data = b"404 page"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        self._serve("POST", body)

    def log_message(self, *args) -> None:
        pass


class TestTargetsAndDiscovery(unittest.TestCase):
    def test_ip_port_and_bare_formats(self) -> None:
        self.assertEqual(normalize_url("192.168.1.10:8080"), "http://192.168.1.10:8080")
        self.assertEqual(normalize_url("example.com:8443/admin"), "https://example.com:8443/admin")
        self.assertEqual(normalize_url("10.0.0.5"), "http://10.0.0.5")
        self.assertEqual(normalize_url("https://example.com/x?a=1"), "https://example.com/x?a=1")
        self.assertEqual(input_candidates("1.2.3.4:8080"), ["http://1.2.3.4:8080", "https://1.2.3.4:8080"])
        self.assertEqual(input_candidates("1.2.3.4:443"), ["https://1.2.3.4:443", "http://1.2.3.4:443"])

    def test_discovery_extracts_real_templates_and_skips_lfi_payloads(self) -> None:
        _Handler.seen_requests = []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with HttpClient(timeout=5.0, allow_private=True) as client:
                work, fb = select_working_url(client, f"127.0.0.1:{srv.server_address[1]}")
                self.assertEqual(work, base)
                surf = discover_attack_surface(client, base, max_endpoints=20, max_post_probes=5)
        finally:
            srv.shutdown()
            srv.server_close()

        tpls = surf["lfi_candidates"]
        self.assertIn(f"{base}/pure.php?page={{path}}", tpls)
        self.assertIn(f"{base}/fileview.php?file={{path}}", tpls)
        self.assertTrue(any("panel.php" in e for e in surf["php_endpoints_found"]))
        # Safe discovery NEVER probes LFI with /etc/passwd or sess_ payloads
        for method, path in _Handler.seen_requests:
            if method == "GET":
                self.assertNotIn("/etc/passwd", path)
                self.assertNotIn("sess_", path)
        # Soft/nonexistent paths like /missing.php excluded from found endpoints
        self.assertFalse(any("/missing.php" in u for u in surf["php_endpoints_found"]))


if __name__ == "__main__":
    unittest.main()
