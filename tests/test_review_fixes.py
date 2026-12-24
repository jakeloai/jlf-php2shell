from __future__ import annotations

import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from jlf_php2shell.chains.base import ChainContext
from jlf_php2shell.chains.modphp_oom import ModPhpOomChain, ModPhpOomShell, _OomHttpTransport
from jlf_php2shell.http_client import HttpClient


def _ctx(allow_private: bool = True) -> ChainContext:
    c = HttpClient(timeout=5.0, allow_private=allow_private, budget={"count": 0}, max_requests=200)
    return ChainContext(client=c, timeout=5.0, deadline_s=30.0, max_requests=200, run_id="t022")


class TestReviewFixes022(unittest.TestCase):
    def test_query_string_preserved_and_merged(self) -> None:
        c = HttpClient(timeout=5.0, allow_private=True, budget={"count": 0}, max_requests=10)
        ctx = ChainContext(client=c, timeout=5.0, deadline_s=10.0, max_requests=10, run_id="q")
        try:
            tr = _OomHttpTransport(c, ctx, "http://127.0.0.1:9/index.php?route=upload&x=1")
            self.assertEqual(tr.chain_path(), "/index.php?route=upload&x=1")
            self.assertEqual(tr.chain_path("?q000=v"), "/index.php?route=upload&x=1&q000=v")
            tr2 = _OomHttpTransport(c, ctx, "http://127.0.0.1:9/index.php")
            self.assertEqual(tr2.chain_path(), "/index.php")
            self.assertEqual(tr2.chain_path("?a=1"), "/index.php?a=1")
        finally:
            c.close()

    def test_preflight_404_sends_zero_oom_posts(self) -> None:
        counts = {"GET": 0, "POST": 0}

        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                counts["GET"] += 1
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                counts["POST"] += 1
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a) -> None:
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            r = ModPhpOomChain().execute(url=f"http://127.0.0.1:{port}/index.php", context=_ctx(), workers=1, proof_mode="oob")
            self.assertFalse(r.rce_confirmed)
            self.assertEqual(r.status, "PREREQ_NOT_MET")
            self.assertIn("HTTP 404", r.details)
            self.assertIn("zero OOM payloads were sent", r.details)
            self.assertEqual(counts["POST"], 0)
            self.assertEqual(counts["GET"], 1)
            self.assertEqual(r.attempts, 0)
            self.assertTrue(r.diagnostics.get("preflight_aborted"))
            self.assertFalse(r.diagnostics.get("oom_sent"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_oob_port_fixed_bind_and_busy_port_clean_error(self) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        sh1 = ModPhpOomShell("http://127.0.0.1:1/index.php", context=_ctx(), proof_mode="oob",
                             oob_bind="127.0.0.1", oob_port=port, callback_url="http://127.0.0.1/cb")
        try:
            self.assertEqual(sh1.oob_server.port, port)
            self.assertEqual(sh1.oob_url_base, f"http://127.0.0.1:{port}/cb")
            with self.assertRaises(ValueError) as cm:
                ModPhpOomShell("http://127.0.0.1:1/index.php", context=_ctx(), proof_mode="oob",
                               oob_bind="127.0.0.1", oob_port=port)
            self.assertIn("could not bind", str(cm.exception))
        finally:
            sh1.close()

    def test_blind_never_marks_rce_confirmed_and_resists_jitter(self) -> None:
        sh = ModPhpOomShell("http://127.0.0.1:1/index.php", context=_ctx(), proof_mode="blind", sleep_s=4.0)
        try:
            sh.opened = True
            sh.cands = [0x1000]
            sh.lib = 0x70000000
            sh.zif = 0x123456

            def fake_fire_clean(s_addr, cmd_bytes):
                return 0.20 if cmd_bytes == b"true" else 4.15

            sh._fire = fake_fire_clean  # type: ignore[assignment]
            r = sh.run("id")
            self.assertEqual(r["status"], "LIKELY_EXECUTED")
            self.assertFalse(r["rce_confirmed"])
            self.assertTrue(r["timing_verified"])

            # Jittery spikes: only 2/5 sleep trials slow, median NOT shifted -> must NOT report LIKELY_EXECUTED
            seq = iter([0.2, 0.21, 0.19] + [4.2, 0.25, 4.3, 0.2, 0.22] * 4)

            def fake_fire_jitter(s_addr, cmd_bytes):
                return 0.2 if cmd_bytes == b"true" else next(seq)

            sh._fire = fake_fire_jitter  # type: ignore[assignment]
            sh._leak_loop = lambda max_tries=2: False  # type: ignore[assignment]
            r2 = sh.run("id")
            self.assertFalse(r2["rce_confirmed"])
            self.assertNotEqual(r2["status"], "LIKELY_EXECUTED")
        finally:
            sh.close()


if __name__ == "__main__":
    unittest.main()
