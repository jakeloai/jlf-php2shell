from __future__ import annotations

import unittest
from unittest import mock

from jlf_php2shell import scan as scan_mod
from jlf_php2shell.models import HttpResponse
from jlf_php2shell.netpolicy import Scope


class FakeClient:
    def __init__(self, *, xpb: str = "", server: str = "nginx", issue_cookie: bool = True,
                 echo_sid: bool = False, get_status: int = 200) -> None:
        self.xpb = xpb
        self.server = server
        self.issue_cookie = issue_cookie
        self.echo_sid = echo_sid
        self.get_status = get_status
        self.bodies: list[bytes] = []
        self.requests_sent = 0
        self.max_body_bytes_sent = 0
        self.budget = None
        self.max_requests = None

    def request(self, method: str, url: str, headers=None, body=None, **kw):
        self.requests_sent += 1
        if body:
            self.bodies.append(body)
            self.max_body_bytes_sent = max(self.max_body_bytes_sent, len(body))
        hdrs = {"server": self.server}
        if self.xpb:
            hdrs["x-powered-by"] = self.xpb
        if method == "POST" and self.issue_cookie:
            sc = "PHPSESSID=" + "s" * 26 + "; path=/"
            if self.echo_sid and body:
                import re
                m = re.search(rb'name="PHPSESSID"\r\n\r\n([^\r\n]+)\r\n', body)
                if m:
                    sc = f"PHPSESSID={m.group(1).decode()}; path=/"
            hdrs["set-cookie"] = sc
        return HttpResponse(status=self.get_status if method == "GET" else 200,
                            headers=hdrs, body=b"OK page", url=url)

    def close(self):
        pass


class TestScanVerdicts(unittest.TestCase):
    def _run(self, fake: FakeClient, **kw):
        with mock.patch.object(scan_mod, "_build_client", return_value=fake):
            return scan_mod.scan_target("http://127.0.0.1:8080/index.php", allow_private=True, **kw)

    def test_hidden_version_with_upload_progress_only_is_unknown_not_false_positive(self) -> None:
        r = self._run(FakeClient(xpb="", issue_cookie=True, echo_sid=False))
        self.assertEqual(r["cve_verdict"], "UNKNOWN")
        self.assertTrue(r["primitives"]["upload_progress_reachable"])

    def test_hidden_version_with_session_fixation_is_likely(self) -> None:
        r = self._run(FakeClient(xpb="", issue_cookie=True, echo_sid=True))
        self.assertEqual(r["cve_verdict"], "LIKELY_VULNERABLE")

    def test_unpatched_version_plus_primitive_vulnerable_high(self) -> None:
        r = self._run(FakeClient(xpb="PHP/8.2.34", issue_cookie=True))
        self.assertEqual(r["cve_verdict"], "VULNERABLE")
        self.assertEqual(r["confidence"], "HIGH")

    def test_patched_version_stays_patched_even_with_upload_progress_on(self) -> None:
        r = self._run(FakeClient(xpb="PHP/8.2.35", issue_cookie=True))
        self.assertEqual(r["cve_verdict"], "PATCHED")
        self.assertFalse(r["active_oom"]["tested"])

    def test_pre_54_not_applicable_and_debian_backport_caveat(self) -> None:
        self.assertEqual(self._run(FakeClient(xpb="PHP/5.3.29"))["cve_verdict"], "NOT_APPLICABLE")
        r = self._run(FakeClient(xpb="PHP/8.2.32", server="Apache/2.4 (Debian)"))
        self.assertEqual(r["cve_verdict"], "VULNERABLE")
        self.assertTrue(any("backport" in c.lower() for c in r["caveats"]))

    def test_safe_scan_sends_zero_php_code_and_small_bodies(self) -> None:
        f = FakeClient(xpb="PHP/8.2.34")
        r = self._run(f, session_marker_check=True)
        self.assertFalse(r["active_oom"]["tested"])
        self.assertLess(f.max_body_bytes_sent, 4096)
        for b in f.bodies:
            self.assertNotIn(b"<?php", b)
            self.assertNotIn(b"system(", b)

    def test_active_oom_opt_in_runs_directly_with_zero_prompts(self) -> None:
        fake = FakeClient(xpb="PHP/8.2.34")
        with mock.patch.object(scan_mod, "_build_client", return_value=fake):
            r = scan_mod.scan_target("http://127.0.0.1:8080/", allow_private=True, active_oom=True)
        self.assertTrue(r["active_oom"]["tested"])
        self.assertGreater(fake.requests_sent, 3)


if __name__ == "__main__":
    unittest.main()
