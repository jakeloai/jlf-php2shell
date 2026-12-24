#!/usr/bin/env python3
"""Offline regression guard: banner-triage assertions must not assume host PHP is unpatched.

GitHub Actions installs latest PHP 8.2 via shivammathur/setup-php, which is >= 8.2.35
(CVE-patched). The scanner must still classify that real banner as PATCHED, while
live verification scripts pin an unpatched test banner for VULNERABLE banner checks.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from jlf_php2shell.models import parse_version, version_status

REPO = Path(__file__).resolve().parents[1]


class BannerDeterminismTests(unittest.TestCase):
    def test_fix_floor_boundary(self) -> None:
        self.assertEqual(version_status(parse_version("8.2.34")), "vulnerable_range")
        self.assertEqual(version_status(parse_version("8.2.35")), "patched")
        self.assertEqual(version_status(parse_version("8.4.26")), "vulnerable_range")
        self.assertEqual(version_status(parse_version("8.4.27")), "patched")

    def test_verification_scripts_pin_unpatched_banner_for_vulnerable_checks(self) -> None:
        s_lfi = (REPO / "scripts" / "verify_session_lfi.py").read_text(encoding="utf-8")
        self.assertIn("X-Powered-By: PHP/8.2.34", s_lfi)
        self.assertIn('scan_target(lu.url, allow_private=True)', s_lfi)
        self.assertIn('bare_ip_port = f"127.0.0.1:{lu.port}"', s_lfi)

        s_cross = (REPO / "scripts" / "cross_sapi_verify.py").read_text(encoding="utf-8")
        self.assertIn("X-Powered-By: PHP/8.2.34", s_cross)
        self.assertIn("auto_prepend_file", s_cross)
        self.assertIn('name == "A_exploitable"', s_cross)

    def test_scripts_are_pure_ascii(self) -> None:
        for rel in ("scripts/verify_session_lfi.py", "scripts/cross_sapi_verify.py"):
            data = (REPO / rel).read_bytes()
            data.decode("ascii")
            self.assertNotIn(b"\r\n", data)


if __name__ == "__main__":
    unittest.main()
