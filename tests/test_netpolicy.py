from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from jlf_php2shell.netpolicy import (PolicyError, Scope, resolve_and_check,
                                     resolve_redirect)


class TestNetPolicy(unittest.TestCase):
    def test_scope_domain_wildcard_cidr(self) -> None:
        s = Scope(["example.com", "*.corp.example.com", "10.10.0.0/16"])
        self.assertTrue(s.allows("EXAMPLE.com"))
        self.assertTrue(s.allows("a.corp.example.com"))
        self.assertTrue(s.allows("deep.a.corp.example.com"))
        self.assertFalse(s.allows("example.com.evil.org"))
        self.assertFalse(s.allows("corp.example.com"))  # wildcard does not match apex
        self.assertTrue(s.allows("unrelated-host", ["10.10.2.3"]))
        self.assertFalse(s.allows("unrelated-host", ["10.11.2.3"]))

    def test_metadata_always_blocked_and_private_default_refused(self) -> None:
        with self.assertRaises(PolicyError):
            resolve_and_check("http://169.254.169.254/latest/meta-data", allow_private=True)
        with self.assertRaises(PolicyError):
            resolve_and_check("http://127.0.0.1:18080/")
        rt = resolve_and_check("http://127.0.0.1:18080/", allow_private=True)
        self.assertEqual(rt.connect_ip, "127.0.0.1")

    def test_url_credentials_and_redirect_guards(self) -> None:
        with self.assertRaises(PolicyError):
            resolve_and_check("http://user:pass@example.com/", allow_private=True)
        with self.assertRaises(PolicyError):
            resolve_redirect("https://example.com/a", "http://example.com/b", redirect_mode="same-host")
        with self.assertRaises(PolicyError):
            resolve_redirect("http://example.com/a", "https://evil.example.org/b", redirect_mode="same-host")
        self.assertIsNone(resolve_redirect("http://example.com/a", "http://example.com/b", redirect_mode="off"))

    def test_scope_from_json_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jf = Path(td) / "scope.json"
            jf.write_text(json.dumps({"allow": ["a.example.com"], "allow_private": True}))
            s = Scope.from_file(jf)
            self.assertTrue(s.allow_private and s.allows("a.example.com"))
            tf = Path(td) / "scope.txt"
            tf.write_text("# comment\nb.example.com\n")
            s2 = Scope.from_file(tf)
            self.assertTrue(s2.allows("b.example.com"))


if __name__ == "__main__":
    unittest.main()
