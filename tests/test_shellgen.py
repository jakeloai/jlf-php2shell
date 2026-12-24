from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from jlf_php2shell.shellgen import generate_shell


class TestShellGen(unittest.TestCase):
    def test_validation_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "p.php"
            with self.assertRaises(ValueError):
                generate_shell(out, password="short")
            with self.assertRaises(ValueError):
                generate_shell(out, password="longenoughpass", allow_commands=["id; cat /etc/passwd"])
            info = generate_shell(out, password="my-secret-pass-123", ttl_hours=2,
                                  allow_commands=["id", "uname -a"])
            self.assertTrue(out.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            raw = out.read_text()
            self.assertNotIn("my-secret-pass-123", raw)
            self.assertFalse(info["plaintext_password_stored"])
            self.assertFalse(info["uploaded_by_tool"])


if __name__ == "__main__":
    unittest.main()
