from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from unittest import mock

from jlf_php2shell import consent
from jlf_php2shell.chains.base import ChainContext
from jlf_php2shell.http_client import HttpClient


class TestStartupConsent(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.env_patch = mock.patch.dict(os.environ, {"JLF_CONFIG_DIR": self.td.name})
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.td.cleanup()

    def test_first_run_noninteractive_needs_yes(self) -> None:
        with self.assertRaises(consent.ConsentDeclined):
            consent.ensure_consent(accept_terms=False, interactive=False, stderr=io.StringIO())
        self.assertFalse(consent.consent_file_path().exists())

        consent.ensure_consent(accept_terms=True, interactive=False, stderr=io.StringIO())
        self.assertTrue(consent.consent_file_path().exists())

    def test_once_accepted_all_future_calls_need_nothing(self) -> None:
        buf1 = io.StringIO()
        consent.ensure_consent(accept_terms=True, interactive=False, stderr=buf1)
        self.assertIn(consent.WARNING_VERSION, buf1.getvalue())

        # Second and third runs: no flags, non-TTY, must not prompt and must not show full banner again
        for _ in range(2):
            buf2 = io.StringIO()
            consent.ensure_consent(accept_terms=False, interactive=False,
                                   input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("PROMPTED!")),
                                   stderr=buf2)
            self.assertNotIn(consent.WARNING_BANNER, buf2.getvalue())

    def test_interactive_yes_and_no(self) -> None:
        with self.assertRaises(consent.ConsentDeclined):
            consent.ensure_consent(interactive=True, input_fn=lambda _p: "n", stderr=io.StringIO())
        self.assertFalse(consent.consent_file_path().exists())
        consent.ensure_consent(interactive=True, input_fn=lambda _p: "y", stderr=io.StringIO())
        self.assertTrue(consent.consent_file_path().exists())

    def test_readonly_config_dir_never_blocks_consenting_user(self) -> None:
        with mock.patch("os.replace", side_effect=OSError("read-only filesystem")):
            consent.ensure_consent(accept_terms=True, interactive=False, stderr=io.StringIO())

    def test_execution_functions_have_no_runtime_gate(self) -> None:
        import inspect
        from jlf_php2shell import confirm, runner, scan
        for fn in (confirm.confirm_rce, runner.run_exploits, scan.scan_target, scan.run_active_oom):
            self.assertNotIn("grant", inspect.signature(fn).parameters)
        # BaseChain.execute runs _execute_impl without checking consent at all
        called = []

        from jlf_php2shell.chains.base import BaseChain, ChainResult

        class Probe(BaseChain):
            def _execute_impl(self, *, url, context, **kwargs):
                called.append(url)
                return ChainResult(chain="probe", target=url, status="CONFIRMED", rce_confirmed=True,
                                   command=None, proof="ok", details="")

        ctx = ChainContext(client=HttpClient(timeout=1, allow_private=True), timeout=1)
        r = Probe().execute(url="http://example.invalid/", context=ctx)
        self.assertTrue(r.rce_confirmed)
        self.assertEqual(called, ["http://example.invalid/"])


if __name__ == "__main__":
    unittest.main()
