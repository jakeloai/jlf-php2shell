from __future__ import annotations

import base64
import re
import unittest

from jlf_php2shell.chains.mismatch import HandlerMismatchChain
from jlf_php2shell.chains.session_lfi import SessionLFIChain
from jlf_php2shell.chains.base import ChainContext
from jlf_php2shell.http_client import HttpClient


class TestChainPayloadsAndGuards(unittest.TestCase):
    def test_markers_not_literal_in_raw_source_and_b64_roundtrip(self) -> None:
        nonce, inner = "abc123def456", "deadbeef0011"
        p_php = SessionLFIChain._proof_php(nonce, inner)
        self.assertNotIn(f"JLF_{nonce}_S", p_php)
        self.assertNotIn(f"{nonce}_S", p_php)

        nasty = r"""printf '%s' 'a"b'; echo $HOME && whoami | tr A-Z a-z"""
        c_php = SessionLFIChain._command_php(nonce, nasty)
        self.assertNotIn(f"JLF_{nonce}_S", c_php)
        m = re.search(r"base64_decode\('([^']+)'\)", c_php)
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(base64.b64decode(m.group(1)).decode(), nasty)
        with self.assertRaises(ValueError):
            SessionLFIChain._command_php(nonce, "A" * 3000)

    def test_proof_only_chain_refuses_command_parameter_without_network(self) -> None:
        client = HttpClient(timeout=0.5, allow_private=True)
        ctx = ChainContext(client=client, timeout=0.5)
        with self.assertRaises(ValueError):
            SessionLFIChain(proof_only=True).execute(
                url="http://127.0.0.1:1/", context=ctx, command="id; cat /etc/passwd")
        self.assertEqual(client.requests_sent, 0)

    def test_mismatch_refuses_missing_gadget_or_proof_url_without_network(self) -> None:
        client = HttpClient(timeout=0.5, allow_private=True)
        ctx = ChainContext(client=client, timeout=0.5)
        res = HandlerMismatchChain().execute(
            url="http://127.0.0.1:1/", context=ctx, gadget="", proof_url="")
        self.assertEqual(res.status, "PREREQ_NOT_MET")
        self.assertEqual(client.requests_sent, 0)
        self.assertEqual(res.requests_made, 0)


if __name__ == "__main__":
    unittest.main()
