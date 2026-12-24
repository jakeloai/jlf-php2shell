from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jlf_php2shell.cli import EXAMPLES_TEXT, _SUB_EPILOGS, _build_parser


def _iter_jlf_commands(text: str) -> list[str]:
    """Yield logical single-line python3 -m jlf_php2shell commands (joining backslash continuations)."""
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if buf:
                logical.append(buf)
                buf = ""
            continue
        if line.startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            buf += line
            logical.append(buf)
            buf = ""
    if buf:
        logical.append(buf)
    out = []
    for l in logical:
        if "python3 -m jlf_php2shell" in l:
            seg = l[l.index("python3 -m jlf_php2shell"):]
            for sep in ("|", "&&", "||"):
                seg = seg.split(sep, 1)[0].strip()
            out.append(seg)
    return out


class TestExamplesCookbookAndHelp(unittest.TestCase):
    def test_examples_prints_without_consent_and_is_ascii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env["JLF_CONFIG_DIR"] = str(Path(td) / "empty_cfg")
            r = subprocess.run(
                [sys.executable, "-m", "jlf_php2shell", "examples"],
                capture_output=True, text=True, env=env, timeout=20,
            )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.isascii())
        self.assertIn("EXIT CODES", r.stdout)
        self.assertIn("echo $?", r.stdout)
        self.assertIn("PREREQ_NOT_MET", r.stdout)
        self.assertNotIn("consent.json). Future runs", r.stderr)

    def test_every_cookbook_command_parses_cleanly(self) -> None:
        cmds = _iter_jlf_commands(EXAMPLES_TEXT)
        self.assertGreaterEqual(len(cmds), 45, f"Expected >=45 cookbook commands, got {len(cmds)}")
        ap = _build_parser()
        for c in cmds:
            self.assertNotIn("...", c, f"Ellipsis in command example: {c}")
            argv = shlex.split(c)[3:]  # drop python3 -m jlf_php2shell
            try:
                ns = ap.parse_args(argv)
            except SystemExit as exc:
                # --help / --version exit 0 intentionally; only argparse errors exit non-zero (2).
                self.assertEqual(exc.code, 0, f"Example command failed argparse: {c}")
                continue
            self.assertIsNotNone(getattr(ns, "cmd", None), c)

    def test_every_subcommand_epilog_command_parses_and_exploit_flags_have_help(self) -> None:
        ap = _build_parser()
        total = 0
        for key, ep in _SUB_EPILOGS.items():
            cmds = _iter_jlf_commands(ep)
            self.assertTrue(cmds, f"No commands in epilog for {key}")
            for c in cmds:
                argv = shlex.split(c)[3:]
                try:
                    ap.parse_args(argv)
                except SystemExit as exc:
                    self.assertEqual(exc.code, 0, f"Epilog command failed argparse for {key}: {c}")
                total += 1
        self.assertGreaterEqual(total, 35)
        # Also parse main --help QUICK COPY-PASTE lines (check known 3 lines from format_help)
        main_help = ap.format_help()
        self.assertIn("python3 -m jlf_php2shell examples", main_help)
        # exploit subparser: every non-help optional must have non-empty help text
        sub_action = next(a for a in ap._actions if hasattr(a, "choices") and isinstance(a.choices, dict))
        exp = sub_action.choices["exploit"]
        for a in exp._actions:
            if a.dest == "help":
                continue
            self.assertTrue(a.help and a.help.strip(), f"exploit flag {a.option_strings} has blank help text")

    def test_readme_fenced_commands_all_parse_via_argparse(self) -> None:
        import re
        import shlex
        readme = Path(__file__).resolve().parent.parent / "README.md"
        text = readme.read_text(encoding="ascii")
        self.assertTrue(text.isascii())
        blocks = re.findall(r"```(?:bash|sh|shell)\n(.*?)```", text, flags=re.S)
        self.assertTrue(blocks, "No bash blocks found in README")
        # Unwrap backslash continuations inside each block
        logical = []
        for b in blocks:
            buf = ""
            for raw in b.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.endswith("\\"):
                    buf += line[:-1] + " "
                else:
                    buf += line
                    logical.append(buf)
                    buf = ""
            if buf:
                logical.append(buf)

        ap = _build_parser()
        checked = 0
        for l in logical:
            if "jlf_php2shell" not in l and "jlf-php2shell" not in l:
                continue
            lex = shlex.shlex(l, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            tokens = list(lex)
            # split into segments on shell control operators
            segs = []
            cur = []
            for tok in tokens:
                if tok in ("|", "&&", "||", ";") or set(tok) <= {"|", "&"}:
                    if cur:
                        segs.append(cur)
                        cur = []
                else:
                    cur.append(tok)
            if cur:
                segs.append(cur)
            for seg in segs:
                argv = None
                if seg[:3] == ["python3", "-m", "jlf_php2shell"]:
                    argv = seg[3:]
                elif seg and seg[0] == "jlf-php2shell":
                    argv = seg[1:]
                if argv is not None:
                    try:
                        ns = ap.parse_args(argv)
                    except SystemExit as exc:
                        self.assertEqual(exc.code, 0, f"README command failed argparse: {' '.join(seg)}")
                        continue
                    self.assertIsNotNone(getattr(ns, "cmd", None), str(seg))
                    checked += 1
        self.assertGreaterEqual(checked, 55, f"Expected >=55 README tool commands verified, got {checked}")

    def test_version_and_slogan_present(self) -> None:
        r = subprocess.run([sys.executable, "-m", "jlf_php2shell", "--version"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("0.2.2", r.stdout)


if __name__ == "__main__":
    unittest.main()
