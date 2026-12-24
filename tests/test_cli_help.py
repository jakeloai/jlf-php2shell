from __future__ import annotations

import unittest

from jlf_php2shell.cli import _build_parser


class TestHelpManualCompleteness(unittest.TestCase):
    def test_main_and_all_subcommand_help_is_rich_and_ascii_only(self) -> None:
        ap = _build_parser()
        main_help = ap.format_help()
        self.assertIn("EXIT CODES", main_help)
        self.assertIn("MANUAL.md", main_help)
        self.assertTrue(main_help.isascii())

        sub_action = next(a for a in ap._actions if isinstance(a, __import__("argparse")._SubParsersAction))
        self.assertNotIn("lab", sub_action.choices, "Lab module was removed and must not reappear")
        for name, sp in sub_action.choices.items():
            txt = sp.format_help()
            self.assertTrue(txt.isascii(), f"Non-ASCII character found in help for {name}")
            self.assertIn("EXAMPLE", txt, f"Missing EXAMPLES in help for {name}")
        from jlf_php2shell.cli import _collect_urls
        args = ap.parse_args(["exploit", "-u", "127.0.0.1:8080", "-u", "http://127.0.0.1:8080/", "-u", "http://127.0.0.1:8080/index.php"])
        self.assertEqual(len(_collect_urls(args)), 2)


if __name__ == "__main__":
    unittest.main()
