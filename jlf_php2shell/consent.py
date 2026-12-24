"""Startup-only disclaimer consent for jlf-php2shell.

UX philosophy: warn & get agreement when STARTING the tool, then get out of the way.
Once accepted (persisted in the user's config dir), every later run - scan, confirm,
exploit, shell-gen - prints a short non-blocking warning reminder and runs straight away.
No tokens, no per-target prompts, no execution-time locks.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path
from typing import Callable

WARNING_VERSION = "JLF-DISCLAIMER-V1"
CONSENT_EXIT_CODE = 3

WARNING_BANNER = f"""
================================================================================
 jlf-php2shell  -  SECURITY TESTING DISCLAIMER ({WARNING_VERSION})
================================================================================
 jlf-php2shell can identify vulnerable PHP runtimes and execute proof payloads or
 OS commands on target systems to demonstrate security impact.

 - Only use this tool on systems you OWN or have EXPLICIT AUTHORIZATION to test
   (your employer's systems, your client's written scope, or a bug bounty program
   whose policy permits the specific test you are running).
 - Certain options (notably `exploit` and `--active-oom`) can write session files,
   run commands, or crash PHP workers and disrupt availability.
 - Unauthorized access to computer systems is illegal in Hong Kong (Crimes
   Ordinance Cap. 200) and most other jurisdictions.

 By continuing you confirm you are authorized to use this tool on your targets.
================================================================================
""".strip()


class ConsentDeclined(Exception):
    """Raised when the operator declines or has not yet accepted the startup disclaimer."""


def consent_file_path() -> Path:
    custom = os.environ.get("JLF_CONFIG_DIR")
    if custom:
        root = Path(custom)
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        root = Path(xdg) if xdg else Path.home() / ".config"
    return root / "jlf-php2shell" / "consent.json"


def _has_accepted() -> bool:
    p = consent_file_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return bool(data.get("accepted") is True and data.get("warning_version") == WARNING_VERSION)
    except Exception:
        return False


def _save_consent() -> bool:
    p = consent_file_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "accepted": True,
            "warning_version": WARNING_VERSION,
            "accepted_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        }
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, p)
        return True
    except OSError:
        return False  # read-only home/container: never block a consenting operator


def ensure_consent(*, accept_terms: bool = False,
                   interactive: bool | None = None,
                   input_fn: Callable[[str], str] = input,
                   stderr=None) -> None:
    """Run at program startup before any scanning or exploitation.

    - Already accepted -> prints one short warning line to stderr and returns immediately.
    - First run + interactive -> prints full warning, asks once for `y`/`yes`, saves consent.
    - First run + --yes (or non-interactive with --yes) -> prints full warning, saves consent, runs.
    - First run + non-interactive without --yes -> raises ConsentDeclined with clear instruction.
    """
    out = stderr if stderr is not None else sys.stderr
    is_tty = sys.stdin.isatty() if interactive is None else interactive

    if _has_accepted() and not accept_terms:
        out.write(f"[jlf-php2shell] Warning: authorized security testing only (disclaimer accepted; stored at {consent_file_path()})\n")
        out.flush()
        return

    out.write(WARNING_BANNER + "\n")
    out.flush()

    accepted = False
    if accept_terms:
        accepted = True
    elif is_tty:
        try:
            answer = input_fn("Agree to the disclaimer above and start using jlf-php2shell? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        accepted = answer in ("y", "yes")
    else:
        raise ConsentDeclined(
            "First run needs disclaimer acceptance. Run once interactively and answer 'y', "
            "or re-run with --yes (same as --accept-terms) to accept non-interactively."
        )

    if not accepted:
        raise ConsentDeclined("Disclaimer was not accepted. Exiting.")

    if _save_consent():
        out.write(f"[+] Disclaimer accepted (saved to {consent_file_path()}). Future runs will not prompt.\n")
    else:
        out.write("[!] Could not save consent file (read-only config dir); continuing for this session.\n")
    out.flush()
