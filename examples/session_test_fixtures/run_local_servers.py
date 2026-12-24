#!/usr/bin/env python3
"""Start local PHP built-in servers for testing jlf-php2shell.

Usage:
  python3 examples/session_test_fixtures/run_local_servers.py [--ports 18080,18081] 
Requires PHP CLI (`php` in PATH, or JLF_PHP_BIN=/path/to/php).
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ports", default="18080,18081", help="two ports: cleanupOff,cleanupOn (default: 18080,18081)")
    args = ap.parse_args()
    php = os.environ.get("JLF_PHP_BIN") or shutil.which("php")
    if not php:
        print("PHP CLI not found. Install php-cli or set JLF_PHP_BIN=/path/to/php", file=sys.stderr)
        return 2
    ports = [int(x) for x in args.ports.split(",")[:2]]
    while len(ports) < 2:
        ports.append(ports[-1] + 1)

    tmp = Path(tempfile.mkdtemp(prefix="jlf_lab_"))
    sess_a, sess_b = tmp / "sess_a", tmp / "sess_b"
    sess_a.mkdir(); sess_b.mkdir()
    procs = []
    try:
        cmd_a = [php, "-S", f"127.0.0.1:{ports[0]}", "-t", str(HERE),
                 "-d", f"session.save_path={sess_a}",
                 "-d", "session.upload_progress.enabled=1",
                 "-d", "session.upload_progress.cleanup=0",
                 "-d", "display_errors=1"]
        cmd_b = [php, "-S", f"127.0.0.1:{ports[1]}", "-t", str(HERE),
                 "-d", f"session.save_path={sess_b}",
                 "-d", "session.upload_progress.enabled=1",
                 "-d", "session.upload_progress.cleanup=1",
                 "-d", "display_errors=1"]
        procs.append(subprocess.Popen(cmd_a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        procs.append(subprocess.Popen(cmd_b, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.8)
        print("Lab servers running (Ctrl+C to stop):")
        print(f"  A) cleanup=Off, save_path={sess_a}  ->  http://127.0.0.1:{ports[0]}/index.php  (LFI: /pure_lfi.php?page= or /view_sess.php?page=)")
        print(f"  B) cleanup=On (PHP default)         ->  http://127.0.0.1:{ports[1]}/index.php")
        print()
        print("Example safe scan (non-destructive, no PHP code, no OOM):")
        print(f"  python3 -m jlf_php2shell scan -u http://127.0.0.1:{ports[0]}/index.php --allow-private")
        print("Example confirm (after one-time startup warning agreement, runs with zero prompts):")
        print(f"  python3 -m jlf_php2shell confirm -u http://127.0.0.1:{ports[0]}/index.php --lfi-url 'http://127.0.0.1:{ports[0]}/pure_lfi.php?page={{path}}' --session-dir {sess_a} --allow-private")
        sys.stdout.flush()
        while True:
            time.sleep(1)
            for p in procs:
                if p.poll() is not None:
                    print("A lab server exited unexpectedly.", file=sys.stderr)
                    return 1
    except KeyboardInterrupt:
        print("\nStopping lab servers...")
        return 0
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
