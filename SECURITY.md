# Security Policy and Acceptable Use

## Authorized use only

`jlf-php2shell` is a security assessment toolkit intended for use only on systems you own or have explicit authorization to test (written client authorization, employer authorization, or a bug bounty program policy that permits the specific test technique).

- Safe `scan` is designed to send no PHP code and no OOM probes by default.
- `confirm` and `exploit` execute PHP code / OS commands on targets to prove impact. Never run them on systems outside your authorized scope.
- `--active-oom` and memory-corruption class probes can crash PHP workers and degrade availability.

## Reporting vulnerabilities in jlf-php2shell

If you find a security issue in this toolkit itself (for example, a command injection in its Python wrapper, unsafe local file handling, scope bypass, or a bug in its credential handling):

1. Do NOT post sensitive exploit details in a public issue if the issue could put other users at risk.
2. Contact the maintainer privately via the GitHub repository's private vulnerability reporting feature (or the contact address listed in the maintainer's profile) with:
   - affected version / commit
   - description of the issue and impact
   - minimal reproduction steps
3. Please allow reasonable time for triage and a fix before public disclosure.

## Operational data hygiene

- Reports (`--json-out`, `--csv-out`, `--html-out`) may contain command output and session identifiers; local report files are written with `0600` permissions on POSIX systems. Treat them as confidential client material.
- Optional `--db` SQLite files store run and artifact ledger entries. `--audit-log` (only created when explicitly requested) logs JSONL events and redacts cookie/password headers.
- Startup consent files contain only acceptance flag, disclaimer version, and timestamp - never target lists or credentials.
- The `shell-gen` command generates local files only. If you manually deploy a generated file on a client server, delete it immediately after your engagement and verify deletion.
