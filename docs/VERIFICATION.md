# Verification Methodology and Tested Matrix

This document explains how `jlf-php2shell` v0.2.2 was verified and how anyone can reproduce the results independently. There is no simulated exploitation and no built-in demo website: every positive result below came from real PHP binaries executing real requests.

## 1. Real memory-corruption RCE verification (`modphp-oom`)

### Verified target environment (exact profile)
- Official Docker image `php:8.4.26-apache` (Debian 13 `trixie`, `amd64`).
  - `libphp.so` SHA-256: `51663cf883b1223436d4c99f31dd0225735ea5573665e4242621eee7f4ee679c`
  - GNU Build ID: `a534a5c4a890b378ef6c227590627d531eafa8ce`
  - `zval_ptr_dtor = 0x65EB60`, `zif_system = 0x465370`
- Stock `php.ini-production` copied verbatim to `php.ini`:
  - `memory_limit = 128M`
  - `display_errors = Off`
  - `session.upload_progress.enabled = On`
  - `session.upload_progress.cleanup = On` (PHP default)
- Apache HTTPD 2.4 with `mpm_prefork` + `libphp.so` (`apache2handler` SAPI), default `MaxRequestWorkers = 150` (and separately verified with `--workers 1` single-worker).
- Target page `/index.php` content: literally `<?php echo "OK\n"; ?>` - **zero LFI sink, zero `session_start()`, no authentication**.

### How execution and proof are checked
- Default `exploit` chain (`modphp-oom`) executes OS commands through `zif_system` on the target worker.
- Readback verified through `web` mode (output file written by target, fetched over HTTP, removed with `rm -f`, and removal confirmed by re-GET where `cleanup.verified_removed == True`) and `oob` mode (built-in `_OobCollector` receives HTTP POST body containing command stdout; zero files written on target).
- Also verified on official full `mods-enabled` config: preflight 404 aborts with 0 OOM requests on empty docroot; URL query strings preserved; blind mode only reports `LIKELY_EXECUTED` with `rce_confirmed=False`. Also verified: `shell` interactive-loop engine and `shell -c ... -c ...` batch sequence (3 commands in one session), returning real `uid=33(www-data)` / root-context uid depending on test runtime user and command-specific markers (e.g., `printf` arithmetic evaluated on target so static payload strings cannot masquerade as output).

### Sandbox execution note (no Docker daemon available)
The build sandbox did not provide a Docker daemon. To avoid claiming untested results:
1. Official `php:8.4.26-apache` rootfs layers were fetched directly from the Docker Registry and unpacked locally, and `libphp.so` SHA-256 was checked against the known-good digest above.
2. Apache (`apache2-foreground` equivalent config) was launched from that official rootfs via the official glibc loader (`ld-linux-x86-64.so.2 --library-path ...`) with `PHPIniDir` pointing to the verbatim `php.ini-production` copy and official `conf.d` extensions (`opcache`, `sodium`) loaded from the matching `extension_dir`.
3. Negative controls on the **exact same binary** confirmed the chain fails closed cleanly:
   - `session.upload_progress.enabled=Off` -> `PREREQ_NOT_MET` / `rce_confirmed=False` (exit 1, no traceback).
   - Non-`mod_php` SAPI (`php -S`, `cli-server`) -> fails closed (`rce_confirmed=False`, exit 1, no traceback).
   - Non-matching build geometry (Debian `libphp8.2.so` 8.2.32 at default heap config) -> leak/profile mismatch fails closed (`rce_confirmed=False`), even if symbol offsets were swapped in - proving heap geometry (`s_off` / `leak_spec`) is build-specific.
   - Private/loopback target without `--allow-private` -> blocked by network policy (`PREREQ_NOT_MET` / policy exit, no OOM packets sent).
   - Closed port `127.0.0.1:1` -> clean `FAILED` result, no traceback.

A real Docker daemon CI job is included in `.github/workflows/ci.yml` running `scripts/verify_modphp_rce.py` against a digest-pinned `php:8.4.26-apache` container. (CI configuration is shipped ready for GitHub Actions; it was not executed on GitHub-hosted runners inside our offline sandbox.)

## 2. Reproduce live real-CVE verification

With a target running official `php:8.4.26-apache` and stock `php.ini`:

mkdir -p /tmp/jlf-p2s-web/out
printf '<?php echo "OK\n"; ?>\n' > /tmp/jlf-p2s-web/index.php
chmod 777 /tmp/jlf-p2s-web/out
docker run -d --name jlf-p2s-verify -p 127.0.0.1:18126:80 \
  -v /tmp/jlf-p2s-web:/var/www/html:rw \
  php:8.4.26-apache \
  /bin/sh -c 'cp /usr/local/etc/php/php.ini-production /usr/local/etc/php/php.ini && exec apache2-foreground'

python3 scripts/verify_modphp_rce.py \
  --url http://127.0.0.1:18126/index.php --allow-private \
  --workers 150 --proof-mode web \
  --web-dir /var/www/html/out --fetch-base http://127.0.0.1:18126/out
```

Expected: all 6 checks PASS, exit code `0`, `rce_confirmed=True` with real `uid=` output and `cleanup.verified_removed=True`.

## 3. Classic `session-lfi` Chain A verification (explicit `--chain session-lfi`)

`session-lfi` is kept for environments with `session.upload_progress.cleanup=Off` plus an application LFI sink, and is explicitly labeled **not the CVE**. Because it is no longer the default chain, both regression scripts pass `--chain session-lfi` explicitly.

### Fixtures matrix (`scripts/verify_session_lfi.py`, 21 checks)
Serves `examples/session_test_fixtures/` on local PHP `cli-server` instances:

| Fixture | Configuration | Expected result |
| --- | --- | --- |
| `view_sess.php` | `upload_progress=On`, `cleanup=Off` | `scan` flags surface; `confirm` echoes nonce pair (`RCE_CONFIRMED` for code proof, zero OS commands); `exploit --chain session-lfi` returns real OS command output and self-unlinks session file |
| `index.php` | `upload_progress=On`, `cleanup=On` (PHP default) | `confirm` and `session-lfi` fail closed `PREREQ_NOT_MET`, exit 1, `rce_confirmed=False` |
| `upoff.php` | `upload_progress=Off` | `session-lfi` fails closed `PREREQ_NOT_MET` |
| `patched_router.php` | Banner `PHP/8.2.35` | `scan` reports `PATCHED` |
| `plain_no_session.php` | No `session_start()` in script | Non-session writer still reaches pre-script upload_progress handler when `cleanup=Off` |

Filesystem check after tests: no session file in the save path retains `<?php` payload markers.

### Cross-SAPI matrix (`scripts/cross_sapi_verify.py`, 18 checks)
Runs the same `session-lfi` prerequisites across three SAPIs on Debian PHP 8.2.32 (`8.2.32-1~deb12u1`) when local packages are available:
- `apache2handler` (Apache 2.4 `mod_php` + `mpm_prefork`)
- `fpm-fcgi` (`php-fpm` pools via FastCGI `cgi-fcgi`)
- `cli-server` (PHP built-in server)

This cross-SAPI script validates the classic Chain A plugin only; `modphp-oom` is intentionally restricted to `apache2handler` prefork and fails closed on FPM / `cli-server`.

## 4. Offline unit tests

`python3 -m unittest discover -s tests -v` runs **42** tests covering:
- CLI subcommand set (verifies `scan`, `confirm`, `exploit`, `chains`, `shell-gen`, `shell`, `offsets` exist and `lab` is absent), help screens in pure ASCII with examples, default `exploit --chain` = `modphp-oom`, `examples` subcommand runs without consent, and every cookbook/epilog command parses cleanly via `argparse`.
- Network policy (loopback/private blocking without `--allow-private`, metadata IP blocking).
- `modphp-oom` builder sizes/shapes, 200-byte command limit enforcement, `load_profile` hex/int normalization and required keys, `parse_cookie_leak` on synthetic heap pointer cookies, clean failure on closed ports.
- ELF64 offset extractor (`extract_offsets_from_bytes`) on synthetic ELF fixtures with `.symtab` and stripped `.dynsym` table-signature layouts.
- Reporting and HTML output generation.
