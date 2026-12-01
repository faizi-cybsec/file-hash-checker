# Changelog

## [2.1.0] — 2026-12-01

### Added
- **Signed baselines**: `--baseline FILE --sign` stores an HMAC-SHA256 signature (key read from the `HASH_CHECKER_HMAC_KEY` environment variable, never from the command line). `--check` verifies it with a constant-time comparison; a bad signature prints `SIGNATURE INVALID` and exits 1 without trusting the manifest. Unsigned manifests work as before.
- `--require-signature` (with `--check`): fail if the manifest is not signed, so a stripped signature cannot pass quietly. A warning is printed when the key is set but the manifest is unsigned.
- Manifest entries now also record `mtime_ns`; v2.0.0 manifests still check correctly.
- `--quick` (with `--check`): compare size and mtime instead of hashing (a heuristic; entries without `mtime_ns` fall back to hashing).
- `--root DIR` (with `--check`): check the manifest against another directory.
- `--checksums FILE`: write a `sha256sum`-format file (SHA-256, or the single `--algo` given). `--verify-file FILE`: verify a coreutils-style checksum file (`hash  path` and `hash *path`), with OK / FAILED / MISSING per line.
- `--find-duplicates`: group identical files by digest and report wasted bytes.
- `--text STRING`: hash a UTF-8 string.
- Named blocklists: lines may be a bare hash, `hash,name` or `hash  name`; hits print the name.
- `--exclude GLOB` (repeatable) plus default exclusions for directory walks (`.git`, `__pycache__`, `.venv`, `node_modules`).
- `--follow-symlinks`, and a note when symlinks were skipped.
- `--output` now also works with `--check` (JSON if the path ends in `.json`, otherwise CSV).
- `--quiet` for scan and check, and a self-erasing stderr progress line for directory walks of more than 20 files on a terminal (`--no-progress` turns it off).
- `samples/` (EICAR test file, named blocklist, notes file) and a "Try the demo in 30 seconds" README section.
- `pyproject.toml` with a `hash-checker` console command, `LICENSE` (MIT), `.gitignore`, security policy, contributing guide, issue and pull request templates, Dependabot config.
- CI: tests on Ubuntu (Python 3.10–3.12), Windows and macOS (3.12), a lint job (ruff, mypy) and a smoke job exercising the demo, tampering and signed baselines.
- Full type annotations; the module passes `mypy --strict`.

### Changed
- Tests moved from `unittest` to pytest and expanded to 44 tests (known-answer vectors, every new mode, exit codes).
- Directory walks no longer descend into symlinked directories or hash symlinked files unless `--follow-symlinks` is given (a symlink passed explicitly on the command line is still hashed).
- Scan mode counts files that could not be read, prints `N file(s) could not be read`, and exits 1 if any occurred. Baseline creation and `--check` list unreadable files and exit 1.
- `--check` hashes only files present in the baseline; new files are detected without being read.
- `--verify` on a file that cannot be read now exits 2 with a message instead of a traceback.
- Conflicting mode flags (for example `--check` with `--text`) are now a usage error (exit 2).
- `requirements.txt` removed (no dependencies; dev tools are in the `dev` extra).
- CSV reports gained a trailing `blocklist_name` column.

### Fixed
- `--verify` now honours `--algo`, so a SHA3-256 hash is no longer misread as SHA-256 and always mismatching.
- The interactive prompt no longer ends in a traceback on EOF or Ctrl+C; it exits with code 2 and a one-line message.

## [2.0.0] — 2026-11-26

### Added
- Proper CLI with `argparse` (the interactive prompt remains as a fallback when no path is given)
- Directory scanning (recursive) — hash whole trees in one run
- All algorithms computed in a **single read pass** per file
- SHA-512, SHA3-256, and BLAKE2b alongside MD5, SHA-1, SHA-256; `--algo` selection
- `--verify` mode: compare a file against a known hash, algorithm auto-detected from hash length
- `--baseline` / `--check`: file integrity monitoring — snapshot a directory into a JSON manifest and later report MODIFIED / MISSING / NEW files
- `--blocklist`: flag files matching a known-bad hash list (offline malware-hash checking)
- `--output`: export results to JSON, CSV, or TXT
- VirusTotal lookup link printed per file
- Script-friendly exit codes (0 clean, 1 findings, 2 usage/file error)
- Unit tests (stdlib `unittest`) and GitHub Actions CI for Python 3.10–3.12

### Changed
- Main script renamed `hash-checker.py` → `hash_checker.py` (importable module name)
- Errors are reported per file without aborting the whole scan

## [1.0.0] — 2026-07-05

### Added
- Initial release: interactive MD5 / SHA-1 / SHA-256 calculator for a single file, chunk-based reading
