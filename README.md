# 🔐 File Integrity & Hash Checker

![CI](https://github.com/faizi-cybsec/file-hash-checker/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/github/license/faizi-cybsec/file-hash-checker)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
[![RepoGrade](https://www.repo-grade.com/api/badge/faizi-cybsec/file-hash-checker)](https://www.repo-grade.com/report/faizi-cybsec/file-hash-checker)

A zero-dependency Python command-line tool that generates cryptographic hashes to verify file integrity, monitor directories for tampering (with optional HMAC-signed baselines), and flag known-bad files — supporting digital forensics and SOC triage workflows.

![file-hash-checker scanning the samples folder: three files hashed, and the harmless EICAR test file flagged by the blocklist](docs/scan-report.png)

*Terminal-style rendering of the tool's real output for `python hash_checker.py samples/ --blocklist samples/blocklist.txt`. The EICAR file is a harmless industry-standard test file, flagged here by its hash.*

---

## 📌 Overview

The **File Integrity & Hash Checker** started as a simple hash calculator and grew into a small integrity-monitoring tool:

- Hash single files, whole directory trees, or a text string (all algorithms computed in **one read pass** per file)
- **Verify** a file against a known-good hash, or a whole `sha256sum`-style checksum file
- **Baseline** a directory into a manifest, then **check** it later for modified, missing, or newly added files — the core idea behind file integrity monitoring (FIM) in real SOC tooling — and optionally **sign** the baseline with an HMAC so tampering with the manifest itself is detected
- **Blocklist mode**: flag any file whose hash appears in a known-bad hash list, with optional malware-family names (offline IOC checking)
- **Find duplicate files** by digest

Built with the Python standard library only — no third-party packages are needed to run it.

---

## ✨ Features

- ✅ MD5, SHA-1, SHA-256, SHA-512, SHA3-256 and BLAKE2b
- ✅ Directory scanning (recursive), with exclude patterns and a safe symlink policy
- ✅ `--verify` mode with automatic algorithm detection from hash length (or `--algo` for SHA3-256 / BLAKE2b)
- ✅ `--baseline` / `--check` file-integrity monitoring with clear MODIFIED / MISSING / NEW reporting and script-friendly exit codes
- ✅ Signed (HMAC-SHA256) baselines, so an edited manifest is rejected
- ✅ Quick check mode (`--quick`) that compares size and mtime instead of hashing
- ✅ coreutils checksum files: write with `--checksums`, verify with `--verify-file`
- ✅ Duplicate finder (`--find-duplicates`)
- ✅ Text hashing (`--text`)
- ✅ Named blocklists (`hash,name`) for known-bad hash flagging
- ✅ Exclude patterns (`--exclude`) and sensible default exclusions
- ✅ VirusTotal lookup link printed for every SHA-256
- ✅ Export results to JSON, CSV, or TXT (`--output`), including `--check` results
- ✅ `--quiet` mode for cron jobs and CI, and a stderr-only progress line for big directories
- ✅ pytest suite, ruff + mypy clean, GitHub Actions CI on Linux, Windows and macOS

---

## ⚡ Try the demo in 30 seconds

The `samples/` folder holds the standard [EICAR](https://www.eicar.org/) anti-malware test file (a harmless 68-byte test string, **not** real malware), a blocklist containing its hashes, and a small notes file.

```bash
git clone https://github.com/faizi-cybsec/file-hash-checker.git
cd file-hash-checker

# 1. Hash the samples folder and flag the EICAR file from the blocklist (exit code 1)
python hash_checker.py samples/ --blocklist samples/blocklist.txt

# 2. Snapshot the folder into a baseline
python hash_checker.py samples/ --baseline demo-baseline.json

# 3. Edit a file, then re-check: notes.txt shows up as MODIFIED (exit code 1)
echo "tampered" >> samples/notes.txt
python hash_checker.py --check demo-baseline.json
```

When you are done, run `git checkout samples/notes.txt` to restore the file.

> **Heads-up:** some antivirus products quarantine or delete the EICAR file on purpose — that is exactly what the test file is for. If `samples/eicar.com` disappears, restore it from Git or allow-list the folder.

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or newer

### Installation

```bash
git clone https://github.com/faizi-cybsec/file-hash-checker.git
cd file-hash-checker
```

Run it directly with `python hash_checker.py ...`, or install the `hash-checker` command with `pip install .`.

### Usage

```bash
# Hash one file (MD5, SHA-1, SHA-256 by default)
python hash_checker.py sample.exe

# Hash a whole directory, choose algorithms, save a JSON report
python hash_checker.py ./downloads --algo sha256 --algo sha512 --output report.json

# Verify a file against a known hash (algorithm auto-detected from length)
python hash_checker.py sample.exe --verify 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08

# SHA3-256 and BLAKE2b hashes can't be told apart from SHA-256/SHA-512 by length: name the algorithm
python hash_checker.py sample.exe --verify <sha3-256 hash> --algo sha3_256

# Create an integrity baseline of a directory, then check it later
python hash_checker.py ./config --baseline baseline.json
python hash_checker.py --check baseline.json

# Sign the baseline (the key comes from an environment variable, never from the command line)
export HASH_CHECKER_HMAC_KEY='a long random secret'        # Windows PowerShell: $env:HASH_CHECKER_HMAC_KEY = '...'
python hash_checker.py ./config --baseline baseline.json --sign
python hash_checker.py --check baseline.json               # needs the same key; exits 1 if the manifest was edited
python hash_checker.py --check baseline.json --require-signature   # also fail if the signature was stripped off

# Check a folder that has moved, or compare only size and mtime (fast, but a heuristic)
python hash_checker.py --check baseline.json --root /new/location/config
python hash_checker.py --check baseline.json --quick

# Save --check results (JSON if the file ends in .json, otherwise CSV)
python hash_checker.py --check baseline.json --output check-result.json

# Quiet mode: prints nothing when clean, so it suits cron and CI (exit code 1 on findings)
python hash_checker.py --check baseline.json --quiet

# Flag files matching a known-bad hash list (bare hash, "hash,name", or "hash  name" per line)
python hash_checker.py ./downloads --blocklist known_bad_hashes.txt

# Write and verify a sha256sum-style checksum file
python hash_checker.py ./release --checksums SHA256SUMS
python hash_checker.py --verify-file SHA256SUMS

# Find duplicate files
python hash_checker.py ./photos --find-duplicates

# Hash a piece of text
python hash_checker.py --text "hello" --algo sha256

# Skip files or folders (adds to the built-in .git, __pycache__, .venv, node_modules)
python hash_checker.py ./project --exclude "*.log" --exclude "build/*"

# Symlinks are skipped during directory walks by default; follow them if you really want to
python hash_checker.py ./project --follow-symlinks

# No progress line on stderr
python hash_checker.py ./big-folder --no-progress
```

Run `python hash_checker.py --help` for the full option list. With no arguments, the tool prompts for a path, as v1 did.

**Exit codes:** `0` = clean / verified, `1` = mismatch, tampering, blocklist hit, read error, or other finding, `2` = usage or input error — so the tool composes cleanly in scripts.

**Notes on behavior**

- Directory walks skip `.git`, `__pycache__`, `.venv` and `node_modules` by default. `--exclude GLOB` (repeatable) *adds* to those; it is matched with `fnmatch` against both the file name and its path relative to the scanned folder.
- Exclusions and symlink options are not stored in a baseline. Pass the same `--exclude` / `--follow-symlinks` flags to `--check` that you used with `--baseline`, or the differences will show up as NEW or MISSING.
- `--verify-file` resolves relative paths from the current directory, like `sha256sum -c`, and detects each line's algorithm from the hash length (so SHA3-256 and BLAKE2b lines are not supported there).
- Progress (`Hashing… N/M files`) is shown only on an interactive terminal for more than 20 files, goes to stderr, and erases itself.

---

## 💻 Example Output

```
== samples/eicar.com ==
MD5       44d88612fea8a8f36de82e1278abb02f
SHA1      3395856ce81f2b7382dee72602f798b642f14140
SHA256    275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
VirusTotal  https://www.virustotal.com/gui/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
!! BLOCKLIST MATCH (MD5) — EICAR test file (harmless)
```

Baseline check after a file is tampered with:

```
Baseline check of samples (created 2026-12-01T04:56:12+00:00):
  OK       2 file(s) unchanged
  MODIFIED  notes.txt

[!] 1 difference(s) found.
```

A signed baseline whose manifest was edited:

```
SIGNATURE INVALID — this manifest may have been tampered with; results are not trustworthy.
```

---

## 🛡️ Security Notes

- **A baseline is only as trustworthy as where it is stored.** Anyone who can change a file can usually edit an unsigned JSON manifest to match. Either sign it (`--sign`) and keep the key out of the attacker's reach, or store the manifest somewhere the attacker cannot rewrite (read-only media, another host).
- **Signing can be stripped off.** An attacker who can edit the manifest could delete its `signature` block. Use `--require-signature` in automated checks so an unsigned manifest fails instead of passing quietly.
- **The HMAC key is read from `HASH_CHECKER_HMAC_KEY`, never from the command line**, so it does not end up in shell history. Treat it like any other secret and use a long random value.
- **`--quick` is a heuristic.** It compares size and modification time only, so an edit that keeps the same size and restores the timestamp can evade it. Use a full check (without `--quick`) when it matters.
- **MD5 and SHA-1 are for integrity checks and matching known IOC hashes, not for collision resistance.** Do not rely on them where an attacker could craft colliding files; prefer SHA-256 or better.
- The tool does not talk to the network. The VirusTotal link is only printed for you to open yourself.

---

## 📂 Project Structure

```
file-hash-checker/
├── hash_checker.py            # the tool (single module, stdlib only)
├── pyproject.toml             # packaging, `hash-checker` command, ruff/mypy/pytest config
├── samples/
│   ├── eicar.com              # harmless EICAR anti-malware test file
│   ├── blocklist.txt          # named blocklist with the EICAR hashes
│   └── notes.txt              # small text file for the demo
├── tests/
│   └── test_hash_checker.py   # pytest suite
├── docs/
│   ├── CONTRIBUTING.md
│   └── scan-report.png        # screenshot used in this README
├── .github/
│   ├── workflows/ci.yml       # tests (Linux/Windows/macOS), lint, smoke test
│   ├── ISSUE_TEMPLATE/        # bug report, feature request
│   ├── PULL_REQUEST_TEMPLATE.md
│   ├── SECURITY.md
│   └── dependabot.yml
├── CHANGELOG.md
├── README.md
└── LICENSE
```

## 🧪 Tests

```bash
pip install -e ".[dev]" && pytest
```

Lint and type checks, as run in CI:

```bash
ruff check . && ruff format --check . && mypy hash_checker.py
```

---

## 🔒 Cybersecurity Applications

- File integrity verification for downloads and evidence files
- Tamper detection on watched directories (baseline vs. current state)
- Malware triage: hash a suspicious file, check the blocklist, follow the VirusTotal link
- Incident response and basic digital forensics workflows

## 📚 Learning Outcomes

- Cryptographic hashing and why MD5/SHA-1 are identification-only, not security controls
- File integrity monitoring concepts used by real HIDS/SOC tooling, and why baselines need protecting (HMAC)
- CLI design with `argparse`, exit codes, and machine-readable output
- Testing and CI for a security tool, across operating systems

## 🗺️ Roadmap

- [x] Hash verification mode
- [x] Directory scanning
- [x] Export results (JSON/CSV/TXT)
- [x] Additional algorithms
- [x] Signed baselines, checksum files, duplicate finder, named blocklists
- [ ] Watch mode (periodic re-check of a baseline)
- [ ] Optional VirusTotal API lookup
- [ ] Verify SHA3-256 / BLAKE2b lines in checksum files (needs an explicit algorithm marker)

---

## 🤝 Contributions

Contributions, suggestions, and feedback are welcome. See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md), then fork the repository and submit improvements. Security issues: see [.github/SECURITY.md](.github/SECURITY.md).

## 📄 License

This project is licensed under the MIT License — see [LICENSE](LICENSE).

## 👨‍💻 Author

**Faizan Ahmed** — Aspiring SOC Analyst | BS Cyber Security Student @ Superior University

GitHub: [faizi-cybsec](https://github.com/faizi-cybsec)

If you found this project useful, consider giving it a ⭐ on GitHub.
