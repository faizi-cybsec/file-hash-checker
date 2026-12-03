# Contributing to File Integrity & Hash Checker

Thank you for considering a contribution. This is a small, beginner-readable security tool: it hashes files with six
algorithms, verifies them against known values and checksum files, and monitors directories with baselines that can
be HMAC-signed. Bug reports, tests, documentation fixes and focused features are all welcome. The tool is used for
SOC triage and basic digital forensics practice, so correctness and predictable behaviour matter more than clever
shortcuts — a hash tool that surprises its user is a broken hash tool.

## Getting Started

### 1. Fork the repository

Fork [file-hash-checker](https://github.com/faizi-cybsec/file-hash-checker) and clone your fork:

```bash
git clone https://github.com/YOUR_USERNAME/file-hash-checker.git
cd file-hash-checker
```

### 2. Set up the development environment

Python 3.10 or later is required (the repository pins 3.12 in `.python-version` for development).

```bash
python -m venv .venv
```

**Linux/macOS:** `source .venv/bin/activate`
**Windows:** `.venv\Scripts\activate`

Install the project with its development tools:

```bash
pip install -e ".[dev]"
```

Using [uv](https://docs.astral.sh/uv/) instead? `uv sync --extra dev` reproduces the exact locked environment from
`uv.lock`. Before changing anything, try the demo in the README ("Try the demo in 30 seconds") so you can see the
tool's normal output — including the blocklist flagging the EICAR test file in `samples/`. EICAR is a harmless,
industry-standard test string, not real malware; if your antivirus quarantines it, restore it with
`git checkout samples/eicar.com`.

## Making Changes

1. Create a branch: `git checkout -b feature/your-feature-name`
2. Keep the tool **standard library only**. pytest, ruff and mypy are dev-only and must never become runtime
   dependencies — "zero-dependency" is a feature users rely on.
3. Keep every existing command, flag and exit-code meaning working (`0` clean / verified, `1` findings such as a
   mismatch, tamper or blocklist hit, `2` usage or input error). Scripts and cron jobs depend on those codes.
4. Make sure it works on Windows, macOS and Linux (paths, line endings, permissions). CI runs on all three.
5. Add or update tests for new behavior and bug fixes.
6. Do not make security claims you cannot back up. MD5 and SHA-1 are for integrity checks and IOC matching only,
   not collision resistance, and an unsigned baseline can be edited by anyone who can edit the files it watches —
   the documentation says so, and new features must stay that honest.

## Code Style

Style is enforced by tooling, configured in `pyproject.toml`. Ruff handles linting and formatting with a line
length of 120 and the rule sets `E`, `F`, `I`, `UP`, `B`, `SIM`; mypy runs in **strict** mode over
`hash_checker.py`. Let the tools decide formatting questions rather than hand-styling code: run `ruff format .`
before committing. Type annotations are required on new functions — strict mypy will reject the change otherwise.
Keep the code beginner-readable: this project is also a learning resource, so a clear loop beats a dense
one-liner, and a short comment explaining *why* beats a long one explaining *what*.

## Running the Tests and Checks

The test suite lives in `tests/` and runs with pytest:

```bash
pytest            # full suite
pytest -v         # one line per test, useful when something fails
```

Then run the same checks CI runs:

```bash
ruff check .
ruff format --check .
mypy hash_checker.py
```

All four must pass before a pull request can be merged. If the format check fails, run `ruff format .` and commit
the result. When you change hashing, baseline or verification behaviour, also re-run the README demo end to end —
the baseline tamper walkthrough is the project's core promise, and it must keep working exactly as documented.

## Submitting a Pull Request

1. Commit with a clear message that says what changed and why (for example
   `fix: --verify now honours --algo for SHA3-256`), push your branch, and open a pull request against `main`.
2. Describe what changed, why, and how you tested it. The pull request template has a checklist — complete it.
3. Add a line to `CHANGELOG.md` under an "Unreleased" heading.
4. CI (tests on Linux, Windows and macOS, plus lint and type checks) must be green. A maintainer reviews for
   correctness, exit-code compatibility and honest security wording, in that order.

## Reporting Bugs and Suggesting Features

Use [GitHub Issues](https://github.com/faizi-cybsec/file-hash-checker/issues) — there are templates for bug reports
and feature requests. For security problems, do not open a public issue; see
[`.github/SECURITY.md`](../.github/SECURITY.md) and report privately instead. All participation is covered by the
Contributor Covenant in [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md).
