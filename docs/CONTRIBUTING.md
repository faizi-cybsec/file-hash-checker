# Contributing to File Integrity & Hash Checker

Thank you for considering a contribution. This is a small, beginner-readable security tool. Bug reports, tests,
documentation fixes and focused features are all welcome.

## Getting Started

### 1. Fork the repository

Fork [file-hash-checker](https://github.com/faizi-cybsec/file-hash-checker) and clone your fork:

```bash
git clone https://github.com/YOUR_USERNAME/file-hash-checker.git
cd file-hash-checker
```

### 2. Set up the development environment

Python 3.10 or later is required.

```bash
python -m venv .venv
```

**Linux/macOS:** `source .venv/bin/activate`
**Windows:** `.venv\Scripts\activate`

Install the project with its development tools:

```bash
pip install -e ".[dev]"
```

## Making Changes

1. Create a branch: `git checkout -b feature/your-feature-name`
2. Keep the tool **standard library only**. pytest, ruff and mypy are dev-only.
3. Keep every existing command, flag and exit-code meaning working (`0` clean, `1` findings, `2` usage/input error).
4. Make sure it works on Windows, macOS and Linux (paths, line endings, permissions).
5. Add or update tests for new behavior and bug fixes.
6. Do not make security claims you cannot back up. MD5 and SHA-1 are for integrity and IOC matching only.

## Running Checks

```bash
pytest
ruff check .
ruff format --check .
mypy hash_checker.py
```

If the format check fails, run `ruff format .` and commit the result. You can also try the demo in the README
("Try the demo in 30 seconds").

## Submitting a Pull Request

1. Commit with a clear message, push your branch, and open a pull request against `main`.
2. Describe what changed, why, and how you tested it.
3. Add a line to `CHANGELOG.md` under an "Unreleased" heading.

## Reporting Bugs and Suggesting Features

Use [GitHub Issues](https://github.com/faizi-cybsec/file-hash-checker/issues). For security problems, do not open a
public issue; see [`.github/SECURITY.md`](../.github/SECURITY.md).
