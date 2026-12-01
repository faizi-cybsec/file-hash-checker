#!/usr/bin/env python3
"""File Integrity & Hash Checker — v2.1.0.

A zero-dependency Python CLI tool to:
  * compute MD5 / SHA-1 / SHA-256 / SHA-512 / SHA3-256 / BLAKE2b hashes
    for single files, whole directory trees, or a text string (single pass per file),
  * verify a file against a known hash, or a whole coreutils-style checksum file,
  * create a baseline manifest of a directory and later check it for
    modified, missing, or newly added files (file integrity monitoring),
    optionally signed with an HMAC so a tampered manifest is detected,
  * flag files whose hashes appear in a known-bad hash blocklist
    (offline malware-hash checking, the way a SOC analyst triages IOCs),
  * find duplicate files.

MD5 and SHA-1 are kept for compatibility, integrity checks and matching known
IOC hashes. They are NOT collision resistant and must not be used as security
controls. Prefer SHA-256 or better.

Standard library only. Author: Faizan Ahmed (faizi-cybsec).
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import fnmatch
import hashlib
import hmac
import json
import os
import re
import sys
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__version__ = "2.1.0"

CHUNK_SIZE = 1024 * 1024  # 1 MiB

SUPPORTED_ALGOS = ("md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b")
DEFAULT_ALGOS = ("md5", "sha1", "sha256")

# Hash hex length -> algorithm, used to auto-detect --verify hashes and
# checksum-file lines. SHA3-256 and BLAKE2b cannot be told apart from
# SHA-256 / SHA-512 by length alone, so use --algo for those with --verify.
_LENGTH_TO_ALGO = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

HMAC_ENV_VAR = "HASH_CHECKER_HMAC_KEY"
HMAC_ALGO_NAME = "HMAC-SHA256"

# Directory walks skip these names. --exclude adds to this list; it cannot remove entries.
DEFAULT_EXCLUDES = (".git", "__pycache__", ".venv", "node_modules")

PROGRESS_THRESHOLD = 20  # show progress only when more files than this are hashed

Hashes = dict[str, str]
Manifest = dict[str, Any]
CheckResult = dict[str, list[str]]


def _err_text(exc: OSError) -> str:
    return exc.strerror or str(exc)


# --------------------------------------------------------------------------
# Core hashing
# --------------------------------------------------------------------------


def hash_file(file_path: Path, algorithms: Iterable[str] = SUPPORTED_ALGOS) -> Hashes:
    """Compute several hashes for one file in a single read pass.

    Returns {algorithm: hexdigest}. Raises OSError on read problems so the
    caller decides how to report it.
    """
    hashers = {algo: hashlib.new(algo) for algo in algorithms}
    with open(file_path, "rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {algo: hasher.hexdigest() for algo, hasher in hashers.items()}


def hash_bytes(data: bytes, algorithms: Iterable[str] = SUPPORTED_ALGOS) -> Hashes:
    """Compute several hashes of an in-memory byte string."""
    return {algo: hashlib.new(algo, data).hexdigest() for algo in algorithms}


def _is_excluded(name: str, rel: str, patterns: Sequence[str]) -> bool:
    """True if a user --exclude glob matches the bare name or the relative path."""
    rel_posix = rel.replace(os.sep, "/")
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat) for pat in patterns)


def iter_files(
    paths: Iterable[str | Path],
    *,
    follow_symlinks: bool = False,
    excludes: Sequence[str] = (),
    skipped_symlinks: list[Path] | None = None,
) -> list[Path]:
    """Expand files/directories into a sorted list of files.

    Directory walks skip DEFAULT_EXCLUDES plus any user ``excludes`` globs, and
    (unless ``follow_symlinks``) do not descend into symlinked directories and
    skip symlinked files; skipped symlinks are appended to ``skipped_symlinks``.
    A path given explicitly on the command line is always honoured.
    """
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found: list[Path] = []
            for dirpath, dirnames, filenames in os.walk(path, followlinks=follow_symlinks):
                base = Path(dirpath)
                kept: list[str] = []
                for name in sorted(dirnames):
                    full = base / name
                    if name in DEFAULT_EXCLUDES or _is_excluded(name, str(full.relative_to(path)), excludes):
                        continue
                    if not follow_symlinks and full.is_symlink():
                        if skipped_symlinks is not None:
                            skipped_symlinks.append(full)
                        continue
                    kept.append(name)
                dirnames[:] = kept
                for name in filenames:
                    full = base / name
                    if name in DEFAULT_EXCLUDES or _is_excluded(name, str(full.relative_to(path)), excludes):
                        continue
                    if not follow_symlinks and full.is_symlink():
                        if skipped_symlinks is not None:
                            skipped_symlinks.append(full)
                        continue
                    if full.is_file():
                        found.append(full)
            files.extend(sorted(found))
        elif path.is_file():
            files.append(path)
        else:
            print(f"[!] Skipping, not found: {path}", file=sys.stderr)
    return files


def detect_algorithm(hash_value: str) -> str | None:
    """Guess the algorithm of a hex hash from its length."""
    return _LENGTH_TO_ALGO.get(len(hash_value.strip()))


# --------------------------------------------------------------------------
# Progress (stderr only, never stdout)
# --------------------------------------------------------------------------


def _stderr_is_tty() -> bool:
    try:
        return bool(sys.stderr.isatty())
    except (AttributeError, ValueError):
        return False


class Progress:
    """A single self-erasing ``Hashing… N/M files`` line on stderr."""

    def __init__(self, total: int, enabled: bool = True) -> None:
        self.total = total
        self.done = 0
        self._width = 0
        self.active = enabled and total > PROGRESS_THRESHOLD and _stderr_is_tty()

    def advance(self) -> None:
        self.done += 1
        if not self.active:
            return
        message = f"Hashing… {self.done}/{self.total} files"
        self._width = max(self._width, len(message))
        sys.stderr.write("\r" + message.ljust(self._width))
        sys.stderr.flush()

    def close(self) -> None:
        if self.active and self._width:
            sys.stderr.write("\r" + " " * self._width + "\r")
            sys.stderr.flush()
        self.active = False


# --------------------------------------------------------------------------
# Blocklist (known-bad hashes)
# --------------------------------------------------------------------------


def load_blocklist(blocklist_path: Path) -> dict[str, str | None]:
    """Load known-bad hashes into {hash: name-or-None}.

    Each line may be a bare hash, ``hash,name`` or ``hash  name`` (the name is a
    malware family or label). ``#`` starts a comment; blank lines are ignored.
    """
    bad: dict[str, str | None] = {}
    for line in blocklist_path.read_text(encoding="utf-8").splitlines():
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        parts = entry.split(",", 1) if "," in entry else entry.split(None, 1)
        digest = parts[0].strip().lower()
        name = parts[1].strip() if len(parts) > 1 else ""
        if digest:
            bad[digest] = name or None
    return bad


def blocklist_match(hashes: Hashes, blocklist: dict[str, str | None]) -> tuple[str, str | None] | None:
    """Return (algorithm, name) for the first blocklisted hash, else None."""
    for algo, digest in hashes.items():
        key = digest.lower()
        if key in blocklist:
            return algo, blocklist[key]
    return None


def blocklist_hit(hashes: Hashes, blocklist: dict[str, str | None]) -> str | None:
    """Return the algorithm whose hash is blocklisted, else None."""
    match = blocklist_match(hashes, blocklist)
    return match[0] if match else None


# --------------------------------------------------------------------------
# HMAC signing of manifests
# --------------------------------------------------------------------------


def _get_hmac_key() -> bytes | None:
    value = os.environ.get(HMAC_ENV_VAR)
    return value.encode("utf-8") if value else None


def _signing_payload(manifest: Manifest) -> bytes:
    body = {"created_utc": manifest["created_utc"], "root": manifest["root"], "files": manifest["files"]}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: Manifest, key: bytes) -> str:
    """HMAC-SHA256 (hex) over the canonical JSON of created_utc, root and files."""
    return hmac.new(key, _signing_payload(manifest), hashlib.sha256).hexdigest()


def verify_signature(manifest: Manifest, key: bytes) -> bool:
    """Constant-time check of a manifest's stored signature. Malformed -> False."""
    signature = manifest.get("signature")
    if not isinstance(signature, dict) or signature.get("algo") != HMAC_ALGO_NAME:
        return False
    stored = signature.get("value")
    if not isinstance(stored, str):
        return False
    try:
        expected = sign_manifest(manifest, key)
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(expected.encode("utf-8"), stored.encode("utf-8"))


# --------------------------------------------------------------------------
# Baseline manifest (file integrity monitoring)
# --------------------------------------------------------------------------


def build_manifest(
    root: Path,
    *,
    follow_symlinks: bool = False,
    excludes: Sequence[str] = (),
    errors: list[str] | None = None,
    skipped_symlinks: list[Path] | None = None,
    show_progress: bool = False,
) -> Manifest:
    """Hash every file under root into a baseline manifest dict.

    Unreadable files are listed in ``errors`` (as ``"path: reason"``) and left
    out of the manifest. If no ``errors`` list is given, OSError propagates.
    """
    files = iter_files([root], follow_symlinks=follow_symlinks, excludes=excludes, skipped_symlinks=skipped_symlinks)
    entries: dict[str, dict[str, Any]] = {}
    progress = Progress(len(files), show_progress)
    try:
        for file_path in files:
            rel = str(file_path.relative_to(root))
            try:
                stat = file_path.stat()
                digest = hash_file(file_path, ("sha256",))["sha256"]
            except OSError as exc:
                if errors is None:
                    raise
                errors.append(f"{rel}: {_err_text(exc)}")
            else:
                entries[rel] = {"sha256": digest, "size": stat.st_size, "mtime_ns": stat.st_mtime_ns}
            progress.advance()
    finally:
        progress.close()
    return {
        "tool": "file-hash-checker",
        "version": __version__,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "files": entries,
    }


def check_manifest(
    manifest: Manifest,
    *,
    root_override: Path | None = None,
    quick: bool = False,
    follow_symlinks: bool = False,
    excludes: Sequence[str] = (),
    skipped_symlinks: list[Path] | None = None,
    show_progress: bool = False,
) -> CheckResult:
    """Compare the current state of the root directory against the baseline.

    The root is ``root_override`` if given, else ``manifest['root']``. In quick
    mode a file with a stored ``mtime_ns`` is compared by size and mtime only
    (no hashing); entries without ``mtime_ns`` (v2.0.0 manifests) are hashed.

    Returns {"ok", "modified", "missing", "new", "errors"} lists.
    """
    root = root_override if root_override is not None else Path(manifest["root"])
    baseline: dict[str, dict[str, Any]] = manifest["files"]
    current: dict[str, Path] = {}
    if root.is_dir():
        found = iter_files(
            [root], follow_symlinks=follow_symlinks, excludes=excludes, skipped_symlinks=skipped_symlinks
        )
        current = {str(path.relative_to(root)): path for path in found}

    result: CheckResult = {"ok": [], "modified": [], "missing": [], "new": [], "errors": []}
    to_hash = 0 if quick else sum(1 for rel in baseline if rel in current)
    progress = Progress(to_hash, show_progress)
    try:
        for rel, info in baseline.items():
            file_path = current.get(rel)
            if file_path is None:
                result["missing"].append(rel)
                continue
            try:
                if quick and "mtime_ns" in info:
                    stat = file_path.stat()
                    same = stat.st_size == info.get("size") and stat.st_mtime_ns == info["mtime_ns"]
                else:
                    same = hash_file(file_path, ("sha256",))["sha256"] == info["sha256"]
                    progress.advance()
            except OSError as exc:
                result["errors"].append(f"{rel}: {_err_text(exc)}")
                continue
            result["ok" if same else "modified"].append(rel)
    finally:
        progress.close()
    result["new"] = [rel for rel in current if rel not in baseline]
    return result


# --------------------------------------------------------------------------
# Duplicates and coreutils checksum files
# --------------------------------------------------------------------------


def find_duplicate_groups(digests: Sequence[tuple[Path, int, Hashes]], algo: str) -> list[tuple[str, int, list[Path]]]:
    """Group files by digest; return (digest, size, files) for groups of 2+."""
    groups: dict[str, list[tuple[Path, int]]] = {}
    for file_path, size, hashes in digests:
        groups.setdefault(hashes[algo], []).append((file_path, size))
    return [(digest, members[0][1], [m[0] for m in members]) for digest, members in groups.items() if len(members) > 1]


def write_checksums(digests: Sequence[tuple[Path, int, Hashes]], algo: str, output_path: Path) -> None:
    """Write a coreutils-style file: ``<hex>␣␣<path>`` per line, LF line endings."""
    with open(output_path, "w", encoding="utf-8", newline="\n") as handle:
        for file_path, _size, hashes in digests:
            handle.write(f"{hashes[algo]}  {file_path.as_posix()}\n")


_CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]+) [ *](.+)$")


def parse_checksum_line(line: str) -> tuple[str, str, str] | None:
    """Parse ``hash␣␣path`` or ``hash␣*path``; return (algorithm, hash, path) or None."""
    match = _CHECKSUM_LINE.match(line)
    if not match:
        return None
    digest = match.group(1).lower()
    algo = detect_algorithm(digest)
    if algo is None:
        return None
    return algo, digest, match.group(2)


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def print_file_result(
    file_path: Path | str,
    hashes: Hashes,
    hit_algo: str | None,
    hit_name: str | None = None,
    *,
    virustotal: bool = True,
    show_hashes: bool = True,
) -> None:
    print(f"\n== {file_path} ==")
    if show_hashes:
        for algo, digest in hashes.items():
            print(f"{algo.upper():9} {digest}")
        if virustotal and "sha256" in hashes:
            print(f"VirusTotal  https://www.virustotal.com/gui/file/{hashes['sha256']}")
    if hit_algo:
        if hit_name:
            print(f"!! BLOCKLIST MATCH ({hit_algo.upper()}) — {hit_name}")
        else:
            print(
                f"!! BLOCKLIST MATCH ({hit_algo.upper()}) — known-bad hash, treat as malicious until proven otherwise"
            )


def write_report(records: list[dict[str, Any]], output_path: Path) -> None:
    """Write scan records to .json, .csv, or .txt based on extension."""
    suffix = output_path.suffix.lower()
    if suffix == ".json":
        output_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    elif suffix == ".csv":
        fieldnames = ["file", "size", "algorithm", "hash", "blocklist_match", "blocklist_name"]
        with open(output_path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for record in records:
                for algo, digest in record["hashes"].items():
                    writer.writerow(
                        {
                            "file": record["file"],
                            "size": record["size"],
                            "algorithm": algo,
                            "hash": digest,
                            "blocklist_match": record["blocklist_match"] or "",
                            "blocklist_name": record.get("blocklist_name") or "",
                        }
                    )
    else:  # plain text
        lines = []
        for record in records:
            lines.append(f"== {record['file']} ({record['size']} bytes) ==")
            for algo, digest in record["hashes"].items():
                lines.append(f"{algo.upper():9} {digest}")
            if record["blocklist_match"]:
                name = record.get("blocklist_name")
                lines.append(
                    f"!! BLOCKLIST MATCH ({record['blocklist_match'].upper()})" + (f" — {name}" if name else "")
                )
            lines.append("")
        output_path.write_text("\n".join(lines), encoding="utf-8")


def write_check_report(
    result: CheckResult, output_path: Path, *, manifest: Manifest, root: Path, signed: bool, quick: bool
) -> None:
    """Write --check results: JSON if the path ends in .json, otherwise CSV."""
    if output_path.suffix.lower() == ".json":
        payload: dict[str, Any] = {
            "tool": "file-hash-checker",
            "version": __version__,
            "root": str(root),
            "created_utc": manifest["created_utc"],
            "signature": "valid" if signed else "unsigned",
            "quick": quick,
            **result,
        }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return
    with open(output_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["status", "file"])
        for status, key in (
            ("OK", "ok"),
            ("MODIFIED", "modified"),
            ("MISSING", "missing"),
            ("NEW", "new"),
            ("ERROR", "errors"),
        ):
            for item in result[key]:
                writer.writerow([status, item])


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hash_checker",
        description="File Integrity & Hash Checker — hash, verify, baseline and blocklist-check files.",
        epilog=(
            "Directory walks skip .git, __pycache__, .venv and node_modules by default; "
            "--exclude adds to that list. MD5/SHA-1 are for integrity and IOC matching only."
        ),
    )
    parser.add_argument("paths", nargs="*", help="File(s) or directory(ies) to hash. Omit to be prompted.")
    parser.add_argument(
        "--algo",
        action="append",
        choices=SUPPORTED_ALGOS,
        help="Hash algorithm to compute (repeatable). Default: md5, sha1, sha256.",
    )
    parser.add_argument(
        "--verify",
        metavar="HASH",
        help="Verify the single given file against this known hash "
        "(algorithm auto-detected by length, or set with --algo, e.g. for sha3_256).",
    )
    parser.add_argument(
        "--verify-file", metavar="CHECKSUMS", help="Verify a coreutils-style checksum file (sha256sum, md5sum, ...)."
    )
    parser.add_argument(
        "--checksums",
        metavar="FILE",
        help="Also write a sha256sum-format checksum file (SHA-256, or the single --algo given).",
    )
    parser.add_argument(
        "--baseline", metavar="MANIFEST.json", help="Write a baseline manifest for the given directory."
    )
    parser.add_argument(
        "--sign",
        action="store_true",
        help=f"With --baseline: sign the manifest with HMAC-SHA256 using the key in ${HMAC_ENV_VAR}.",
    )
    parser.add_argument(
        "--check",
        metavar="MANIFEST.json",
        help="Check a directory against a baseline manifest; reports modified/missing/new files.",
    )
    parser.add_argument(
        "--root", metavar="DIR", help="With --check: check DIR instead of the root stored in the manifest."
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="With --check: compare size and mtime only, without hashing (a heuristic; can be evaded).",
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="With --check: fail (exit 1) if the manifest is not signed.",
    )
    parser.add_argument(
        "--blocklist",
        metavar="FILE",
        help="Text file of known-bad hashes (bare hash, 'hash,name' or 'hash  name' per line).",
    )
    parser.add_argument("--find-duplicates", action="store_true", help="Report groups of identical files (scan mode).")
    parser.add_argument("--text", metavar="STRING", help="Hash this text (UTF-8) instead of files.")
    parser.add_argument(
        "--exclude", metavar="GLOB", action="append", help="Skip files/dirs matching GLOB (repeatable)."
    )
    parser.add_argument(
        "--follow-symlinks", action="store_true", help="Follow symlinks during directory walks (default: skip them)."
    )
    parser.add_argument("--output", metavar="FILE", help="Also write results to this file (.json, .csv, or .txt).")
    parser.add_argument(
        "--quiet", action="store_true", help="Scan/check: print only findings and errors (nothing when clean)."
    )
    parser.add_argument("--no-progress", action="store_true", help="Never show the stderr progress line.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    modes = [bool(args.check), bool(args.verify_file), args.text is not None, bool(args.baseline), bool(args.verify)]
    if sum(modes) > 1:
        parser.error("choose only one of --check, --verify-file, --text, --baseline, --verify")
    if (args.checksums or args.find_duplicates) and any(modes):
        parser.error("--checksums and --find-duplicates only work in scan mode")
    if args.sign and not args.baseline:
        parser.error("--sign requires --baseline")
    if (args.quick or args.root or args.require_signature) and not args.check:
        parser.error("--quick, --root and --require-signature require --check")
    if args.text is not None and args.paths:
        parser.error("--text does not take path arguments")
    return args


def _harden_output() -> None:
    """Never crash on characters a legacy console encoding cannot show."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError, TypeError):
                reconfigure(errors="replace")


def _show_progress(args: argparse.Namespace) -> bool:
    return not (args.no_progress or args.quiet)


def _note_symlinks(skipped: list[Path], quiet: bool) -> None:
    if skipped and not quiet:
        print(f"[i] Skipped {len(skipped)} symlink(s) — use --follow-symlinks to include them.", file=sys.stderr)


def _checksum_algo(args: argparse.Namespace) -> str:
    """SHA-256 unless exactly one --algo was given."""
    return str(args.algo[0]) if args.algo and len(args.algo) == 1 else "sha256"


def _load_manifest(manifest_path: Path) -> Manifest | None:
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"[-] Could not read manifest {manifest_path}: {exc}", file=sys.stderr)
        return None
    valid = (
        isinstance(data, dict)
        and "root" in data
        and "created_utc" in data
        and isinstance(data.get("files"), dict)
        and all(isinstance(v, dict) and "sha256" in v for v in data["files"].values())
    )
    if not valid:
        print(f"[-] {manifest_path} is not a valid file-hash-checker manifest.", file=sys.stderr)
        return None
    manifest: Manifest = data
    return manifest


def _run_check(args: argparse.Namespace) -> int:
    manifest_path = Path(args.check)
    if not manifest_path.is_file():
        print(f"[-] Manifest not found: {manifest_path}", file=sys.stderr)
        return 2
    manifest = _load_manifest(manifest_path)
    if manifest is None:
        return 2

    signed = "signature" in manifest
    key = _get_hmac_key()
    if signed:
        if key is None:
            print(f"[-] This manifest is signed; set ${HMAC_ENV_VAR} to the signing key to check it.", file=sys.stderr)
            return 2
        if not verify_signature(manifest, key):
            print("SIGNATURE INVALID — this manifest may have been tampered with; results are not trustworthy.")
            return 1
    elif args.require_signature:
        print("SIGNATURE MISSING — --require-signature was given but this manifest is not signed.")
        return 1
    elif key is not None:
        print(
            f"[!] Warning: ${HMAC_ENV_VAR} is set but this manifest is unsigned; "
            "anyone who can edit it can hide changes. Use --require-signature to insist on a signature.",
            file=sys.stderr,
        )

    root_override: Path | None = None
    if args.root:
        root_override = Path(args.root)
        if not root_override.is_dir():
            print(f"[-] --root is not a directory: {root_override}", file=sys.stderr)
            return 2
    root = root_override if root_override is not None else Path(manifest["root"])

    skipped: list[Path] = []
    result = check_manifest(
        manifest,
        root_override=root_override,
        quick=args.quick,
        follow_symlinks=args.follow_symlinks,
        excludes=args.exclude or [],
        skipped_symlinks=skipped,
        show_progress=_show_progress(args),
    )
    problems = len(result["modified"]) + len(result["missing"]) + len(result["new"])
    errors = result["errors"]
    anything = bool(problems or errors)

    if not args.quiet:
        print(f"Baseline check of {root} (created {manifest['created_utc']}):")
        if root_override is not None:
            print(f"  Root overridden with --root (manifest stored: {manifest['root']})")
        if signed:
            print(f"  Signature valid ({HMAC_ALGO_NAME})")
        print(f"  OK       {len(result['ok'])} file(s) unchanged")
    for label, key_name in (("MODIFIED", "modified"), ("MISSING", "missing"), ("NEW", "new"), ("ERROR", "errors")):
        for item in result[key_name]:
            print(f"  {label:9} {item}")
    if errors:
        print(f"\n[!] {len(errors)} file(s) could not be read.")
    if problems:
        print(f"\n[!] {problems} difference(s) found.")
    elif not errors and not args.quiet:
        print("\n[+] All files match the baseline.")
    if args.quick and not (args.quiet and not anything):
        print(
            "[i] Quick mode is a heuristic: it compares size and mtime only, "
            "so a same-size edit with a preserved timestamp can evade it."
        )
    _note_symlinks(skipped, args.quiet)

    if args.output:
        write_check_report(result, Path(args.output), manifest=manifest, root=root, signed=signed, quick=args.quick)
        if not args.quiet:
            print(f"[+] Report written to {args.output}")
    return 1 if anything else 0


def _run_baseline(args: argparse.Namespace, paths: list[str]) -> int:
    root = Path(paths[0])
    if not root.is_dir():
        print(f"[-] Baseline needs a directory, got: {root}", file=sys.stderr)
        return 2
    key: bytes | None = None
    if args.sign:
        key = _get_hmac_key()
        if key is None:
            print(f"[-] --sign needs a key: set the ${HMAC_ENV_VAR} environment variable.", file=sys.stderr)
            return 2
    errors: list[str] = []
    skipped: list[Path] = []
    manifest = build_manifest(
        root,
        follow_symlinks=args.follow_symlinks,
        excludes=args.exclude or [],
        errors=errors,
        skipped_symlinks=skipped,
        show_progress=_show_progress(args),
    )
    if key is not None:
        manifest["signature"] = {"algo": HMAC_ALGO_NAME, "value": sign_manifest(manifest, key)}
    out = Path(args.baseline)
    try:
        out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[-] Could not write baseline {out}: {_err_text(exc)}", file=sys.stderr)
        return 2
    signed_note = f", signed ({HMAC_ALGO_NAME})" if key is not None else ""
    print(f"[+] Baseline written to {out} — {len(manifest['files'])} file(s) hashed{signed_note}.")
    for item in errors:
        print(f"[!] Could not read {item}", file=sys.stderr)
    if errors:
        print(f"[!] {len(errors)} file(s) could not be read.")
    _note_symlinks(skipped, False)
    return 1 if errors else 0


def _load_blocklist_arg(args: argparse.Namespace) -> tuple[dict[str, str | None], bool]:
    """Return (blocklist, ok). ok is False if the file could not be read."""
    if not args.blocklist:
        return {}, True
    blocklist_path = Path(args.blocklist)
    if not blocklist_path.is_file():
        print(f"[-] Blocklist not found: {blocklist_path}", file=sys.stderr)
        return {}, False
    try:
        return load_blocklist(blocklist_path), True
    except (OSError, UnicodeDecodeError) as exc:
        print(f"[-] Could not read blocklist {blocklist_path}: {exc}", file=sys.stderr)
        return {}, False


def _run_verify(args: argparse.Namespace, paths: list[str]) -> int:
    skipped: list[Path] = []
    files = iter_files(
        paths, follow_symlinks=args.follow_symlinks, excludes=args.exclude or [], skipped_symlinks=skipped
    )
    if not files:
        print("[-] No files to process.", file=sys.stderr)
        return 2
    if len(files) != 1:
        print("[-] --verify works on exactly one file.", file=sys.stderr)
        return 2
    expected = args.verify.strip().lower()
    algo: str | None
    if args.algo:
        if len(args.algo) != 1:
            print("[-] --verify takes at most one --algo.", file=sys.stderr)
            return 2
        algo = args.algo[0]
        if len(expected) != hashlib.new(str(algo)).digest_size * 2:
            print(
                f"[-] That hash is {len(expected)} characters long, which does not fit {str(algo).upper()}.",
                file=sys.stderr,
            )
            return 2
    else:
        algo = detect_algorithm(expected)
        if algo is None:
            print(
                "[-] Could not detect hash algorithm from its length "
                "(expected MD5/SHA-1/SHA-256/SHA-512; use --algo for SHA3-256 or BLAKE2b).",
                file=sys.stderr,
            )
            return 2
    try:
        actual = hash_file(files[0], (algo,))[algo]
    except OSError as exc:
        print(f"[-] Could not read {files[0]}: {_err_text(exc)}", file=sys.stderr)
        return 2
    print(f"File     {files[0]}")
    print(f"Expected {algo.upper()}: {expected}")
    print(f"Actual   {algo.upper()}: {actual}")
    if actual == expected:
        print("[+] MATCH — file integrity verified.")
        return 0
    print("[-] MISMATCH — file differs from the known-good hash.")
    return 1


def _run_verify_file(args: argparse.Namespace) -> int:
    sums_path = Path(args.verify_file)
    try:
        text = sums_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"[-] Could not read checksum file {sums_path}: {exc}", file=sys.stderr)
        return 2
    ok = failed = missing = malformed = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parsed = parse_checksum_line(line)
        if parsed is None:
            malformed += 1
            print(f"[!] {sums_path}:{lineno}: improperly formatted checksum line, skipped", file=sys.stderr)
            continue
        algo, expected, rel = parsed
        target = Path(rel)
        if not target.is_file():
            print(f"{rel}: MISSING")
            missing += 1
            continue
        try:
            actual = hash_file(target, (algo,))[algo]
        except OSError as exc:
            print(f"{rel}: FAILED")
            print(f"[!] {rel}: could not be read ({_err_text(exc)})", file=sys.stderr)
            failed += 1
            continue
        if actual == expected:
            print(f"{rel}: OK")
            ok += 1
        else:
            print(f"{rel}: FAILED")
            failed += 1
    if ok + failed + missing == 0:
        print(f"[-] No properly formatted checksum lines found in {sums_path}.", file=sys.stderr)
        return 2
    summary = f"{ok} OK, {failed} FAILED, {missing} MISSING"
    if malformed:
        summary += f", {malformed} malformed line(s) skipped"
    print(f"\n{'[-]' if failed or missing else '[+]'} {summary}.")
    return 1 if failed or missing else 0


def _make_record(label: str, size: int, hashes: Hashes, match: tuple[str, str | None] | None) -> dict[str, Any]:
    return {
        "file": label,
        "size": size,
        "hashes": hashes,
        "blocklist_match": match[0] if match else None,
        "blocklist_name": match[1] if match else None,
    }


def _run_text(args: argparse.Namespace, algorithms: tuple[str, ...], blocklist: dict[str, str | None]) -> int:
    data = str(args.text).encode("utf-8", errors="surrogateescape")
    hashes = hash_bytes(data, algorithms)
    match = blocklist_match(hashes, blocklist) if blocklist else None
    print_file_result("text input", hashes, match[0] if match else None, match[1] if match else None, virustotal=False)
    if args.output:
        write_report([_make_record("(text input)", len(data), hashes, match)], Path(args.output))
        print(f"[+] Report written to {args.output}")
    return 1 if match else 0


def _run_scan(
    args: argparse.Namespace, paths: list[str], algorithms: tuple[str, ...], blocklist: dict[str, str | None]
) -> int:
    skipped: list[Path] = []
    files = iter_files(
        paths, follow_symlinks=args.follow_symlinks, excludes=args.exclude or [], skipped_symlinks=skipped
    )
    if not files:
        _note_symlinks(skipped, args.quiet)
        print("[-] No files to process.", file=sys.stderr)
        return 2

    # Extra algorithms (for --checksums / --find-duplicates) are computed in the same read pass.
    needed = [_checksum_algo(args)] if (args.checksums or args.find_duplicates) else []
    compute = tuple(dict.fromkeys((*algorithms, *needed)))

    # Phase 1: hash everything (progress line on stderr), phase 2: print in file order.
    outcomes: list[tuple[Path, Hashes | None, int, str]] = []
    progress = Progress(len(files), _show_progress(args))
    try:
        for file_path in files:
            try:
                size = file_path.stat().st_size
                computed = hash_file(file_path, compute)
            except OSError as exc:
                outcomes.append((file_path, None, 0, _err_text(exc)))
            else:
                outcomes.append((file_path, computed, size, ""))
            progress.advance()
    finally:
        progress.close()

    records: list[dict[str, Any]] = []
    digests: list[tuple[Path, int, Hashes]] = []
    hits = 0
    read_errors = 0
    for file_path, full, size, error in outcomes:
        if full is None:
            read_errors += 1
            print(f"\n== {file_path} ==\n[!] Could not read file: {error}", file=sys.stderr)
            continue
        shown = {algo: full[algo] for algo in algorithms}
        match = blocklist_match(shown, blocklist) if blocklist else None
        hits += 1 if match else 0
        if not args.quiet or match:
            print_file_result(
                file_path, shown, match[0] if match else None, match[1] if match else None, show_hashes=not args.quiet
            )
        records.append(_make_record(str(file_path), size, shown, match))
        digests.append((file_path, size, full))

    if not args.quiet or hits or read_errors:
        print(f"\n[+] {len(records)} file(s) hashed" + (f", {hits} blocklist match(es)." if blocklist else "."))
    if read_errors:
        print(f"[!] {read_errors} file(s) could not be read.")
    _note_symlinks(skipped, args.quiet)

    if args.find_duplicates:
        algo = _checksum_algo(args)
        groups = find_duplicate_groups(digests, algo)
        if groups:
            print(f"\nDuplicate files ({algo.upper()}):")
            wasted = 0
            for digest, size, members in groups:
                wasted += size * (len(members) - 1)
                print(f"  {digest}  ({len(members)} files, {size} bytes each)")
                for member in members:
                    print(f"    {member}")
            print(f"\n[+] {len(groups)} duplicate group(s), {wasted} byte(s) wasted.")
        elif not args.quiet:
            print("\n[+] No duplicate files found.")

    if args.checksums:
        write_checksums(digests, _checksum_algo(args), Path(args.checksums))
        if not args.quiet:
            print(f"[+] Checksums written to {args.checksums} ({_checksum_algo(args).upper()})")
    if args.output:
        write_report(records, Path(args.output))
        if not args.quiet:
            print(f"[+] Report written to {args.output}")
    return 1 if hits or read_errors else 0


def main(argv: Sequence[str] | None = None) -> int:
    _harden_output()
    args = parse_args(argv)
    algorithms = tuple(args.algo) if args.algo else DEFAULT_ALGOS

    if args.check:
        return _run_check(args)
    if args.verify_file:
        return _run_verify_file(args)
    if args.text is not None:
        blocklist, ok = _load_blocklist_arg(args)
        return _run_text(args, algorithms, blocklist) if ok else 2

    paths = list(args.paths)
    if not paths:
        try:
            entered = input("Enter file or directory path: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[-] No input received.", file=sys.stderr)
            return 2
        if not entered:
            print("[-] No path given.", file=sys.stderr)
            return 2
        paths = [entered]

    if args.baseline:
        return _run_baseline(args, paths)

    blocklist, ok = _load_blocklist_arg(args)
    if not ok:
        return 2
    if args.verify:
        return _run_verify(args, paths)
    return _run_scan(args, paths, algorithms, blocklist)


if __name__ == "__main__":
    sys.exit(main())
