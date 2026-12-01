"""Tests for hash_checker (pytest; the tool itself is standard library only)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hash_checker as hc  # noqa: E402

# Known test vectors.
ABC_MD5 = "900150983cd24fb0d6963f7d28e17f72"
ABC_SHA1 = "a9993e364706816aba3e25717850c26c9cd0d89d"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
KEY_ENV = hc.HMAC_ENV_VAR


def _symlinks_work() -> bool:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.symlink(Path(tmp) / "target", Path(tmp) / "link")
        except (OSError, NotImplementedError):
            return False
    return True


needs_symlinks = pytest.mark.skipif(not _symlinks_work(), reason="symlinks not permitted on this platform")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "watch"
    (root / "sub").mkdir(parents=True)
    (root / "one.txt").write_bytes(b"one")
    (root / "sub" / "two.txt").write_bytes(b"two")
    return root


def run(capsys: pytest.CaptureFixture[str], *argv: str | Path) -> tuple[int, str, str]:
    code = hc.main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# ---------------------------------------------------------------- hashing


def test_known_vectors_abc(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    hashes = hc.hash_file(f, ("md5", "sha1", "sha256"))
    assert hashes == {"md5": ABC_MD5, "sha1": ABC_SHA1, "sha256": ABC_SHA256}


def test_empty_file_vectors(tmp_path: Path) -> None:
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")
    hashes = hc.hash_file(f, ("md5", "sha256"))
    assert hashes["md5"] == EMPTY_MD5
    assert hashes["sha256"] == EMPTY_SHA256


def test_large_file_chunked_and_all_algorithms(tmp_path: Path) -> None:
    data = b"A" * (hc.CHUNK_SIZE * 2 + 123)
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    hashes = hc.hash_file(f)
    for algo in hc.SUPPORTED_ALGOS:
        assert hashes[algo] == hashlib.new(algo, data).hexdigest()


def test_detect_algorithm() -> None:
    assert hc.detect_algorithm(ABC_MD5) == "md5"
    assert hc.detect_algorithm(ABC_SHA1) == "sha1"
    assert hc.detect_algorithm(ABC_SHA256) == "sha256"
    assert hc.detect_algorithm("xyz") is None


def test_eicar_sample_hashes() -> None:
    sample = Path(__file__).resolve().parent.parent / "samples" / "eicar.com"
    if not sample.exists():  # some antivirus products quarantine the EICAR test file
        pytest.skip("samples/eicar.com not present (quarantined by antivirus?)")
    assert sample.stat().st_size == 68
    hashes = hc.hash_file(sample, ("md5", "sha256"))
    assert hashes == {"md5": EICAR_MD5, "sha256": EICAR_SHA256}


# ---------------------------------------------------------------- --verify


def test_verify_match_and_mismatch(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    assert hc.main([str(f), "--verify", ABC_SHA256]) == 0
    assert hc.main([str(f), "--verify", EMPTY_SHA256]) == 1


def test_verify_with_explicit_algo_sha3_256(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    sha3 = hashlib.sha3_256(b"abc").hexdigest()
    assert hc.main([str(f), "--verify", sha3, "--algo", "sha3_256"]) == 0
    assert hc.main([str(f), "--verify", sha3]) == 1  # length auto-detect still reads 64 hex as SHA-256


def test_verify_usage_errors(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    assert hc.main([str(f), "--verify", "abc123"]) == 2  # unknown length
    assert hc.main([str(f), "--verify", ABC_MD5, "--algo", "sha256"]) == 2  # length does not fit algo
    assert hc.main([str(f), "--verify", ABC_SHA256, "--algo", "md5", "--algo", "sha256"]) == 2


# ---------------------------------------------------------------- baseline / check


def test_manifest_entries_have_sha256_size_mtime(tree: Path) -> None:
    manifest = hc.build_manifest(tree)
    entry = manifest["files"]["one.txt"]
    assert entry["sha256"] == hashlib.sha256(b"one").hexdigest()
    assert entry["size"] == 3
    assert isinstance(entry["mtime_ns"], int)


def test_check_clean_and_buckets(tree: Path) -> None:
    manifest = hc.build_manifest(tree)
    assert len(hc.check_manifest(manifest)["ok"]) == 2
    (tree / "one.txt").write_bytes(b"tampered")
    (tree / "sub" / "two.txt").unlink()
    (tree / "three.txt").write_bytes(b"three")
    result = hc.check_manifest(manifest)
    assert result["modified"] == ["one.txt"]
    assert result["missing"] == [str(Path("sub") / "two.txt")]
    assert result["new"] == ["three.txt"]


def test_baseline_check_cli_exit_codes(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "base.json"
    assert run(capsys, tree, "--baseline", manifest)[0] == 0
    assert run(capsys, "--check", manifest)[0] == 0
    (tree / "one.txt").write_bytes(b"changed")
    code, out, _ = run(capsys, "--check", manifest)
    assert code == 1
    assert "MODIFIED" in out and "one.txt" in out


def test_check_bad_inputs_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, "--check", tmp_path / "nope.json")[0] == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert run(capsys, "--check", bad)[0] == 2
    bad.write_text('{"hello": 1}', encoding="utf-8")
    assert run(capsys, "--check", bad)[0] == 2
    assert run(capsys, tmp_path / "missing_dir", "--baseline", tmp_path / "m.json")[0] == 2


def test_v1_manifest_still_checks(tree: Path) -> None:
    manifest = hc.build_manifest(tree)
    for entry in manifest["files"].values():
        del entry["mtime_ns"]
    assert len(hc.check_manifest(manifest)["ok"]) == 2
    (tree / "one.txt").write_bytes(b"changed")
    assert hc.check_manifest(manifest)["modified"] == ["one.txt"]


def test_root_override(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "base.json"
    assert run(capsys, tree, "--baseline", manifest)[0] == 0
    moved = tmp_path / "moved"
    shutil.copytree(tree, moved)
    shutil.rmtree(tree)
    assert run(capsys, "--check", manifest)[0] == 1  # stored root is gone
    assert run(capsys, "--check", manifest, "--root", moved)[0] == 0
    assert run(capsys, "--check", manifest, "--root", tmp_path / "nowhere")[0] == 2


# ---------------------------------------------------------------- signed baselines


def test_signed_baseline_valid(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(KEY_ENV, "demo-key")
    manifest = tmp_path / "sig.json"
    assert run(capsys, tree, "--baseline", manifest, "--sign")[0] == 0
    saved = json.loads(manifest.read_text(encoding="utf-8"))
    assert saved["signature"]["algo"] == "HMAC-SHA256"
    assert len(saved["signature"]["value"]) == 64
    code, out, _ = run(capsys, "--check", manifest)
    assert code == 0 and "Signature valid" in out


def test_signed_manifest_tamper_is_rejected(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(KEY_ENV, "demo-key")
    manifest = tmp_path / "sig.json"
    run(capsys, tree, "--baseline", manifest, "--sign")
    text = manifest.read_text(encoding="utf-8")
    digest = hashlib.sha256(b"one").hexdigest()
    flipped = ("0" if digest[0] != "0" else "1") + digest[1:]
    manifest.write_text(text.replace(digest, flipped), encoding="utf-8")
    code, out, _ = run(capsys, "--check", manifest)
    assert code == 1
    assert "SIGNATURE INVALID" in out
    assert "OK " not in out and "MODIFIED" not in out  # contents are not trusted or compared


def test_signed_manifest_wrong_key_is_rejected(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(KEY_ENV, "key-one")
    manifest = tmp_path / "sig.json"
    run(capsys, tree, "--baseline", manifest, "--sign")
    monkeypatch.setenv(KEY_ENV, "key-two")
    assert run(capsys, "--check", manifest)[0] == 1


def test_missing_key_exit_2(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(KEY_ENV, raising=False)
    manifest = tmp_path / "sig.json"
    assert run(capsys, tree, "--baseline", manifest, "--sign")[0] == 2
    assert not manifest.exists()
    monkeypatch.setenv(KEY_ENV, "k")
    run(capsys, tree, "--baseline", manifest, "--sign")
    monkeypatch.delenv(KEY_ENV)
    code, _, err = run(capsys, "--check", manifest)
    assert code == 2 and KEY_ENV in err


def test_unsigned_manifest_unchanged_and_require_signature(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(KEY_ENV, raising=False)
    manifest = tmp_path / "plain.json"
    run(capsys, tree, "--baseline", manifest)
    assert "signature" not in json.loads(manifest.read_text(encoding="utf-8"))
    assert run(capsys, "--check", manifest)[0] == 0
    code, out, _ = run(capsys, "--check", manifest, "--require-signature")
    assert code == 1 and "SIGNATURE MISSING" in out
    monkeypatch.setenv(KEY_ENV, "k")
    code, _, err = run(capsys, "--check", manifest)  # still works, but warns about a possible stripped signature
    assert code == 0 and "unsigned" in err


# ---------------------------------------------------------------- --quick


def test_quick_flags_mtime_change_without_hashing(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "base.json"
    run(capsys, tree, "--baseline", manifest)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("quick mode must not hash")

    monkeypatch.setattr(hc, "hash_file", boom)
    code, out, _ = run(capsys, "--check", manifest, "--quick")
    assert code == 0 and "heuristic" in out
    target = tree / "one.txt"
    st = target.stat()
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    code, out, _ = run(capsys, "--check", manifest, "--quick")
    assert code == 1 and "MODIFIED" in out and "one.txt" in out


def test_quick_with_old_manifest_falls_back_to_hashing(tree: Path) -> None:
    manifest = hc.build_manifest(tree)
    for entry in manifest["files"].values():
        del entry["mtime_ns"]
    (tree / "one.txt").write_bytes(b"ONE")  # same size, different content
    assert hc.check_manifest(manifest, quick=True)["modified"] == ["one.txt"]


# ---------------------------------------------------------------- checksums


def test_checksums_roundtrip_and_tamper(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sums = tmp_path / "sums.sha256"
    assert run(capsys, tree, "--checksums", sums)[0] == 0
    lines = sums.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(line[64:66] == "  " for line in lines)
    code, out, _ = run(capsys, "--verify-file", sums)
    assert code == 0 and out.count(": OK") == 2
    (tree / "one.txt").write_bytes(b"tampered")
    code, out, _ = run(capsys, "--verify-file", sums)
    assert code == 1 and "one.txt: FAILED" in out


def test_checksums_single_algo_is_used(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sums = tmp_path / "sums.md5"
    run(capsys, tree / "one.txt", "--checksums", sums, "--algo", "md5")
    assert sums.read_text(encoding="utf-8").split()[0] == hashlib.md5(b"one").hexdigest()  # noqa: S324
    assert run(capsys, "--verify-file", sums)[0] == 0


def test_checksums_with_algos_that_exclude_sha256(
    tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sums = tmp_path / "sums.sha256"
    code, out, _ = run(capsys, tree / "one.txt", "--algo", "md5", "--algo", "sha512", "--checksums", sums)
    assert code == 0 and "VirusTotal" not in out  # SHA-256 was computed for the file only, not shown
    assert sums.read_text(encoding="utf-8").split()[0] == hashlib.sha256(b"one").hexdigest()


def test_verify_file_star_marker_missing_and_malformed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.bin"
    good.write_bytes(b"abc")
    sums = tmp_path / "sums.txt"
    sums.write_text(
        f"{ABC_SHA256} *{good}\nnot a checksum line\n{ABC_SHA256}  {tmp_path / 'gone.bin'}\n", encoding="utf-8"
    )
    code, out, err = run(capsys, "--verify-file", sums)
    assert code == 1
    assert f"{good}: OK" in out and "gone.bin: MISSING" in out
    assert "1 malformed" in out and "improperly formatted" in err


def test_verify_file_input_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, "--verify-file", tmp_path / "absent.txt")[0] == 2
    empty = tmp_path / "empty.txt"
    empty.write_text("garbage only\n", encoding="utf-8")
    assert run(capsys, "--verify-file", empty)[0] == 2


# ---------------------------------------------------------------- blocklist


def test_load_blocklist_formats(tmp_path: Path) -> None:
    bl = tmp_path / "bad.txt"
    bl.write_text(
        f"# comment\n{ABC_SHA256}\n{ABC_MD5},Some Family  # trailing\n{ABC_SHA1}  Two Space Name\n\n", encoding="utf-8"
    )
    loaded = hc.load_blocklist(bl)
    assert loaded[ABC_SHA256] is None
    assert loaded[ABC_MD5] == "Some Family"
    assert loaded[ABC_SHA1] == "Two Space Name"
    assert hc.blocklist_hit({"sha256": ABC_SHA256}, loaded) == "sha256"
    assert hc.blocklist_hit({"sha256": EMPTY_SHA256}, loaded) is None


def test_blocklist_bare_named_and_miss(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    bare = tmp_path / "bare.txt"
    bare.write_text(ABC_SHA256 + "\n", encoding="utf-8")
    code, out, _ = run(capsys, f, "--blocklist", bare)
    assert code == 1 and "BLOCKLIST MATCH (SHA256) — known-bad hash" in out
    named = tmp_path / "named.txt"
    named.write_text(f"{ABC_SHA256},TestFamily\n", encoding="utf-8")
    code, out, _ = run(capsys, f, "--blocklist", named)
    assert code == 1 and "BLOCKLIST MATCH (SHA256) — TestFamily" in out
    miss = tmp_path / "miss.txt"
    miss.write_text(EMPTY_SHA256 + "\n", encoding="utf-8")
    code, out, _ = run(capsys, f, "--blocklist", miss)
    assert code == 0 and "BLOCKLIST MATCH" not in out
    assert run(capsys, f, "--blocklist", tmp_path / "absent.txt")[0] == 2


# ---------------------------------------------------------------- duplicates, text, quiet


def test_find_duplicates(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.txt").write_bytes(b"same content")
    (tmp_path / "b.txt").write_bytes(b"same content")
    (tmp_path / "c.txt").write_bytes(b"different")
    code, out, _ = run(capsys, tmp_path, "--find-duplicates")
    assert code == 0
    assert "1 duplicate group(s), 12 byte(s) wasted" in out
    section = out.split("Duplicate files")[1]
    assert "a.txt" in section and "b.txt" in section and "c.txt" not in section


def test_text_hash_matches_hashlib(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "--text", "héllo", "--algo", "sha256", "--algo", "md5")
    assert code == 0
    assert hashlib.sha256("héllo".encode()).hexdigest() in out
    assert hashlib.md5("héllo".encode()).hexdigest() in out  # noqa: S324
    assert "text input" in out and "VirusTotal" not in out
    report = tmp_path / "t.json"
    assert run(capsys, "--text", "hello", "--algo", "sha256", "--output", report)[0] == 0
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert saved[0]["hashes"]["sha256"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_quiet_scan_clean_prints_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.txt").write_bytes(b"abc")
    code, out, err = run(capsys, tmp_path, "--quiet")
    assert (code, out, err) == (0, "", "")


def test_quiet_scan_still_reports_hits(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    bl = tmp_path / "bl.txt"
    bl.write_text(f"{ABC_SHA256},Fam\n", encoding="utf-8")
    code, out, _ = run(capsys, f, "--blocklist", bl, "--quiet")
    assert code == 1 and "BLOCKLIST MATCH" in out and "VirusTotal" not in out


def test_quiet_check(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "base.json"
    run(capsys, tree, "--baseline", manifest)
    assert run(capsys, "--check", manifest, "--quiet") == (0, "", "")
    (tree / "one.txt").write_bytes(b"changed")
    code, out, _ = run(capsys, "--check", manifest, "--quiet")
    assert code == 1 and "MODIFIED" in out and "Baseline check of" not in out


# ---------------------------------------------------------------- exclude / symlinks


def test_exclude_glob_and_default_exclusions(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_bytes(b"git")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_bytes(b"js")
    (tmp_path / "keep.txt").write_bytes(b"k")
    (tmp_path / "skip.log").write_bytes(b"s")
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "deep.txt").write_bytes(b"d")
    names = {p.name for p in hc.iter_files([tmp_path])}
    assert names == {"keep.txt", "skip.log", "deep.txt"}  # .git and node_modules skipped by default
    names = {p.name for p in hc.iter_files([tmp_path], excludes=["*.log", "logs/*"])}
    assert names == {"keep.txt"}


def test_exclude_applies_to_scan_baseline_check(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, tree, "--exclude", "one.txt")
    assert "one.txt" not in out and "two.txt" in out
    manifest = tmp_path / "base.json"
    run(capsys, tree, "--baseline", manifest, "--exclude", "one.txt")
    assert list(json.loads(manifest.read_text(encoding="utf-8"))["files"]) == [str(Path("sub") / "two.txt")]
    assert run(capsys, "--check", manifest, "--exclude", "one.txt")[0] == 0
    assert run(capsys, "--check", manifest)[0] == 1  # one.txt now shows up as NEW


@needs_symlinks
def test_symlinks_skipped_by_default_and_followed_on_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "a.txt").write_bytes(b"a")
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "plain.txt").write_bytes(b"p")
    os.symlink(real / "a.txt", scan / "file_link.txt")
    os.symlink(real, scan / "dir_link", target_is_directory=True)
    code, out, err = run(capsys, scan)
    assert "plain.txt" in out and "file_link" not in out and "a.txt" not in out
    assert "Skipped 2 symlink(s)" in err
    code, out, _ = run(capsys, scan, "--follow-symlinks")
    assert "file_link.txt" in out and "dir_link" in out
    code, out, _ = run(capsys, scan / "file_link.txt")  # explicit symlink argument is hashed
    assert code == 0 and "file_link.txt" in out


# ---------------------------------------------------------------- read errors


def test_read_error_counts_in_scan_baseline_check(
    tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "base.json"
    assert run(capsys, tree, "--baseline", manifest)[0] == 0
    real_hash_file = hc.hash_file

    def flaky(path: Path, algorithms: object = hc.SUPPORTED_ALGOS) -> hc.Hashes:
        if Path(path).name == "one.txt":
            raise PermissionError(13, "Permission denied")
        return real_hash_file(path, algorithms)  # type: ignore[arg-type]

    monkeypatch.setattr(hc, "hash_file", flaky)
    code, out, err = run(capsys, tree)
    assert code == 1 and "1 file(s) could not be read" in out and "Permission denied" in err
    code, out, err = run(capsys, tree, "--baseline", tmp_path / "b2.json")
    assert code == 1 and "Could not read one.txt" in err
    assert list(json.loads((tmp_path / "b2.json").read_text(encoding="utf-8"))["files"]) == [
        str(Path("sub") / "two.txt")
    ]
    code, out, _ = run(capsys, "--check", manifest)
    assert code == 1 and "ERROR" in out and "one.txt" in out


@pytest.mark.skipif(sys.platform == "win32", reason="chmod 0 does not block reads on Windows")
def test_real_unreadable_file_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"x")
    secret.chmod(0)
    try:
        try:
            secret.read_bytes()
        except PermissionError:
            pass
        else:
            pytest.skip("running with privileges that ignore file modes (e.g. root)")
        code, out, _ = run(capsys, tmp_path)
        assert code == 1 and "1 file(s) could not be read" in out
    finally:
        secret.chmod(0o600)


# ---------------------------------------------------------------- reports, progress, CLI behaviour


def test_check_output_json_and_csv(tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "base.json"
    run(capsys, tree, "--baseline", manifest)
    (tree / "one.txt").write_bytes(b"changed")
    (tree / "new.txt").write_bytes(b"n")
    (tree / "sub" / "two.txt").unlink()
    report = tmp_path / "check.json"
    assert run(capsys, "--check", manifest, "--output", report)[0] == 1
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["modified"] == ["one.txt"] and data["new"] == ["new.txt"]
    assert data["missing"] == [str(Path("sub") / "two.txt")] and data["ok"] == [] and data["errors"] == []
    csv_path = tmp_path / "check.csv"
    run(capsys, "--check", manifest, "--output", csv_path)
    rows = csv_path.read_text(encoding="utf-8").splitlines()
    assert rows[0] == "status,file" and "MODIFIED,one.txt" in rows


def test_scan_reports_json_csv_txt(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    for name in ("r.json", "r.csv", "r.txt"):
        assert run(capsys, f, "--algo", "sha256", "--output", tmp_path / name)[0] == 0
        assert ABC_SHA256 in (tmp_path / name).read_text(encoding="utf-8")


def test_progress_only_on_stderr_tty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for i in range(25):
        (tmp_path / f"f{i}.txt").write_bytes(str(i).encode())
    monkeypatch.setattr(hc, "_stderr_is_tty", lambda: True)
    code, out, err = run(capsys, tmp_path, "--algo", "sha256")
    assert code == 0 and "Hashing" not in out
    assert "Hashing… 25/25 files" in err and err.endswith("\r")  # erased at the end
    code, out, err = run(capsys, tmp_path, "--algo", "sha256", "--no-progress")
    assert "Hashing" not in err
    monkeypatch.setattr(hc, "_stderr_is_tty", lambda: False)
    assert "Hashing" not in run(capsys, tmp_path, "--algo", "sha256")[2]


def test_interactive_fallback_eof_and_interrupt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def raise_eof(_prompt: str = "") -> str:
        raise EOFError

    def raise_interrupt(_prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", raise_eof)
    assert hc.main([]) == 2
    monkeypatch.setattr("builtins.input", raise_interrupt)
    assert hc.main([]) == 2
    monkeypatch.setattr("builtins.input", lambda _p="": "   ")
    assert hc.main([]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_interactive_fallback_still_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    monkeypatch.setattr("builtins.input", lambda _p="": str(f))
    code, out, _ = run(capsys)
    assert code == 0 and ABC_SHA256 in out


def test_exit_codes_and_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    assert run(capsys, f)[0] == 0
    assert run(capsys, tmp_path / "nope")[0] == 2
    empty = tmp_path / "emptydir"
    empty.mkdir()
    assert run(capsys, empty)[0] == 2
    for bad in (
        ["--sign"],
        ["--quick"],
        [str(f), "--text", "x"],
        [str(f), "--verify", ABC_SHA256, "--baseline", "m.json"],
    ):
        with pytest.raises(SystemExit) as excinfo:
            hc.main(bad)
        assert excinfo.value.code == 2
    capsys.readouterr()
