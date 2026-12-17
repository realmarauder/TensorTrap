"""The engine must not load a whole model file into memory to scan it."""

import hashlib
import tracemalloc

from tensortrap.scanner.engine import scan_file

from .gguf_builder import GGML_F32, build_gguf, clean_model

MB = 1024 * 1024


def test_hash_matches_hashlib(tmp_path):
    path = clean_model(tmp_path / "hash.gguf")
    assert scan_file(path).file_hash == hashlib.sha256(path.read_bytes()).hexdigest()


def test_hash_is_skipped_when_not_requested(tmp_path):
    assert scan_file(clean_model(tmp_path / "nohash.gguf"), compute_hash=False).file_hash == ""


def test_large_gguf_scans_without_loading_it(tmp_path):
    # a 96 MB tensor; the old engine read the whole file, so its peak was above the file size
    count = 24 * MB
    path = build_gguf(tmp_path / "big.gguf", tensors=[("w", [count], GGML_F32, b"")])
    with open(path, "r+b") as f:
        f.truncate(path.stat().st_size + count * 4)  # sparse zeros stand in for the weights
    size = path.stat().st_size
    assert size > 96 * MB

    tracemalloc.start()
    try:
        result = scan_file(path)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result.format == "gguf"
    assert result.is_safe, [f.message for f in result.findings]
    assert len(result.file_hash) == 64
    assert peak < 24 * MB, f"peak {peak / MB:.1f} MB while scanning a {size / MB:.0f} MB file"


def test_pickle_obfuscation_check_still_gets_its_bytes(tmp_path):
    # the engine hands the first megabyte to the obfuscation scanner for pickle-like formats
    path = tmp_path / "blob.pkl"
    path.write_bytes(
        b"\x80\x04" + b"eval(compile(base64.b64decode('aW1wb3J0IG9z'),'','exec'))" * 50 + b"."
    )
    result = scan_file(path)
    assert result.file_hash == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result.findings, "pickle-like file produced no findings at all"
