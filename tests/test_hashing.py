import hashlib

import pytest

from sandbox.hashing import detect_file_type, get_file_info, hash_file


def test_hashes_match_hashlib(tmp_path):
    data = b"SentinelSandbox test data"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(data)
    hashes = hash_file(sample)
    assert hashes["md5"] == hashlib.md5(data).hexdigest()
    assert hashes["sha1"] == hashlib.sha1(data).hexdigest()
    assert hashes["sha256"] == hashlib.sha256(data).hexdigest()


def test_empty_file_hash(tmp_path):
    sample = tmp_path / "empty.bin"
    sample.write_bytes(b"")
    assert hash_file(sample)["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_large_file_hash_uses_chunks(tmp_path):
    data = b"A" * 200000
    sample = tmp_path / "large.bin"
    sample.write_bytes(data)
    assert hash_file(sample)["sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("content, expected", [
    (b"MZ\x90\x00\x03\x00", "PE executable"),
    (b"\x7fELF\x02\x01", "ELF executable"),
    (b"%PDF-1.7", "PDF document"),
    (b"PK\x03\x04rest", "ZIP archive"),
    (b"\x89PNG\r\n", "PNG image"),
    (b"#!/bin/bash\necho hi", "Script"),
    (b"hello world\nthis is text\n", "Text file"),
    (bytes([0, 1, 2, 3, 200, 201]) * 10, "Unknown"),
    (b"", "Empty file"),
])
def test_detect_file_type(tmp_path, content, expected):
    sample = tmp_path / "sample"
    sample.write_bytes(content)
    assert detect_file_type(sample) == expected


def test_get_file_info(tmp_path):
    sample = tmp_path / "notes.txt"
    sample.write_bytes(b"just some text")
    info = get_file_info(sample)
    assert info["name"] == "notes.txt"
    assert info["size_bytes"] == 14
    assert info["file_type"] == "Text file"
    assert set(info["hashes"]) == {"md5", "sha1", "sha256"}
