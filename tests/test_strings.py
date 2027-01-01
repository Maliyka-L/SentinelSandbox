from sandbox.strings_extractor import extract_strings


def write(tmp_path, data):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(data)
    return sample


def test_finds_ascii_strings(tmp_path):
    sample = write(tmp_path, b"\x00\x01hello world\x00ab\x00\xffanother string\x00")
    strings = extract_strings(sample)
    assert "hello world" in strings
    assert "another string" in strings
    assert "ab" not in strings


def test_finds_utf16_strings(tmp_path):
    sample = write(tmp_path, b"\x00\x00" + "wide text".encode("utf-16le") + b"\x00\x00")
    assert "wide text" in extract_strings(sample)


def test_min_length(tmp_path):
    sample = write(tmp_path, b"\x00abcd\x00abcdefgh\x00")
    strings = extract_strings(sample, min_length=6)
    assert "abcdefgh" in strings
    assert "abcd" not in strings


def test_removes_duplicates(tmp_path):
    sample = write(tmp_path, b"repeat\x00repeat\x00repeat\x00")
    assert extract_strings(sample).count("repeat") == 1


def test_max_strings(tmp_path):
    data = b"\x00".join(f"string{i:04d}".encode() for i in range(100))
    sample = write(tmp_path, data)
    assert len(extract_strings(sample, max_strings=10)) == 10


def test_empty_file(tmp_path):
    assert extract_strings(write(tmp_path, b"")) == []
