import hashlib
from pathlib import Path

CHUNK_SIZE = 65536

MAGIC_SIGNATURES = [
    (b"MZ", "PE executable"),
    (b"\x7fELF", "ELF executable"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 document"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"#!", "Script"),
]


def hash_file(path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def detect_file_type(path):
    with open(path, "rb") as file:
        header = file.read(512)
    if not header:
        return "Empty file"
    for magic, file_type in MAGIC_SIGNATURES:
        if header.startswith(magic):
            return file_type
    printable = sum(1 for byte in header if 32 <= byte < 127 or byte in (9, 10, 13))
    if printable / len(header) >= 0.9:
        return "Text file"
    return "Unknown"


def get_file_info(path):
    path = Path(path)
    return {
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "file_type": detect_file_type(path),
        "hashes": hash_file(path),
    }
