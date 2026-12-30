import hashlib
from pathlib import Path

CHUNK_SIZE = 65536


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


def get_file_info(path):
    path = Path(path)
    return {
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "hashes": hash_file(path),
    }
