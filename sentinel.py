import argparse
import sys
from pathlib import Path

from sandbox.hashing import get_file_info

MAX_FILE_SIZE = 50 * 1024 * 1024


def parse_args():
    parser = argparse.ArgumentParser(description="SentinelSandbox - static file triage")
    parser.add_argument("file", help="path to the file to analyse")
    return parser.parse_args()


def print_file_info(file_info):
    print("=" * 60)
    print("SentinelSandbox")
    print("=" * 60)
    print(f"File:    {file_info['name']}")
    print(f"Size:    {file_info['size_bytes']:,} bytes")
    print(f"Type:    {file_info['file_type']}")
    print(f"MD5:     {file_info['hashes']['md5']}")
    print(f"SHA1:    {file_info['hashes']['sha1']}")
    print(f"SHA256:  {file_info['hashes']['sha256']}")


def main():
    args = parse_args()
    path = Path(args.file)

    if not path.is_file():
        print(f"Error: {path} is not a file")
        return 1
    if path.stat().st_size > MAX_FILE_SIZE:
        print("Error: file is larger than 50 MB")
        return 1

    file_info = get_file_info(path)
    print_file_info(file_info)
    return 0


if __name__ == "__main__":
    sys.exit(main())
