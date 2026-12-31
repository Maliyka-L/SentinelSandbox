import re


def extract_strings(path, min_length=4, max_strings=5000):
    with open(path, "rb") as file:
        data = file.read()

    length = str(min_length).encode()
    ascii_pattern = re.compile(rb"[\x20-\x7e]{" + length + rb",}")
    utf16_pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + length + rb",}")

    results = []
    seen = set()

    for match in ascii_pattern.finditer(data):
        text = match.group().decode("ascii")
        if text not in seen:
            seen.add(text)
            results.append(text)

    for match in utf16_pattern.finditer(data):
        text = match.group().decode("utf-16le")
        if text not in seen:
            seen.add(text)
            results.append(text)

    return results[:max_strings]
