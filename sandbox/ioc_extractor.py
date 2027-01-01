import re

PATTERNS = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE),
    "email": re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b", re.IGNORECASE),
    "registry_key": re.compile(
        r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU|HKCR|HKU)\\[^\s\"']+",
        re.IGNORECASE,
    ),
    "file_path": re.compile(r"\b[a-z]:\\[^\s\"'<>|*?]+", re.IGNORECASE),
}

TRAILING_CHARACTERS = ".,;:)]}'\""


def extract_iocs(strings):
    found = {ioc_type: set() for ioc_type in PATTERNS}

    for text in strings:
        for ioc_type, pattern in PATTERNS.items():
            for match in pattern.findall(text):
                found[ioc_type].add(match.rstrip(TRAILING_CHARACTERS))

    return {ioc_type: sorted(values) for ioc_type, values in found.items()}
