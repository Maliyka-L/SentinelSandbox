import ipaddress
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

FILE_EXTENSIONS = {
    "dll", "exe", "sys", "drv", "ocx", "cpl", "scr", "msi", "bat", "cmd", "ps1", "vbs",
    "txt", "log", "ini", "cfg", "config", "dat", "bin", "tmp", "pdb", "manifest",
    "json", "xml", "html", "htm", "css", "js", "py", "cpp", "hpp", "cs",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "rar", "doc", "docx", "xls", "xlsx", "pdf",
    "php", "asp", "aspx", "jsp", "cgi",
}

MIN_DOMAIN_LENGTH = 5

TRAILING_CHARACTERS = ".,;:)]}'\""


def _is_public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _is_likely_domain(value):
    if len(value) < MIN_DOMAIN_LENGTH:
        return False
    top_level = value.rsplit(".", 1)[-1].lower()
    return top_level not in FILE_EXTENSIONS


def extract_iocs(strings):
    found = {ioc_type: set() for ioc_type in PATTERNS}

    for text in strings:
        for ioc_type, pattern in PATTERNS.items():
            for match in pattern.findall(text):
                value = match.rstrip(TRAILING_CHARACTERS)
                if ioc_type == "ipv4" and not _is_public_ip(value):
                    continue
                if ioc_type == "domain":
                    if not _is_likely_domain(value):
                        continue
                    value = value.lower()
                if ioc_type == "email":
                    value = value.lower()
                found[ioc_type].add(value)

    return {ioc_type: sorted(values) for ioc_type, values in found.items()}
