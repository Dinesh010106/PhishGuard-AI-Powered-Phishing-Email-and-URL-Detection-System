
import ipaddress
import re
from urllib.parse import urlparse

def extract_features(url):
    url = str(url).strip()

    normalized_url = url if "://" in url else "https://" + url
    parsed = urlparse(normalized_url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_words = [
        "login", "verify", "update", "secure",
        "account", "password", "banking",
        "confirm", "wallet", "payment"
    ]

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "https": int(parsed.scheme == "https"),
        "has_ip": has_ip,
        "subdomain_count": max(0, len(hostname.split(".")) - 2),
        "suspicious_word_count": sum(
            1 for word in suspicious_words
            if re.search(rf"(?<![a-z]){word}(?![a-z])", url.lower())
        )
    }
