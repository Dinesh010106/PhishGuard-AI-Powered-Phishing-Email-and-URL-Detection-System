
import re
import ipaddress
from urllib.parse import urlparse, unquote


SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "update",
    "secure", "account", "password", "signin",
    "banking", "confirm", "wallet", "payment",
    "suspend", "free", "gift", "bonus"
]

SHORTENING_SERVICES = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rebrand.ly",
    "shorturl.at", "ow.ly"
]


def analyze_url(url):

    result = {
        "url": url,
        "status": "Lower Risk",
        "risk_score": 0,
        "risk_level": "Low",
        "reasons": [],
        "features": {}
    }

    if not isinstance(url, str) or not url.strip():
        result["status"] = "Invalid URL"
        result["risk_level"] = "Unknown"
        result["reasons"].append("URL input is empty.")
        return result

    url = url.strip()

    if len(url) > 2048:
        result["status"] = "Invalid URL"
        result["risk_level"] = "Unknown"
        result["reasons"].append("URL exceeds the allowed length.")
        return result

    # Decode encoded characters for inspection.
    decoded_url = unquote(url)

    # Add scheme only for parsing; do not visit the URL.
    normalized_url = url if "://" in url else "https://" + url

    try:
        parsed = urlparse(normalized_url)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Unsupported URL scheme")

        if not parsed.hostname:
            raise ValueError("Missing domain")

        hostname = parsed.hostname.lower()

        # Validate hostname format.
        try:
            hostname.encode("idna")
        except UnicodeError:
            raise ValueError("Invalid domain name")

        if any(char.isspace() for char in hostname):
            raise ValueError("Invalid domain name")

    except (ValueError, UnicodeError):
        result["status"] = "Invalid URL"
        result["risk_level"] = "Unknown"
        result["reasons"].append("Please enter a valid HTTP or HTTPS URL.")
        return result

    score = 0
    reasons = []

    # 1. HTTPS check
    if parsed.scheme == "http":
        score += 10
        reasons.append("URL uses HTTP instead of HTTPS.")

    # 2. URL length
    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long.")

    # 3. IP address domain
    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("URL uses an IP address instead of a domain name.")
    except ValueError:
        pass

    # 4. Suspicious words
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])",
                     decoded_url.lower())
    ]

    if found_words:
        score += min(len(found_words) * 8, 24)
        reasons.append(
            "Suspicious keywords found: " + ", ".join(found_words)
        )

    # 5. URL shortening service
    if hostname in SHORTENING_SERVICES:
        score += 20
        reasons.append("URL uses a URL shortening service.")

    # 6. @ symbol
    if "@" in parsed.netloc:
        score += 20
        reasons.append("URL contains an @ symbol in its address.")

    # 7. Too many subdomains
    domain_parts = hostname.split(".")

    if len(domain_parts) >= 5:
        score += 15
        reasons.append("URL contains many subdomains.")

    # 8. Hyphen in hostname
    if "-" in hostname:
        score += 10
        reasons.append("Domain contains a hyphen.")

    # 9. Suspicious file extension
    if parsed.path.lower().endswith(
        (".exe", ".scr", ".bat", ".zip", ".apk")
    ):
        score += 20
        reasons.append("URL points to a potentially risky file type.")

    # Limit score
    score = min(score, 100)

    # Classification
    if score >= 50:
        status = "Potential Phishing"
        level = "High"
    elif score >= 25:
        status = "Suspicious"
        level = "Medium"
    else:
        status = "Lower Risk"
        level = "Low"

    if not reasons:
        reasons.append("No suspicious indicators were detected by these rules.")

    result.update({
        "status": status,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "features": {
            "https": parsed.scheme == "https",
            "hostname": hostname,
            "url_length": len(url),
            "subdomain_count": max(0, len(domain_parts) - 2),
            "suspicious_keywords": found_words
        }
    })

    return result
