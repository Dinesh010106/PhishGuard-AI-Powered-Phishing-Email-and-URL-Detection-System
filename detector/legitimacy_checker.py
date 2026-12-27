
from urllib.parse import urlparse
import ipaddress
import re


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
}

SUSPICIOUS_WORDS = {
    "login",
    "verify",
    "account",
    "password",
    "secure",
    "banking",
    "update",
    "confirm",
    "wallet"
}


def analyze_website_url(url):

    url = url.strip()

    if not url:
        return {
            "assessment": "Unable to Verify",
            "risk_score": 0,
            "reasons": ["Please enter a website URL."],
            "features": {}
        }

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if parsed.scheme not in ("http", "https") or not hostname:
            raise ValueError("Invalid website URL")

    except ValueError:
        return {
            "assessment": "Unable to Verify",
            "risk_score": 0,
            "reasons": ["Invalid website URL format."],
            "features": {}
        }

    reasons = []
    score = 0

    # 1. HTTPS check
    https_enabled = parsed.scheme == "https"

    if not https_enabled:
        score += 15
        reasons.append("Website does not use HTTPS.")

    # 2. IP address check
    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("Website uses an IP address instead of a domain.")
        is_ip = True
    except ValueError:
        is_ip = False

    # 3. URL length check
    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL.")

    # 4. Suspicious words
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url.lower()
    ]

    if found_words:
        score += min(len(found_words) * 8, 24)
        reasons.append(
            "Contains suspicious keywords: "
            + ", ".join(found_words)
        )

    # 5. URL shortener check
    if hostname.lower() in SHORTENERS:
        score += 15
        reasons.append("URL uses a shortening service.")

    # 6. @ symbol check
    if "@" in url:
        score += 20
        reasons.append("URL contains an @ symbol.")

    # 7. Punycode check
    if "xn--" in hostname.lower():
        score += 20
        reasons.append("Domain contains encoded international characters.")

    # 8. Multiple subdomains
    if len(hostname.split(".")) > 4:
        score += 10
        reasons.append("Domain has an unusually high number of subdomains.")

    score = min(score, 100)

    if score >= 60:
        assessment = "Potential Phishing"
    elif score >= 25:
        assessment = "Suspicious"
    else:
        assessment = "Likely Legitimate"

    if not reasons:
        reasons.append("No obvious URL warning indicators were found.")

    return {
        "assessment": assessment,
        "risk_score": score,
        "reasons": reasons,
        "features": {
            "hostname": hostname,
            "https": https_enabled,
            "url_length": len(url),
            "is_ip_address": is_ip,
            "uses_shortener": hostname.lower() in SHORTENERS
        }
    }
