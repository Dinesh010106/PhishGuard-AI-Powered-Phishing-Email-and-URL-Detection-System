
import re
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "verify your account",
    "account suspended",
    "urgent action",
    "click immediately",
    "reset your password",
    "confirm your password",
    "bank account",
    "claim your reward",
    "limited time",
    "payment failed",
    "unusual activity",
    "update your information",
    "login immediately"
]


URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE
)


def analyze_email(sender, subject, body):

    sender = sender.strip()
    subject = subject.strip()
    body = body.strip()

    email_text = (subject + " " + body).lower()

    score = 0
    reasons = []

    # 1. Validate sender email format
    sender_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if not re.match(sender_pattern, sender):
        score += 15
        reasons.append("Sender email address has an invalid format.")

    # 2. Check suspicious sender patterns
    if any(char.isdigit() for char in sender.split("@")[0]):
        score += 5
        reasons.append("Sender username contains multiple possible random characters.")

    # 3. Check suspicious keywords
    found_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in email_text
    ]

    if found_keywords:
        score += min(len(found_keywords) * 10, 40)
        reasons.append(
            "Suspicious email language detected: "
            + ", ".join(found_keywords)
        )

    # 4. Extract URLs
    urls = URL_PATTERN.findall(body)

    suspicious_urls = []

    for url in urls:

        cleaned_url = url.rstrip(".,;!?)\"]")

        if cleaned_url.lower().startswith("www."):
            cleaned_url = "http://" + cleaned_url

        parsed = urlparse(cleaned_url)

        hostname = parsed.hostname or ""

        if parsed.scheme == "http":
            suspicious_urls.append(cleaned_url)

        if "@" in cleaned_url:
            suspicious_urls.append(cleaned_url)

        if hostname.startswith("xn--") or ".xn--" in hostname:
            suspicious_urls.append(cleaned_url)

    if suspicious_urls:
        score += min(len(suspicious_urls) * 15, 30)
        reasons.append(
            "Potentially suspicious links found in the email."
        )

    # 5. Check missing email content
    if not subject:
        reasons.append("Email subject is empty.")

    if not body:
        reasons.append("Email body is empty.")

    score = min(score, 100)

    # 6. Determine risk level
    if score >= 60:
        risk_level = "High"
        status = "Potential Phishing"

    elif score >= 25:
        risk_level = "Medium"
        status = "Suspicious"

    else:
        risk_level = "Low"
        status = "No Obvious Warning Indicators"

    if not reasons:
        reasons.append(
            "No obvious phishing indicators were found in the email."
        )

    return {
        "sender": sender,
        "subject": subject,
        "status": status,
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "extracted_urls": urls
    }
