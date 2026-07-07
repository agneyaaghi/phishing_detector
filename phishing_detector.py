import re
from urllib.parse import urlparse

def check_url(url):

    score = 0
    reasons = []

    # Parse URL
    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # Check HTTPS
    if not url.startswith("https://"):
        score += 2
        reasons.append("URL does not use HTTPS")

    # Check overall URL length
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    # Suspicious keywords
    suspicious_words = [
        "login",
        "verify",
        "bank",
        "password",
        "secure",
        "update",
        "winner",
        "account",
        "signin",
        "confirm",
        "payment",
        "wallet",
        "crypto",
        "refund",
        "support",
        "security",
        "auth",
        "bonus",
        "reward"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 1
            reasons.append(f"Suspicious keyword: {word}")

    # URL uses an IP address
    if re.search(r"^\d+\.\d+\.\d+\.\d+$", domain):
        score += 2
        reasons.append("Uses IP address instead of domain")

    # Too many subdomains
    if len(domain.split(".")) > 4:
        score += 1
        reasons.append("Too many subdomains")

    # Multiple hyphens in domain
    if domain.count("-") >= 2:
        score += 1
        reasons.append("Domain contains multiple hyphens")

    # '@' symbol
    if "@" in url:
        score += 2
        reasons.append("Contains '@' symbol")

    # Suspicious domain extensions
    suspicious_tlds = [
        ".xyz",
        ".top",
        ".click",
        ".loan",
        ".work",
        ".gq",
        ".tk",
        ".cf",
        ".ml",
        ".ga"
    ]

    for tld in suspicious_tlds:
        if domain.endswith(tld):
            score += 1
            reasons.append(f"Suspicious domain extension: {tld}")

    # Long domain name
    if len(domain) > 30:
        score += 1
        reasons.append("Domain name is unusually long")

    return score, reasons


def check_email(text):

    score = 0
    reasons = []

    suspicious_phrases = [
        "urgent",
    "click now",
    "verify account",
    "verify your account",
    "password",
    "reset password",
    "limited time",
    "winner",
    "bank details",
    "login immediately",
    "act now",
    "confirm identity",
    "confirm account",
    "account suspended",
    "account locked",
    "security alert",
    "unusual activity",
    "update payment",
    "payment failed",
    "claim reward",
    "claim prize",
    "free gift",
    "congratulations",
    "exclusive offer",
    "tax refund",
    "refund available",
    "your account will be closed",
    "verify now",
    "access denied",
    "confidential",
    "credit card",
    "social security",
    "wire transfer"
    ]

    for phrase in suspicious_phrases:

        if phrase in text.lower():

            score += 1
            reasons.append(f"Suspicious phrase: {phrase}")

    # Link check
    if "http://" in text:
        score += 2
        reasons.append("Uses unsecured HTTP link")

    elif "https://" in text:
        reasons.append("Contains secure HTTPS link")

    # Excessive capitals
    capitals = sum(1 for c in text if c.isupper())

    if capitals > 40:
        score += 1
        reasons.append("Excessive capital letters")

    return score, reasons


def read_multiline():

    print("\nPaste email content.")
    print("Type END and press Enter when finished.\n")

    lines = []

    while True:

        line = input()

        if line.strip().upper() == "END":
            break

        lines.append(line)

    return "\n".join(lines)


def show_result(score, reasons):

    print("\n========== RESULT ==========")

    if score >= 3:

        print("⚠️ HIGH RISK — Possible Phishing")

    elif score >= 1:

        print("⚠️ SUSPICIOUS")

    else:

        print("✅ SAFE")

    print("\nDetected Indicators:")

    if reasons:

        for item in reasons:
            print("-", item)

    else:

        print("No suspicious indicators found")


while True:

    print("\n==============================")
    print(" PHISHING DETECTION SYSTEM ")
    print("==============================")

    print("\n1. Check URL")
    print("2. Check Email")
    print("3. Exit")

    choice = input("\nEnter option: ")

    if choice == "1":

        url = input("\nEnter URL: ")

        score, reasons = check_url(url)

        show_result(score, reasons)

    elif choice == "2":

        email = read_multiline()

        score, reasons = check_email(email)

        show_result(score, reasons)

    elif choice == "3":

        print("\nProgram Closed")
        break

    else:

        print("\nInvalid option. Try again.")