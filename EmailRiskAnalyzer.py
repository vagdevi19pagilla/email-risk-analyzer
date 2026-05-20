# Email Risk Analyzer
# This program scans email content and detects potentially suspicious messages.

import re

def analyze_email(email_text):
    risk_score = 0
    reasons = []

    # Suspicious keywords indicating urgency or pressure
    urgent_keywords = [
        "urgent", "immediately", "asap", "action required",
        "verify your account", "suspended", "limited time",
        "click below", "update your password"
    ]

    # Keywords requesting sensitive information
    sensitive_keywords = [
        "password", "otp", "bank account", "credit card",
        "cvv", "pin", "social security number"
    ]

    # Check for urgent keywords
    for keyword in urgent_keywords:
        if keyword.lower() in email_text.lower():
            risk_score += 2
            reasons.append(f"Contains urgent phrase: '{keyword}'")

    # Check for sensitive information requests
    for keyword in sensitive_keywords:
        if keyword.lower() in email_text.lower():
            risk_score += 3
            reasons.append(f"Requests sensitive information: '{keyword}'")

    # Detect URLs
    urls = re.findall(r'https?://\S+|www\.\S+', email_text)
    if urls:
        risk_score += len(urls)
        reasons.append(f"Contains {len(urls)} link(s): {', '.join(urls)}")

    # Check for unknown or suspicious domains
    suspicious_domains = [".xyz", ".top", ".ru", ".tk"]
    for url in urls:
        for domain in suspicious_domains:
            if domain in url:
                risk_score += 3
                reasons.append(f"Suspicious domain detected: '{url}'")

    # Determine risk level
    if risk_score >= 8:
        risk_level = "HIGH RISK"
    elif risk_score >= 4:
        risk_level = "MEDIUM RISK"
    else:
        risk_level = "LOW RISK"

    return risk_level, reasons


def main():
    print("=== Email Risk Analyzer ===")
    print("Paste the email content below (press Enter twice to finish):")

    # Read multi-line email input
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)

    email_text = "\n".join(lines)

    # Analyze email
    risk_level, reasons = analyze_email(email_text)

    # Display results
    print("\n--- Analysis Result ---")
    print(f"Risk Level: {risk_level}")

    if reasons:
        print("\nReasons:")
        for i, reason in enumerate(reasons, 1):
            print(f"{i}. {reason}")
    else:
        print("No suspicious patterns detected.")


if __name__ == "__main__":
    main()