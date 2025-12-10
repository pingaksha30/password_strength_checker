#!/usr/bin/env python3
"""
Password Strength & Breach Checker

Features:
- Local password strength evaluation (no upload of password)
- Checks if the password has appeared in known breaches using
  Have I Been Pwned's Pwned Passwords API (k-anonymity model)
"""

import hashlib
import requests
import re
from getpass import getpass


COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345", "12345678",
    "qwerty", "abc123", "football", "111111", "letmein",
    "admin", "welcome", "iloveyou", "monkey", "dragon"
}

KEYBOARD_SEQUENCES = [
    "qwerty", "asdfgh", "zxcvbn",
    "12345", "123456", "1234567", "12345678", "123456789"
]


def evaluate_password(password):
    """
    Evaluate password strength and return details.

    Returns a dict with:
    - score (0–100)
    - rating (Very Weak, Weak, Medium, Strong, Very Strong)
    - issues (list of strings)
    - suggestions (list of strings)
    """
    issues = []
    suggestions = []
    score = 0

    length = len(password)

    # ----- Length scoring -----
    if length == 0:
        return {
            "score": 0,
            "rating": "Very Weak",
            "issues": ["Empty password."],
            "suggestions": ["Use a long, unique password with mixed characters."]
        }

    if length < 8:
        issues.append("Password is shorter than 8 characters.")
        suggestions.append("Use at least 12–16 characters.")
        score += 5
    elif 8 <= length < 12:
        score += 20
    elif 12 <= length < 16:
        score += 30
    else:  # 16+
        score += 40

    # ----- Character variety -----
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^\w\s]", password))

    variety_count = sum([has_lower, has_upper, has_digit, has_symbol])

    if variety_count <= 1:
        issues.append("Password uses very limited character types.")
        suggestions.append("Mix lowercase, uppercase, digits, and symbols.")
        score += 5
    elif variety_count == 2:
        score += 15
    elif variety_count == 3:
        score += 25
    else:
        score += 30  # all four types used

    # ----- Common password check -----
    if password.lower() in COMMON_PASSWORDS:
        issues.append("Password is in a list of very common passwords.")
        suggestions.append("Avoid common passwords; use unique phrases.")
        score -= 40

    # ----- Repeated characters -----
    if re.search(r"(.)\1{2,}", password):
        issues.append("Password contains repeated characters (e.g., aaa, 1111).")
        suggestions.append("Avoid long runs of the same character.")
        score -= 10

    # ----- Sequential patterns -----
    lowered = password.lower()
    for seq in KEYBOARD_SEQUENCES:
        if seq in lowered:
            issues.append(f"Contains common keyboard sequence: {seq}")
            suggestions.append("Avoid predictable sequences like '123456' or 'qwerty'.")
            score -= 10
            break

    # Simple ascending numeric sequence detection
    if lowered in ["012345", "0123456", "01234567", "0123456789"]:
        issues.append("Contains simple ascending numeric sequence.")
        suggestions.append("Use random digits, not obvious sequences.")
        score -= 10

    # ----- Score normalization -----
    score = max(0, min(100, score))

    if score < 20:
        rating = "Very Weak"
    elif score < 40:
        rating = "Weak"
    elif score < 60:
        rating = "Medium"
    elif score < 80:
        rating = "Strong"
    else:
        rating = "Very Strong"

    # Remove duplicate suggestions
    suggestions = list(dict.fromkeys(suggestions))

    return {
        "score": score,
        "rating": rating,
        "issues": issues,
        "suggestions": suggestions
    }


def check_breach_hibp(password):
    """
    Check if password has appeared in a known breach using
    Have I Been Pwned's Pwned Passwords API (k-anonymity model).

    Returns:
        count (int): number of times the password appeared in breaches.
                     0 means not found in the HIBP dataset.
    """
    # SHA-1 hash of the password (uppercase hex)
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            print(f"[!] HIBP API error: HTTP {response.status_code}")
            return -1

        hashes = (line.split(":") for line in response.text.splitlines())
        for hash_suffix, count in hashes:
            if hash_suffix.strip() == suffix:
                return int(count.strip())

        return 0
    except requests.RequestException as e:
        print(f"[!] Network error while contacting HIBP: {e}")
        return -1


def print_report(strength_result, breach_count):
    print("\n=== Password Strength Report ===")
    print(f"Score  : {strength_result['score']} / 100")
    print(f"Rating : {strength_result['rating']}")

    if strength_result["issues"]:
        print("\nPotential issues:")
        for issue in strength_result["issues"]:
            print(f" - {issue}")
    else:
        print("\nNo major issues detected in local checks.")

    if strength_result["suggestions"]:
        print("\nSuggestions to improve:")
        for sug in strength_result["suggestions"]:
            print(f" - {sug}")

    print("\n=== Breach Check (Have I Been Pwned) ===")
    if breach_count == -1:
        print("Could not complete breach check (network/API issue).")
    elif breach_count == 0:
        print("Good news: this password was NOT found in the breach database snapshot.")
    else:
        print(
            f"⚠ WARNING: This password appears in data breaches at least "
            f"{breach_count} times.\n"
            "You should NOT use this password."
        )


def main():
    print("=== Password Strength & Breach Checker ===")
    print("Note: Password is processed locally; only a partial hash is sent "
          "to Have I Been Pwned (k-anonymity).")
    print("Do NOT test passwords you use for critical accounts on shared/unsafe machines.\n")

    password = getpass("Enter a password to evaluate: ")

    strength = evaluate_password(password)
    breach_count = check_breach_hibp(password)

    print_report(strength, breach_count)


if __name__ == "__main__":
    main()
