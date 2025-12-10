import hashlib
import requests
import re
import streamlit as st


# =========================
#   PASSWORD LOGIC
# =========================

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345", "12345678",
    "qwerty", "abc123", "football", "111111", "letmein",
    "admin", "welcome", "iloveyou", "monkey", "dragon"
}

KEYBOARD_SEQUENCES = [
    "qwerty", "asdfgh", "zxcvbn",
    "12345", "123456", "1234567", "12345678", "123456789"
]


def evaluate_password(password: str) -> dict:
    issues = []
    suggestions = []
    score = 0

    length = len(password)

    if length == 0:
        return {
            "score": 0,
            "rating": "Very Weak",
            "issues": ["Empty password."],
            "suggestions": ["Use a long, unique password with mixed characters."]
        }

    # ----- Length scoring -----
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

    suggestions = list(dict.fromkeys(suggestions))  # remove duplicates

    return {
        "score": score,
        "rating": rating,
        "issues": issues,
        "suggestions": suggestions
    }


def check_breach_hibp(password: str) -> int:
    """
    Returns:
        -1 : error (network/API)
         0 : not found in breaches
        >0 : number of times found
    """
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return -1

        hashes = (line.split(":") for line in response.text.splitlines())
        for hash_suffix, count in hashes:
            if hash_suffix.strip() == suffix:
                return int(count.strip())

        return 0
    except requests.RequestException:
        return -1


# =========================
#   STREAMLIT FRONTEND
# =========================

st.set_page_config(
    page_title="Password Strength & Breach Checker",
    page_icon="🔐",
    layout="centered",
)

st.title("🔐 Password Strength & Breach Checker")
st.write(
    "Evaluate your password strength and check if it has appeared in known data breaches.\n\n"
    "**Note:** Your password is processed locally; only a *partial* hash is sent to the "
    "Have I Been Pwned API (k-anonymity)."
)

password = st.text_input("Enter a password to evaluate", type="password")

if st.button("Check password"):
    if not password:
        st.warning("Please enter a password first.")
    else:
        strength = evaluate_password(password)
        breach_count = check_breach_hibp(password)

        # --- Strength section ---
        st.subheader("Strength Analysis")
        st.metric("Score", f"{strength['score']} / 100")
        st.write(f"**Rating:** {strength['rating']}")

        if strength["issues"]:
            st.markdown("**Potential issues:**")
            for issue in strength["issues"]:
                st.write(f"- {issue}")
        else:
            st.success("No major issues detected in local checks.")

        if strength["suggestions"]:
            st.markdown("**Suggestions to improve:**")
            for sug in strength["suggestions"]:
                st.write(f"- {sug}")

        # --- Breach section ---
        st.subheader("Breach Check (Have I Been Pwned)")
        if breach_count == -1:
            st.error("Could not complete breach check (network/API issue).")
        elif breach_count == 0:
            st.success(
                "Good news: this password was **not found** in the Pwned Passwords database snapshot."
            )
        else:
            st.error(
                f"⚠ This password appears in data breaches **{breach_count}** times.\n\n"
                "You should **never** use this password."
            )

st.caption(
    "Educational tool – don't test highly sensitive passwords on shared or untrusted machines."
)
