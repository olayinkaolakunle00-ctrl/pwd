#!/usr/bin/env python3
"""
password_detector.py
A CLI tool to evaluate password strength:
 - Shannon entropy calculation
 - Length & character-class checks
 - Dictionary / common-password detection
 - Optional breach check via HaveIBeenPwned Pwned Passwords (k-anonymity)
"""

import sys
import argparse
import hashlib
import math
import os

try:
    import requests
except Exception:
    requests = None

# ---------------------------
# Configuration / Helpers
# ---------------------------

COMMON_PW_FILE = "common_passwords.txt"  # optional file with one password per line

def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy in bits per string."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    length = len(s)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    # entropy per password = entropy * length (already per symbol * number of symbols)
    return entropy * length

def char_class_score(s: str) -> dict:
    classes = {
        "lower": any(c.islower() for c in s),
        "upper": any(c.isupper() for c in s),
        "digits": any(c.isdigit() for c in s),
        "symbols": any(not c.isalnum() for c in s),
    }
    return classes

def load_common_passwords(path=COMMON_PW_FILE):
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return set(line.strip() for line in f if line.strip())

def is_dictionary_word(pw: str, common_set: set) -> (bool, str):
    lower = pw.lower()
    # exact match
    if lower in common_set:
        return True, "exact common password"
    # contains common substring
    for word in common_set:
        if len(word) >= 4 and word in lower:
            return True, f"contains common word '{word}'"
    return False, ""

# ---------------------------
# HIBP (Pwned Passwords) check
# ---------------------------
def pwned_check(password: str) -> int:
    """
    Uses HaveIBeenPwned k-anonymity API to check how many times `password` appeared in breaches.
    Returns count (0 if not found). Requires `requests`.
    API docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
    """
    if requests is None:
        raise RuntimeError("requests library is required for breach check (pip install requests)")
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp = requests.get(url, timeout=10)
    if resp.status_code != 200:
        raise RuntimeError(f"HIBP request failed with status {resp.status_code}")
    # response contains lines: suffix:count
    for line in resp.text.splitlines():
        if ":" not in line:
            continue
        sfx, count = line.split(":", 1)
        if sfx == suffix:
            try:
                return int(count)
            except ValueError:
                return 0
    return 0

# ---------------------------
# Assessment logic
# ---------------------------
def assess_password(pw: str, common_set: set = None, do_breach_check=False) -> dict:
    if common_set is None:
        common_set = set()
    entropy = shannon_entropy(pw)
    classes = char_class_score(pw)
    length = len(pw)
    dict_found, dict_reason = is_dictionary_word(pw, common_set)

    score = 0
    reasons = []

    # length scoring
    if length >= 12:
        score += 3
    elif length >= 8:
        score += 2
    elif length >= 6:
        score += 1
    else:
        reasons.append("too short (<6)")

    # char-class scoring
    classes_count = sum(1 for v in classes.values() if v)
    score += max(0, classes_count - 1)  # reward mixing classes

    # entropy thresholds (bits)
    if entropy >= 60:
        score += 3
    elif entropy >= 40:
        score += 2
    elif entropy >= 28:
        score += 1
    else:
        reasons.append("low entropy")

    if dict_found:
        reasons.append(f"dictionary/common password issue: {dict_reason}")
        score = max(0, score - 3)

    breach_count = None
    if do_breach_check:
        try:
            breach_count = pwned_check(pw)
            if breach_count > 0:
                reasons.append(f"found in breaches {breach_count} times")
                score = max(0, score - 4)
        except Exception as e:
            reasons.append(f"breach check failed: {e}")

    # interpret score
    if score >= 6:
        verdict = "Strong"
    elif score >= 3:
        verdict = "Moderate"
    else:
        verdict = "Weak"

    return {
        "password": pw,
        "length": length,
        "char_classes": classes,
        "entropy_bits": round(entropy, 2),
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
        "breach_count": breach_count,
    }

# ---------------------------
# CLI
# ---------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description="Password Detector — strength, dictionary, and breach checks")
    parser.add_argument("password", nargs="?", help="Password to evaluate. If omitted, reads from stdin (secure).")
    parser.add_argument("-f", "--file", help="Read passwords from a file (one per line).")
    parser.add_argument("-c", "--common", default=COMMON_PW_FILE, help="Path to common passwords file.")
    parser.add_argument("-b", "--breach", action="store_true", help="Check HaveIBeenPwned for breaches (requires internet).")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet output (machine-friendly JSON).")
    args = parser.parse_args(argv)

    common_set = load_common_passwords(args.common) if args.common else set()

    passwords = []
    if args.file:
        if not os.path.exists(args.file):
            print(f"File not found: {args.file}", file=sys.stderr)
            sys.exit(2)
        with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
            passwords = [line.rstrip("\n") for line in fh if line.strip()]
    elif args.password:
        passwords = [args.password]
    else:
        # read from stdin (secure) — but not using getpass to keep batch-friendly; user can pipe
        try:
            pw = input("Enter password: ")
        except KeyboardInterrupt:
            print()
            sys.exit(1)
        passwords = [pw]

    import json
    results = []
    for pw in passwords:
        res = assess_password(pw, common_set=common_set, do_breach_check=args.breach)
        results.append(res)
        if not args.quiet:
            print("-" * 40)
            print(f"Password: {'*' * len(pw)}  (length={res['length']})")
            print(f"Verdict: {res['verdict']}  |  Score: {res['score']}  |  Entropy(bits): {res['entropy_bits']}")
            print(f"Char classes: {', '.join(k for k,v in res['char_classes'].items() if v)}")
            if res['reasons']:
                print("Notes:")
                for r in res['reasons']:
                    print(" -", r)
            if res['breach_count'] is not None:
                if res['breach_count'] > 0:
                    print(f"BREACHED: appeared {res['breach_count']} times in public breaches!")
                else:
                    print("Not found in known breaches.")
        else:
            pass

    if args.quiet:
        print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
