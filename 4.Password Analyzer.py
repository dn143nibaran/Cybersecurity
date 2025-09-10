#!/usr/bin/env python3
"""
Password Analyzer
-----------------
A standalone Python utility that evaluates password strength, detects common weaknesses,
and recommends improvements. No external dependencies.

Features
- Overall score (0–100) with letter grade
- Entropy estimate (Shannon-style, based on character set size and length)
- Checks: length, character variety, repetitions, sequences, keyboard patterns,
  dictionary/common passwords, dates, keyboard walks, leetspeak variants
- Per-issue recommendations
- CLI usage: analyze a password from args or prompt (hidden input)
- Optional JSON output

Usage examples
  python password_analyzer.py --password "Mandi#143"
  python password_analyzer.py --interactive
  python password_analyzer.py --min-length 14 --json --password "correcthorsebatterystaple"

Security note: Avoid passing real passwords on the command line where shell history can store them.
Prefer --interactive.
"""

from __future__ import annotations
import argparse
import getpass
import json
import math
import re
import sys
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple

# A tiny list of very common passwords for quick hits (do NOT rely on this alone)
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "111111", "12345678",
    "abc123", "password1", "1234567", "123123", "qwerty123", "1q2w3e4r",
    "iloveyou", "admin", "welcome", "monkey", "dragon", "letmein", "football",
}

# Common substitutions (leet speak) for normalization
LEET_MAP = {
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i'
}

# Common keyboard rows for sequential pattern checks
KEYBOARD_ROWS = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

# Also check reversed rows
KEYBOARD_ROWS += [row[::-1] for row in list(KEYBOARD_ROWS)]

DATE_REGEXES = {
    re.compile(r'^(19|20)\d{2}$'),  # 1999, 2024
    re.compile(r"^(0?[1-9]|1[0-2])[\-/_.](0?[1-9]|[12]\d|3[01])[\-/_.](\d{2}|\d{4})$"),  # mm-dd-yyyy
    re.compile(r"^(0?[1-9]|[12]\d|3[01])[\-/_.](0?[1-9]|1[0-2])[\-/_.](\d{2}|\d{4})$"),  # dd-mm-yyyy
}

CHARSETS = {
    'lower': r"[a-z]",
    'upper': r"[A-Z]",
    'digit': r"[0-9]",
    'symbol': r"[^A-Za-z0-9]",
}

@dataclass
class Finding:
    issue: str
    severity: str  # "low" | "medium" | "high"
    detail: str
    remedy: str

@dataclass
class Analysis:
    password: str
    length: int
    entropy_bits: float
    score: int
    grade: str
    charsets_present: Dict[str, bool]
    findings: List[Finding]

class PasswordAnalyzer:
    def __init__(self, min_length: int = 12, strong_length: int = 16):
        self.min_length = min_length
        self.strong_length = strong_length

    # ----------------------------- Utility helpers -----------------------------
    def _normalize_leet(self, s: str) -> str:
        return ''.join(LEET_MAP.get(c.lower(), c.lower()) for c in s)

    def _charsets_present(self, s: str) -> Dict[str, bool]:
        return {name: bool(re.search(pat, s)) for name, pat in CHARSETS.items()}

    def _charset_size(self, present: Dict[str, bool]) -> int:
        size = 0
        if present['lower']: size += 26
        if present['upper']: size += 26
        if present['digit']: size += 10
        if present['symbol']: size += 33  # conservative estimate for typical ASCII symbols
        return size

    def _entropy(self, length: int, charset_size: int) -> float:
        if length <= 0 or charset_size <= 1:
            return 0.0
        return round(length * math.log2(charset_size), 2)

    def _has_repeated_substrings(self, s: str) -> Tuple[bool, str]:
        # Detect things like "abcabc", "111111", "passpass"
        for k in range(1, max(1, len(s)//2) + 1):
            chunk = s[:k]
            if chunk * (len(s)//k) == s[: (len(s)//k)*k] and len(s) >= 2*k and len(set(chunk)) > 0:
                return True, f"repeated pattern '{chunk}'"
        # runs of same char
        m = re.search(r"(.)\1{2,}", s)
        if m:
            return True, f"repeated character run '{m.group(0)}'"
        return False, ""

    def _has_sequences(self, s: str, window: int = 4) -> Tuple[bool, str]:
        low = s.lower()
        # alphabetical and numeric straight sequences
        alpha = "abcdefghijklmnopqrstuvwxyz"
        nums = "0123456789"
        sequences = [alpha, alpha[::-1], nums, nums[::-1]] + KEYBOARD_ROWS
        for seq in sequences:
            for i in range(len(seq) - window + 1):
                token = seq[i:i+window]
                if token in low:
                    return True, f"sequential pattern '{token}'"
        return False, ""

    def _looks_like_date(self, s: str) -> bool:
        for rx in DATE_REGEXES:
            if rx.search(s):
                return True
        return False

    def _looks_like_name_or_word(self, s: str) -> bool:
        # A heuristic: a single capitalized word with vowels and common syllables
        if re.fullmatch(r"[A-Za-z]{3,}", s):
            return True
        return False

    def _in_common_passwords(self, s: str) -> bool:
        norm = self._normalize_leet(s)
        return s.lower() in COMMON_PASSWORDS or norm in COMMON_PASSWORDS

    # ----------------------------- Scoring model -------------------------------
    def analyze(self, password: str) -> Analysis:
        findings: List[Finding] = []
        length = len(password)
        present = self._charsets_present(password)
        charset_size = self._charset_size(present)
        entropy_bits = self._entropy(length, charset_size)

        # Base score from entropy (cap to 80)
        base = min(int(entropy_bits / 1.5), 80)
        score = base

        # Length bonuses
        if length >= self.strong_length:
            score += 10
        elif length >= self.min_length:
            score += 5
        else:
            findings.append(Finding(
                issue="Too short",
                severity="high",
                detail=f"Length is {length}, recommended >= {self.min_length} (strong >= {self.strong_length}).",
                remedy=f"Increase length to at least {self.strong_length} characters."
            ))

        # Character set variety
        variety = sum(present.values())
        if variety >= 3:
            score += 10
        elif variety == 2:
            score += 5
        else:
            findings.append(Finding(
                issue="Low character variety",
                severity="medium",
                detail="Use a mix of upper, lower, digits, and symbols.",
                remedy="Add at least three character types (e.g., upper + lower + digit)."
            ))

        # Common passwords / dictionary-ish
        if self._in_common_passwords(password):
            score -= 35
            findings.append(Finding(
                issue="Common password",
                severity="high",
                detail="Matches a widely known weak password or its leetspeak variant.",
                remedy="Avoid common phrases; use random words or a password manager generator."
            ))

        # Repetitions
        rep, rep_detail = self._has_repeated_substrings(password)
        if rep:
            score -= 10
            findings.append(Finding(
                issue="Repetition",
                severity="medium",
                detail=f"Detected {rep_detail}.",
                remedy="Avoid repeated units; introduce randomness or more unique words."
            ))

        # Sequences (alphabetic, numeric, keyboard)
        seq, seq_detail = self._has_sequences(password)
        if seq:
            score -= 10
            findings.append(Finding(
                issue="Sequential pattern",
                severity="medium",
                detail=f"Contains {seq_detail}.",
                remedy="Break up straight sequences; shuffle or insert unrelated characters."
            ))

        # Dates
        if self._looks_like_date(password):
            score -= 10
            findings.append(Finding(
                issue="Looks like a date",
                severity="medium",
                detail="Passwords resembling dates are easy to guess.",
                remedy="Avoid birthdays or years; use unrelated words or generated strings."
            ))

        # Name/word-like
        if self._looks_like_name_or_word(password) and length < self.strong_length:
            score -= 10
            findings.append(Finding(
                issue="Single dictionary-like word",
                severity="medium",
                detail="Single words are easily guessed.",
                remedy="Combine 3–4 unrelated words or add randomness (diceware-style)."
            ))

        # Clamp score
        score = max(0, min(100, score))

        # Grade
        if score >= 90:
            grade = "A+"
        elif score >= 80:
            grade = "A"
        elif score >= 70:
            grade = "B"
        elif score >= 60:
            grade = "C"
        elif score >= 50:
            grade = "D"
        else:
            grade = "F"

        return Analysis(
            password=password,
            length=length,
            entropy_bits=entropy_bits,
            score=score,
            grade=grade,
            charsets_present=present,
            findings=findings,
        )

# ----------------------------- CLI interface ----------------------------------

def to_json(analysis: Analysis) -> str:
    payload = asdict(analysis)
    # Convert dataclasses in findings
    payload['findings'] = [asdict(f) for f in analysis.findings]
    return json.dumps(payload, indent=2)


def format_report(a: Analysis) -> str:
    checks = ", ".join([k for k, v in a.charsets_present.items() if v]) or "none"
    lines = [
        "Password Analysis Report",
        "=" * 28,
        f"Length           : {a.length}",
        f"Charsets present : {checks}",
        f"Entropy (bits)   : {a.entropy_bits}",
        f"Score            : {a.score}/100",
        f"Grade            : {a.grade}",
        "",
    ]

    if a.findings:
        lines.append("Findings & Recommendations:")
        for i, f in enumerate(a.findings, 1):
            lines.append(f" {i}. [{f.severity.upper()}] {f.issue}: {f.detail}")
            lines.append(f"    → {f.remedy}")
    else:
        lines.append("No major weaknesses detected. Consider using a password manager and enable MFA.")

    # Quick tips
    lines += [
        "",
        "Tips:",
        " - Prefer passphrases (16+ chars) with 3–4 unrelated words.",
        " - Avoid reuse across sites; use a password manager.",
        " - Turn on multi-factor authentication (MFA) wherever possible.",
    ]
    return "\n".join(lines)


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Analyze password strength and weaknesses.")
    g = p.add_mutually_exclusive_group(required=False)
    g.add_argument('--password', type=str, help='Password to analyze (not recommended; prefer --interactive).')
    g.add_argument('--interactive', action='store_true', help='Prompt securely for the password.')
    p.add_argument('--min-length', type=int, default=12, help='Minimum acceptable length (default: 12).')
    p.add_argument('--strong-length', type=int, default=16, help='Target strong length (default: 16).')
    p.add_argument('--json', action='store_true', help='Output JSON instead of text report.')
    return p.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    analyzer = PasswordAnalyzer(min_length=args.min_length, strong_length=args.strong_length)

    if args.interactive or not args.password:
        try:
            pwd = getpass.getpass(prompt='Enter password to analyze: ')
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.")
            return 1
    else:
        pwd = args.password

    analysis = analyzer.analyze(pwd)

    if args.json:
        print(to_json(analysis))
    else:
        print(format_report(analysis))

    # Exit code policy: weak passwords return non-zero to allow CI/automation gating
    if analysis.score < 60:
        return 2  # weak
    if analysis.score < 80:
        return 1  # acceptable but not strong
    return 0  # strong


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
# This is a sample Python script.

# Press Shift+F10 to execute it or replace it with your code.
# Press Double Shift to search everywhere for classes, files, tool windows, actions, and settings.


def print_hi(name):
    # Use a breakpoint in the code line below to debug your script.
    print(f'Hi, {name}')  # Press Ctrl+F8 to toggle the breakpoint.


# Press the green button in the gutter to run the script.
if __name__ == '__main__':
    print_hi('PyCharm')

# See PyCharm help at https://www.jetbrains.com/help/pycharm/
