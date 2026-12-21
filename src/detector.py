"""Privacy preserving sensitive information detection and redaction.

Scans multilingual document text (English, Urdu, Roman Urdu) for
sensitive identifiers common in Pakistani documents, reports a risk
score, and produces a redacted copy that is safe to share. Everything
runs locally with the standard library; no document ever leaves the
machine. All examples in this repository use fake sample data.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# type -> (pattern, risk weight). Order matters: longer, more specific
# identifiers are matched before shorter ones.
PATTERNS: dict[str, tuple[re.Pattern, int]] = {
    "iban": (re.compile(r"\bPK\d{2}[A-Z]{4}\d{16}\b"), 35),
    "cnic": (re.compile(r"\b\d{5}-\d{7}-\d\b"), 40),
    "card": (re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"), 40),
    "email": (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), 15),
    "pk_phone": (re.compile(r"(?:\+92|0)3\d{2}[ -]?\d{7}\b"), 25),
    "passport_pk": (re.compile(r"\b[A-Z]{2}\d{7}\b"), 30),
}


def luhn_valid(number: str) -> bool:
    """Luhn checksum, so random 16 digit strings are not flagged as cards."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    total, double = 0, False
    for digit in reversed(digits):
        if double:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        double = not double
    return total % 10 == 0


@dataclass
class Finding:
    kind: str
    start: int
    end: int
    masked: str

    def to_dict(self) -> dict:
        return {"type": self.kind, "start": self.start, "end": self.end,
                "masked": self.masked}


def _mask(value: str) -> str:
    """Show only enough to recognise the type, never the full value."""
    compact = value.replace(" ", "").replace("-", "")
    if len(compact) <= 4:
        return "****"
    return compact[:2] + "*" * (len(compact) - 4) + compact[-2:]


@dataclass
class ScanReport:
    findings: list[Finding]
    risk_score: int          # 0 (safe) to 100 (do not share)
    risk_level: str

    def summary(self) -> str:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.kind] = counts.get(finding.kind, 0) + 1
        detail = ", ".join(f"{k} x{v}" for k, v in sorted(counts.items())) or "none"
        return (f"Findings: {detail}\n"
                f"Risk score: {self.risk_score}/100 ({self.risk_level})")


def scan(text: str) -> ScanReport:
    """Find sensitive identifiers, skipping overlaps and invalid cards."""
    claimed: list[tuple[int, int]] = []
    findings: list[Finding] = []
    score = 0
    for kind, (pattern, weight) in PATTERNS.items():
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(start < c_end and end > c_start for c_start, c_end in claimed):
                continue
            if kind == "card" and not luhn_valid(match.group()):
                continue
            claimed.append((start, end))
            findings.append(Finding(kind, start, end, _mask(match.group())))
            score += weight
    findings.sort(key=lambda f: f.start)
    score = min(100, score)
    level = ("critical" if score >= 70 else "high" if score >= 40
             else "medium" if score >= 15 else "low")
    return ScanReport(findings, score, level)


def redact(text: str, placeholder: str = "[REDACTED:{kind}]") -> str:
    """Return a shareable copy with every finding replaced."""
    report = scan(text)
    pieces, cursor = [], 0
    for finding in report.findings:
        pieces.append(text[cursor:finding.start])
        pieces.append(placeholder.format(kind=finding.kind.upper()))
        cursor = finding.end
    pieces.append(text[cursor:])
    return "".join(pieces)


def is_safe_to_share(text: str, max_risk: int = 15) -> bool:
    return scan(text).risk_score <= max_risk
