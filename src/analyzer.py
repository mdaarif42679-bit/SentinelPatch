"""Static analyzer. Reads text only; never executes submitted code."""
import re

from .security_rules import CATEGORIES, SUPPORTED_LANGUAGES, is_comment, rules_for

MAX_CODE_CHARS = 50_000
ALIASES = {"js": "javascript", "node": "javascript", "py": "python", "python3": "python"}

LIMITATIONS = [
    "Pattern-based analysis can miss vulnerabilities (false negatives) and flag safe code (false positives).",
    "Data flow across lines, functions, files, and frameworks is not tracked.",
    "A suggested patch is a starting point for human review, not a guarantee of security.",
]


class InputError(ValueError):
    """Raised for invalid user input; the message is safe to show to the user."""


def validate_input(code, language, category="auto"):
    if not isinstance(code, str) or not code.strip():
        raise InputError("Code input is empty. Paste the code you want to analyze.")
    if "\x00" in code:
        raise InputError("Input contains binary data. Paste source code as plain text.")
    if len(code) > MAX_CODE_CHARS:
        raise InputError(f"Code is too long. The limit is {MAX_CODE_CHARS:,} characters.")
    lang = str(language or "").strip().lower()
    lang = ALIASES.get(lang, lang)
    if lang not in SUPPORTED_LANGUAGES:
        raise InputError(f"Unsupported language '{language}'. Supported: {', '.join(SUPPORTED_LANGUAGES)}.")
    cat = str(category or "auto").strip().lower()
    if cat != "auto" and cat not in CATEGORIES:
        raise InputError(f"Unknown vulnerability category '{category}'.")
    return lang, cat


def analyze(code, language, category="auto"):
    lang, cat = validate_input(code, language, category)
    findings = []
    for rule in rules_for(cat):
        if rule.absent and re.search(rule.absent, code, re.I):
            continue
        patterns = rule.patterns.get(lang, ())
        for number, line in enumerate(code.splitlines(), 1):
            if is_comment(line):
                continue
            if any(p.search(line) for p in patterns):
                findings.append({
                    "rule_id": rule.rule_id, "category": rule.category, "name": rule.name,
                    "cwe_id": rule.cwe_id, "severity": rule.severity, "confidence": rule.confidence,
                    "line": number, "snippet": line.strip()[:200], "root_cause": rule.root_cause,
                })
    findings.sort(key=lambda f: f["line"])
    return {
        "status": "findings" if findings else "no_findings",
        "language": lang,
        "category": cat,
        "findings": findings,
        "engine": "rule-based",
        "limitations": LIMITATIONS if findings else
        ["No findings under the built-in rules. This does not mean the code is secure."] + LIMITATIONS,
    }
