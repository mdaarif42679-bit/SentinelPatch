"""Deterministic, defensive static-analysis rules.

Rules only read text with regular expressions. Submitted code is never
executed, imported, or passed to a shell.
"""
import re
from dataclasses import dataclass, field

SUPPORTED_LANGUAGES = ("python", "javascript", "java")
COMMENT_PREFIXES = ("#", "//", "*", "/*")

CATEGORIES = {
    "sql_injection": "SQL Injection (CWE-89)",
    "xss": "Cross-Site Scripting (CWE-79)",
    "hardcoded_credentials": "Hardcoded Credentials (CWE-798)",
    "command_injection": "Command Injection (CWE-78)",
    "path_traversal": "Path Traversal (CWE-22)",
    "broken_access_control": "Broken Access Control (CWE-639)",
}

_SQL = r"^(?=.*\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from)\b)(?=.*(?:%s)).*$"
_CRED = (r"\b[\w.]*(?:password|passwd|pwd|secret|api_?key|token|access_?key|private_?key)\w*"
         r"[\"']?\s*[:=]\s*(?P<q>[\"'])[^\"'\n]{3,}(?P=q)")
_AUTH_PRESENT = (r"current_user|session\[|session\.get|g\.user|\bowner|req\.user|request\.user|authorize|"
                 r"hasPermission|isOwner|SecurityContext|getUserPrincipal|@PreAuthorize|login_required")


def _c(*patterns):
    return tuple(re.compile(p, re.I) for p in patterns)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    name: str
    cwe_id: str
    severity: str
    confidence: str
    root_cause: str
    patterns: dict = field(default_factory=dict)
    absent: str = ""  # if this regex matches anywhere in the code, the rule is skipped


RULES = (
    Rule("SP-SQLI-001", "sql_injection", "SQL query built from string concatenation or formatting",
         "CWE-89", "Critical", "medium",
         "User-controlled values are joined into the SQL text, so the database cannot tell data from "
         "commands. Input such as ' OR '1'='1 changes the meaning of the query. Parameterized queries "
         "send the SQL and the values separately.",
         {"python": _c(_SQL % r"\bf[\"'][^\n]*\{[^{}]+\}|[\"']\s*\+|\+\s*[\"']|\+\s*\w|[\"']\s*%\s*[\w(]|\.format\s*\(",),
          "javascript": _c(_SQL % r"\$\{[^{}]+\}|[\"'`]\s*\+|\+\s*[\"'`]|\+\s*\w",),
          "java": _c(_SQL % r"[\"']\s*\+|\+\s*[\"']|\+\s*\w|String\.format\s*\(",)}),
    Rule("SP-XSS-001", "xss", "Untrusted data written to HTML without output encoding",
         "CWE-79", "High", "medium",
         "Data is inserted into an HTML context without escaping, so a value like <script> can run in "
         "the victim's browser. Encode for the output context, or use APIs that treat data as text.",
         {"python": _c(r"\|\s*safe\b", r"\bMarkup\(", r"render_template_string\(\s*f[\"']",
                       r"\breturn\s+f[\"']\s*<[^\n]*\{", r"\breturn\s+[\"']<[^\"'\n]*[\"']\s*(?:\+|%)"),
          "javascript": _c(r"\.(?:innerHTML|outerHTML)\s*=(?!\s*([\"'`])\1\s*;?\s*$)", r"\bdocument\.write(?:ln)?\(",
                           r"\.insertAdjacentHTML\(", r"dangerouslySetInnerHTML",
                           r"\bres\.(?:send|write)\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*<[^\"'\n]*[\"']\s*\+)"),
          "java": _c(r"\.(?:println|print|write|append)\([^;\n]*<[^;\n]*\+",
                     r"\.(?:println|print|write)\([^;\n]*request\.getParameter\(")}),
    Rule("SP-CRED-001", "hardcoded_credentials", "Credential or secret stored as a string literal",
         "CWE-798", "High", "medium",
         "Secrets committed to source control are exposed to everyone with repository access and are hard "
         "to rotate. Load them from the environment or a secrets manager at runtime.",
         {"python": _c(_CRED), "javascript": _c(_CRED), "java": _c(_CRED)}),
    Rule("SP-CMDI-001", "command_injection", "Shell command built from dynamic input",
         "CWE-78", "Critical", "medium",
         "The command string is interpreted by a shell, so metacharacters such as ; | && in user input "
         "can append extra commands. Pass an argument list to an API that does not invoke a shell.",
         {"python": _c(r"\bos\.(?:system|popen)\(", r"\bsubprocess\.\w+\([^\n]*shell\s*=\s*True",
                       r"\bcommands\.getoutput\("),
          "javascript": _c(r"\b(?:child_process\.)?exec(?:Sync)?\((?=[^)]*(?:\$\{|\+))"),
          "java": _c(r"Runtime\.getRuntime\(\)\s*\.exec\s*\([^;]*\+",
                     r"ProcessBuilder\([^)]*\"(?:sh|bash|cmd(?:\.exe)?)\"[^)]*\+")}),
    Rule("SP-PATH-001", "path_traversal", "File path built from unvalidated input",
         "CWE-22", "High", "medium",
         "Sequences such as ../ in a user-supplied name can escape the intended directory. Resolve the "
         "final path and verify that it is still inside the allowed base directory.",
         {"python": _c(r"\bopen\(\s*(?:f[\"'][^)]*\{|[^)]*[\"']\s*\+|os\.path\.join\()",
                       r"\bsend_file\(\s*(?:f[\"']|os\.path\.join|[^)]*\+)"),
          "javascript": _c(r"\b(?:fs\.\w+|res\.sendFile|res\.download)\(\s*(?:path\.join\(|[^)]*\+|`[^`]*\$\{)"),
          "java": _c(r"new\s+(?:File|FileInputStream|FileReader)\([^;]*\+")}),
    Rule("SP-BAC-001", "broken_access_control", "Record looked up by client-supplied ID with no visible ownership check",
         "CWE-639", "High", "low",
         "The object is fetched using an identifier the client controls and no authorization check is "
         "visible nearby. Another user could read or change records by guessing IDs (IDOR). Verify that "
         "the caller owns or may access the record. This is a heuristic and may be a false positive.",
         {"python": _c(r"(?:\.get\(|get_or_404\(|filter_by\(|find_one\(|\.query\.get)[^\n]*(?:request\.(?:args|form|json|view_args)|\w*_id\b|\bid\b)"),
          "javascript": _c(r"(?:findById|findOne|findByPk|find\(|\.query\()[^\n]*req\.(?:params|query|body)"),
          "java": _c(r"(?:findById|getById|getReferenceById)\s*\([^\n]*(?:request\.getParameter|parseLong|\bid\b)")},
         absent=_AUTH_PRESENT),
)


def is_comment(line):
    return line.strip().startswith(COMMENT_PREFIXES)


def rules_for(category):
    return [r for r in RULES if category == "auto" or r.category == category]
