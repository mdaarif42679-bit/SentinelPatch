"""Rule-based remediation. Produces suggested patches as text; never runs code.

Automatic rewrites are conservative. When a line cannot be rewritten confidently, a
review comment is inserted instead and the change is marked as manual.
"""
import difflib
import json
import re

COMMENT = {"python": "#", "javascript": "//", "java": "//"}
QUOTES = "\"'`"
DB_CALL = r"\.(?:execute|executemany|query|run|all|get|raw)\("
DISCLAIMER = ("This patch is a suggestion for human review. It does not guarantee that the code is "
              "secure; test it and review it before use.")

DESCRIPTIONS = {
    "sql_injection": "Replaced string-built SQL with a parameterized query.",
    "xss": "Encoded output or switched to a text-only API.",
    "hardcoded_credentials": "Moved the secret out of source code into an environment variable.",
    "command_injection": "Replaced shell execution with an argument list (no shell).",
    "path_traversal": "Resolved the path and checked it stays inside the base directory.",
    "broken_access_control": "Inserted an ownership check template; adapt field names to your code.",
}

IMPORTS = {
    "py_os": ("python", "import os", r"^\s*import\s+os\b"),
    "py_subprocess": ("python", "import subprocess", r"^\s*import\s+subprocess\b"),
    "py_escape": ("python", "from markupsafe import escape", r"markupsafe|import\s+escape|\bescape\b\s*(?:,|$)"),
    "js_path": ("javascript", 'const path = require("path");', r"require\(['\"]path['\"]\)|from\s+['\"]path['\"]"),
}

HELPERS = {
    ("python", "safe_join"): ["def safe_join(base_dir, user_path):",
                              "    base = os.path.realpath(base_dir)",
                              "    target = os.path.realpath(os.path.join(base, user_path))",
                              "    if os.path.commonpath([base, target]) != base:",
                              '        raise ValueError("Path traversal attempt blocked")',
                              "    return target"],
    ("javascript", "safe_join"): ["function safeJoin(baseDir, userPath) {",
                                  "  const base = path.resolve(baseDir);",
                                  "  const target = path.resolve(base, userPath);",
                                  "  if (target !== base && !target.startsWith(base + path.sep)) {",
                                  '    throw new Error("Path traversal attempt blocked");',
                                  "  }", "  return target;", "}"],
    ("javascript", "escape"): ["function escapeHtml(value) {",
                               "  return String(value)",
                               '    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")',
                               '    .replace(/"/g, "&quot;").replace(/\'/g, "&#39;");', "}"],
    ("java", "safe_join"): ["    private static String safeResolve(String baseDir, String userPath) throws java.io.IOException {",
                            "        java.io.File base = new java.io.File(baseDir).getCanonicalFile();",
                            "        java.io.File target = new java.io.File(base, userPath).getCanonicalFile();",
                            "        if (!target.toPath().startsWith(base.toPath())) {",
                            '            throw new SecurityException("Path traversal attempt blocked");',
                            "        }", "        return target.getPath();", "    }"],
}


# ---------- small parsing helpers (quote and bracket aware) ----------
def _indent(line):
    return line[: len(line) - len(line.lstrip())]


def scan_arg(s, i):
    """Index where the argument starting at i ends (top-level ',' or unmatched ')')."""
    depth, q, j = 0, None, i
    while j < len(s):
        c = s[j]
        if q:
            if c == "\\":
                j += 2
                continue
            if c == q:
                q = None
        elif c in QUOTES:
            q = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c == "," and depth == 0:
            return j
        j += 1
    return j


def split_top(s, sep):
    parts, cur, depth, q, j = [], [], 0, None, 0
    while j < len(s):
        c = s[j]
        if q:
            cur.append(c)
            if c == "\\" and j + 1 < len(s):
                cur.append(s[j + 1])
                j += 2
                continue
            if c == q:
                q = None
        elif c in QUOTES:
            q = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        j += 1
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def is_literal(p):
    return bool(re.fullmatch(r"""(["'`]).*\1""", p, re.S)) and not re.match(r"f[\"']", p)


def _swap(body, pat, lang):
    params = []
    rx = re.compile(r"""["']?(%?)""" + pat + r"""(%?)["']?""")

    def rep(m):
        left, expr, right = m.group(1), m.group(2).strip(), m.group(3)
        if left or right:
            core = f"str({expr})" if lang == "python" else expr
            expr = " + ".join(x for x in (json.dumps(left) if left else None, core,
                                          json.dumps(right) if right else None) if x)
        params.append(expr)
        return "?"
    return rx.sub(rep, body), params


def to_template(expr, lang):
    """Turn a dynamic string expression into ('text with ? marks', [param expressions])."""
    e = expr.strip()
    res = None
    m = re.fullmatch(r"""f(["'])(.*)\1""", e, re.S) if lang == "python" else None
    if m:
        res = _swap(m.group(2), r"\{([^{}]+)\}", lang)
    elif lang == "javascript" and (m := re.fullmatch(r"`(.*)`", e, re.S)):
        res = _swap(m.group(1), r"\$\{([^{}]+)\}", lang)
    else:
        parts = split_top(e, "+")
        if len(parts) > 1:
            tpl, params, strip_next = "", [], False
            for p in parts:
                if is_literal(p):
                    txt = p[1:-1]
                    if strip_next and txt[:1] in "'\"":
                        txt = txt[1:]
                    strip_next = False
                    tpl += txt
                else:
                    if tpl[-1:] in ("'", '"'):
                        tpl, strip_next = tpl[:-1], True
                    tpl += "?"
                    params.append(p)
            res = (tpl, params)
        elif lang == "python":
            m = re.fullmatch(r"""(["'])(.*)\1\s*\.format\((.*)\)""", e, re.S)
            if m and "{}" in m.group(2):
                res = (re.sub(r"""["']?\{\}["']?""", "?", m.group(2)), split_top(m.group(3), ","))
            else:
                m = re.fullmatch(r"""(["'])(.*)\1\s*%\s*(.+)""", e, re.S)
                if m and "%(" not in m.group(2) and "%s" in m.group(2):
                    a = m.group(3).strip()
                    args = split_top(a[1:-1], ",") if a.startswith("(") and a.endswith(")") else [a]
                    res = (re.sub(r"""["']?%s["']?""", "?", m.group(2)), args)
    return res if res and res[1] and res[0].count("?") == len(res[1]) else None


def _q(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _params(lang, params):
    if lang == "python":
        return "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
    return "[" + ", ".join(params) + "]"


def _argv(tpl, params):
    it, args = iter(params), []
    for tok in tpl.split():
        pieces = tok.split("?")
        expr = []
        for i, piece in enumerate(pieces):
            if piece:
                expr.append(json.dumps(piece))
            if i < len(pieces) - 1:
                expr.append(next(it))
        args.append(" + ".join(expr))
    return args


def _rewrite_call(line, call_rx, transform):
    """Apply transform(arg_text) to the first argument of the first matching call."""
    for m in re.finditer(call_rx, line):
        end = scan_arg(line, m.end())
        new = transform(line[m.end():end])
        if new is not None:
            return line[:m.end()] + new + line[end:]
    return None


# ---------- fixers: return a list of replacement lines, or None ----------
def fix_sql(line, lang, st):
    if lang == "java":
        m = re.match(r"^(\s*)(?:final\s+)?String\s+(\w+)\s*=\s*(.+?);\s*$", line)
        res = to_template(m.group(3), "java") if m else None
        if res:
            st["java_q"][m.group(2)] = res[1]
            return [f"{m.group(1)}String {m.group(2)} = {_q(res[0])};"]
        return None
    for m in re.finditer(DB_CALL + r"\s*", line):
        end = scan_arg(line, m.end())
        res = to_template(line[m.end():end], lang)
        if res:
            return [line[:m.end()] + _q(res[0]) + ", " + _params(lang, res[1]) + line[end:]]
    m = re.match(r"^(\s*)((?:const|let|var)\s+)?(\w+)\s*=\s*(.+?)\s*(;?)\s*$", line)
    res = to_template(m.group(4), lang) if m else None
    if res:
        ind, decl, name, semi = m.group(1), m.group(2) or "", m.group(3), m.group(5)
        st["pending"][name] = name + "_params"
        return [f"{ind}{decl}{name} = {_q(res[0])}{semi}",
                f"{ind}{decl}{name}_params = {_params(lang, res[1])}{semi}"]
    return None


def apply_pending(line, st):
    for name, pn in st["pending"].items():
        rx = rf"({DB_CALL}\s*{re.escape(name)})(?=\s*[,)])"
        if re.search(rx, line) and pn not in line:
            line = re.sub(rx, lambda m: m.group(1) + ", " + pn, line, count=1)
    return line


def java_post(line, st, out):
    m = re.search(r"(\w+)\s*=\s*(\w+)\.createStatement\(\)", line)
    if m:
        st["stmts"][m.group(1)] = len(out)
        return None
    m = re.search(r"(\w+)\.(executeQuery|executeUpdate|execute)\(\s*(\w+)\s*\)", line)
    if m and m.group(3) in st["java_q"] and m.group(1) in st["stmts"]:
        stmt, var = m.group(1), m.group(3)
        i = st["stmts"][stmt]
        decl = re.search(r"(\w+)\s*=\s*(\w+)\.createStatement\(\)", out[i])
        ind = _indent(line)
        out[i] = None  # the Statement declaration is replaced below, after the query text exists
        head = f"{ind}java.sql.PreparedStatement {stmt} = {decl.group(2)}.prepareStatement({var});"
        setters = [f"{ind}{stmt}.setObject({n}, {p});" for n, p in enumerate(st["java_q"][var], 1)]
        return [head] + setters + [line.replace(f"({var})", "()", 1)]
    return None


def _wrap_concat(expr, wrapper):
    parts = split_top(expr, "+")
    new = " + ".join(p if is_literal(p) else f"{wrapper}({p})" for p in parts)
    return new if new != " + ".join(parts) else None


def fix_xss(line, lang, st):
    if lang == "javascript":
        if re.search(r"\.(?:innerHTML|outerHTML)\s*=", line):
            return [re.sub(r"\.(?:innerHTML|outerHTML)(\s*=)", r".textContent\1", line, count=1)]
        if ".insertAdjacentHTML(" in line:
            return [line.replace(".insertAdjacentHTML(", ".insertAdjacentText(", 1)]
        m = re.search(r"\bdocument\.write(?:ln)?\(", line)
        if m:
            end = scan_arg(line, m.end())
            return [f"{line[:m.start()]}document.body.append(document.createTextNode({line[m.end():end]})){line[end + 1:]}"]

        def tf(arg):
            if arg.strip().startswith("`"):
                return re.sub(r"\$\{([^{}]+)\}", lambda x: "${escapeHtml(" + x.group(1) + ")}", arg)
            return _wrap_concat(arg, "escapeHtml")
        new = _rewrite_call(line, r"\bres\.(?:send|write)\(", tf)
        if new:
            st["helpers"].add("escape")
            return [new]
    elif lang == "python":
        if re.search(r"\|\s*safe\b", line):
            return [re.sub(r"\s*\|\s*safe\b", "", line)]
        if "Markup(" in line:
            st["imports"].add("py_escape")
            return [line.replace("Markup(", "escape(", 1)]
        if re.search(r"\bf[\"']", line):
            st["imports"].add("py_escape")
            return [re.sub(r"\{([^{}]+)\}", lambda x: "{escape(" + x.group(1) + ")}", line)]
    elif lang == "java":
        return [x] if (x := _rewrite_call(line, r"\.(?:println|print|write|append)\(",
                                         lambda a: _wrap_concat(a, "org.owasp.encoder.Encode.forHtml"))) else None
    return None


def fix_creds(line, lang, st):
    m = re.search(r"(?i)(?P<name>\b[\w.]*(?:password|passwd|pwd|secret|api_?key|token|access_?key|private_?key)\w*)"
                  r"(?P<sep>[\"']?\s*[:=]\s*)(?P<q>[\"'])[^\"'\n]{3,}(?P=q)", line)
    if not m:
        return None
    base = m.group("name").split(".")[-1]
    env = re.sub(r"\W+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", base)).strip("_").upper()
    if lang == "python":
        st["imports"].add("py_os")
        ref = f'os.environ["{env}"]'
    elif lang == "javascript":
        ref = f"process.env.{env}"
    else:
        ref = f'System.getenv("{env}")'
    return [line[:m.start("sep") + len(m.group("sep"))] + ref + line[m.end():]]


def fix_cmd(line, lang, st):
    if lang == "python":
        m = re.search(r"\b(os\.system|subprocess\.(?:run|call|check_output|check_call|Popen))\(", line)
        if not m:
            return None
        end = scan_arg(line, m.end())
        res = to_template(line[m.end():end], "python")
        if not res:
            return None
        st["imports"].add("py_subprocess")
        func = "subprocess.run" if m.group(1) == "os.system" else m.group(1)
        rest = re.sub(r",\s*shell\s*=\s*True", "", line[end:])
        if m.group(1) == "os.system":
            rest = rest.replace(")", ", check=False)", 1)
        return [f"{line[:m.start()]}{func}([{', '.join(_argv(*res))}]{rest}"]
    if lang == "javascript":
        m = re.search(r"\b(?:child_process\.)?(exec|execSync)\(", line)
        if not m:
            return None
        end = scan_arg(line, m.end())
        res = to_template(line[m.end():end], "javascript")
        if not res:
            return None
        args = _argv(*res)
        st["exec_renamed"] = True
        name = "execFile" if m.group(1) == "exec" else "execFileSync"
        return [f"{line[:m.start(1)]}{name}({args[0]}, [{', '.join(args[1:])}]{line[end:]}"]
    m = re.search(r"Runtime\.getRuntime\(\)\s*\.exec\(", line)
    if not m:
        return None
    end = scan_arg(line, m.end())
    res = to_template(line[m.end():end], "java")
    if not res:
        return None
    return [f"{line[:m.start()]}new ProcessBuilder({', '.join(_argv(*res))}).start(){line[end + 1:]}"]


def _base_user(arg):
    a = arg.strip()
    res = to_template(a, "python") or to_template(a, "javascript") or to_template(a, "java")
    if res:
        return json.dumps(res[0].split("?")[0] or "."), res[1][-1]
    m = re.fullmatch(r"(?:os\.path|path)\.join\((.*)\)", a, re.S)
    if m:
        parts = split_top(m.group(1), ",")
        users = [p for p in parts[1:] if not is_literal(p)]
        if len(parts) > 1 and users:
            return parts[0], users[-1]
    return None


def fix_path(line, lang, st):
    rx = {"python": r"\b(?:open|send_file)\(", "javascript": r"\b(?:fs\.\w+|res\.sendFile|res\.download)\(",
          "java": r"new\s+(?:File|FileInputStream|FileReader)\("}[lang]

    def tf(arg):
        bu = _base_user(arg)
        if not bu:
            return None
        fn = {"python": "safe_join", "javascript": "safeJoin", "java": "safeResolve"}[lang]
        st["helpers"].add("safe_join")
        if lang == "python":
            st["imports"].add("py_os")
        if lang == "javascript":
            st["imports"].add("js_path")
        return f"{fn}({bu[0]}, {bu[1]})"
    new = _rewrite_call(line, rx, tf)
    return [new] if new else None


def fix_bac(line, lang, st):
    m = re.match(r"^\s*(?:[\w<>\[\]]+\s+)?(\w+)\s*=", line)
    var = m.group(1) if m else "record"
    i = _indent(line)
    if lang == "python":
        guard = [f"{i}# SentinelPatch: confirm the caller may access this record (adapt field names)",
                 f"{i}if {var} is None or {var}.owner_id != current_user.id:", f"{i}    abort(403)"]
    elif lang == "javascript":
        guard = [f"{i}// SentinelPatch: confirm the caller may access this record (adapt field names)",
                 f"{i}if (!{var} || {var}.ownerId !== req.user.id) {{",
                 f'{i}  return res.status(403).json({{ error: "Forbidden" }});', f"{i}}}"]
    else:
        guard = [f"{i}// SentinelPatch: confirm the caller may access this record (adapt method names)",
                 f"{i}if ({var} == null || !{var}.getOwnerId().equals(currentUser.getId())) {{",
                 f'{i}    throw new SecurityException("Forbidden");', f"{i}}}"]
    return [line] + guard


FIXERS = {"sql_injection": fix_sql, "xss": fix_xss, "hardcoded_credentials": fix_creds,
          "command_injection": fix_cmd, "path_traversal": fix_path, "broken_access_control": fix_bac}


# ---------- assembly ----------
def _insert_point(lines, lang):
    i = 0
    if lines and lines[0].startswith("#!"):
        i = 1
    if lang == "python" and i < len(lines) and lines[i].lstrip().startswith(('"""', "'''")):
        q = lines[i].lstrip()[:3]
        if lines[i].count(q) < 2:
            i += 1
            while i < len(lines) and q not in lines[i]:
                i += 1
        i += 1
    rx = r"^\s*(?:import|from)\s" if lang == "python" else r"^\s*(?:import\s|.*\brequire\()"
    for n, l in enumerate(lines[:80]):
        if re.match(rx, l):
            i = max(i, n + 1)
    return i


def remediate(code, language, findings):
    lines = code.splitlines()
    flagged = {}
    for f in findings:
        flagged.setdefault(f["line"], []).append(f["category"])
    st = {"pending": {}, "java_q": {}, "stmts": {}, "helpers": set(), "imports": set(), "exec_renamed": False}
    out, changes = [], []
    for n, line in enumerate(lines, 1):
        line = apply_pending(line, st)
        if language == "java":
            post = java_post(line, st, out)
            if post:
                out.extend(post)
                continue
        new, kind, cat_used = None, "auto", None
        for cat in flagged.get(n, []):
            new = FIXERS[cat](line, language, st)
            if new:
                kind = "template" if cat == "broken_access_control" else "auto"
                cat_used = cat
                break
        if new:
            out.extend(new)
            changes.append({"line": n, "kind": kind, "category": cat_used, "description": DESCRIPTIONS[cat_used]})
        elif n in flagged:
            out.append(f"{_indent(line)}{COMMENT[language]} SentinelPatch: manual review needed "
                       f"({', '.join(flagged[n])}); no safe automatic rewrite for this line.")
            out.append(line)
            changes.append({"line": n, "kind": "manual", "category": flagged[n][0],
                            "description": "No safe automatic rewrite. A review comment was added."})
        else:
            out.append(line)
    out = [l for l in out if l is not None]
    if st["exec_renamed"]:
        out = [re.sub(r"\bexecSync\b", "execFileSync", re.sub(r"\bexec\b", "execFile", l))
               if "child_process" in l and "require" in l else l for l in out]
    imports = [IMPORTS[k][1] for k in sorted(st["imports"])
               if not re.search(IMPORTS[k][2], "\n".join(out), re.M | re.I)]
    helpers = [h for k in sorted(st["helpers"]) for h in HELPERS[(language, k)] + [""]]
    if language == "java" and helpers:
        pos = next((i for i, l in enumerate(out) if re.search(r"\bclass\s+\w+.*\{", l)), None)
        if pos is not None:
            out[pos + 1:pos + 1] = [""] + helpers
    elif imports or helpers:
        pos = _insert_point(out, language)
        block = imports + ([""] if imports and helpers else []) + (helpers[:-1] if helpers else [])
        out[pos:pos] = block + [""]
    out = [l for l in out if l is not None]
    patched = "\n".join(out) + ("\n" if code.endswith("\n") else "")
    sm = difflib.SequenceMatcher(None, code.splitlines(), patched.splitlines(), autojunk=False)
    cb, ca = [], []
    for tag, a1, a2, b1, b2 in sm.get_opcodes():
        if tag != "equal":
            cb += range(a1 + 1, a2 + 1)
            ca += range(b1 + 1, b2 + 1)
    return {
        "patched_code": patched,
        "changes": changes,
        "changed_before": cb,
        "changed_after": ca,
        "auto_count": sum(c["kind"] == "auto" for c in changes),
        "review_count": sum(c["kind"] != "auto" for c in changes),
        "disclaimer": DISCLAIMER,
    }
