import pytest

from src.analyzer import InputError, analyze

SQLI_PY = 'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n'


def test_detects_sql_injection():
    r = analyze(SQLI_PY, "python")
    assert r["status"] == "findings"
    f = r["findings"][0]
    assert f["cwe_id"] == "CWE-89" and f["severity"] == "Critical" and f["line"] == 1


def test_parameterized_query_is_not_flagged():
    code = 'cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
    r = analyze(code, "python")
    assert r["status"] == "no_findings"
    assert any("does not mean the code is secure" in t for t in r["limitations"])


def test_missing_vulnerability_handling():
    r = analyze("def add(a, b):\n    return a + b\n", "python", "sql_injection")
    assert r["findings"] == [] and r["status"] == "no_findings"


def test_unsupported_language():
    with pytest.raises(InputError, match="Unsupported language"):
        analyze("print(1)", "cobol")


@pytest.mark.parametrize("code", ["", "   \n\t", None])
def test_empty_code(code):
    with pytest.raises(InputError, match="empty"):
        analyze(code, "python")


def test_unknown_category_and_oversize():
    with pytest.raises(InputError):
        analyze("x = 1", "python", "nope")
    with pytest.raises(InputError, match="too long"):
        analyze("x" * 60_000, "python")


def test_other_categories_detected():
    assert analyze('os.system("ping " + host)', "python")["findings"][0]["cwe_id"] == "CWE-78"
    assert analyze('el.innerHTML = x;', "javascript")["findings"][0]["cwe_id"] == "CWE-79"
    assert analyze('String password = "hunter22";', "java")["findings"][0]["cwe_id"] == "CWE-798"
