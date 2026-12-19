from app import create_app
from src.analyzer import analyze
from src.remediation import remediate


def patch(code, lang):
    return remediate(code, lang, analyze(code, lang)["findings"])


def test_python_sql_is_parameterized():
    r = patch('cur.execute(f"SELECT * FROM users WHERE name = \'{name}\' AND id = {uid}")\n', "python")
    assert 'cur.execute("SELECT * FROM users WHERE name = ? AND id = ?", (name, uid))' in r["patched_code"]
    assert r["auto_count"] == 1 and "guarantee" in r["disclaimer"]


def test_concatenated_query_variable_gets_params():
    code = 'q = "SELECT * FROM t WHERE a = \'" + a + "\'"\ncur.execute(q)\n'
    out = patch(code, "python")["patched_code"]
    assert "q_params = (a,)" in out and "cur.execute(q, q_params)" in out


def test_java_prepared_statement():
    code = ('Statement stmt = conn.createStatement();\n'
            'String query = "SELECT * FROM users WHERE name = \'" + name + "\'";\n'
            'ResultSet rs = stmt.executeQuery(query);\n')
    out = patch(code, "java")["patched_code"]
    assert "prepareStatement(query)" in out and "setObject(1, name)" in out and "executeQuery()" in out


def test_no_findings_leaves_code_unchanged():
    code = "def add(a, b):\n    return a + b\n"
    r = patch(code, "python")
    assert r["patched_code"] == code and r["changes"] == []


def test_javascript_xss_and_secret():
    out = patch('el.innerHTML = v;\nconst apiKey = "abcdef123";\n', "javascript")["patched_code"]
    assert "el.textContent = v;" in out and "process.env.API_KEY" in out


def test_api_validation_and_success():
    c = create_app().test_client()
    assert c.post("/api/analyze", json={"code": "", "language": "python"}).status_code == 400
    assert c.post("/api/analyze", json={"code": "x", "language": "cobol"}).status_code == 400
    assert c.post("/api/analyze", data="nope").status_code == 400
    r = c.post("/api/analyze", json={"code": 'cur.execute(f"SELECT * FROM u WHERE n = \'{n}\'")', "language": "python"})
    body = r.get_json()
    assert r.status_code == 200 and body["findings"] and body["model"]["engine"] == "rule-based-fallback"
    assert c.get("/").status_code == 200
