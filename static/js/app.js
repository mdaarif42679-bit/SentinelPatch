(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const EXAMPLES = {
    python: 'import sqlite3\n\ndef get_user(conn, name):\n    cur = conn.cursor()\n    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n    return cur.fetchall()\n',
    javascript: 'app.get("/greet", (req, res) => {\n  document.getElementById("out").innerHTML = req.query.name;\n});\n',
    java: 'String query = "SELECT * FROM users WHERE name = \'" + name + "\'";\nStatement stmt = conn.createStatement();\nResultSet rs = stmt.executeQuery(query);\n',
  };
  let patched = "";

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  function renderCode(target, code, changed, cls) {
    const marks = new Set(changed);
    target.replaceChildren();
    code.split("\n").forEach((line, i) => {
      const row = el("div", "ln" + (marks.has(i + 1) ? " " + cls : ""));
      row.append(el("b", "", String(i + 1)), el("span", "", line || " "));
      target.append(row);
    });
  }

  function showError(msg) {
    $("error").textContent = msg;
    $("error").hidden = !msg;
  }

  function render(d) {
    $("empty").hidden = true;
    $("results").hidden = false;
    const s = $("status");
    s.className = "status " + (d.findings.length ? "bad" : "ok");
    s.textContent = d.findings.length
      ? `${d.findings.length} potential issue${d.findings.length > 1 ? "s" : ""} found by rule-based analysis`
      : "No issues found by the built-in rules. This does not prove the code is secure.";
    const box = $("findings");
    box.replaceChildren();
    d.findings.forEach((f) => {
      const c = el("div", "finding " + f.severity);
      c.append(el("h4", "", f.name));
      const meta = el("div", "meta");
      [f.cwe_id, "Severity: " + f.severity, "Confidence: " + f.confidence, "Line " + f.line].forEach((t) => meta.append(el("span", "", t)));
      c.append(meta, el("p", "", f.root_cause), el("code", "", f.snippet));
      box.append(c);
    });
    $("limits").replaceChildren(...d.limitations.map((t) => el("li", "", t)));
    const m = d.model;
    $("model-note").textContent = m.message;
    $("engine").textContent = "Engine: " + (m.used_model ? "fine-tuned model + rules" : "rule-based fallback");
    $("engine").className = "badge" + (m.used_model ? " model" : "");

    const r = d.remediation;
    patched = r.patched_code;
    $("compare").hidden = false;
    renderCode($("before"), $("code").value, r.changed_before, "chg-b");
    renderCode($("after"), patched, r.changed_after, "chg-a");
    $("changes").replaceChildren(...r.changes.map((c) => el("li", "", `Line ${c.line} (${c.kind}): ${c.description}`)));
    $("disclaimer").textContent = r.disclaimer;
    $("model-out").hidden = !m.suggestion;
    $("model-text").textContent = m.suggestion || "";
  }

  async function analyze() {
    showError("");
    const btn = $("analyze");
    btn.disabled = true;
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: $("code").value, language: $("language").value, category: $("category").value }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed.");
      render(data);
    } catch (e) {
      showError(e.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function copy() {
    const b = $("copy");
    try {
      await navigator.clipboard.writeText(patched);
    } catch {
      const t = el("textarea"); t.value = patched; document.body.append(t); t.select();
      document.execCommand("copy"); t.remove();
    }
    b.textContent = "Copied";
    setTimeout(() => (b.textContent = "Copy patched code"), 1500);
  }

  $("analyze").addEventListener("click", analyze);
  $("copy").addEventListener("click", copy);
  $("example").addEventListener("click", () => { $("code").value = EXAMPLES[$("language").value]; });
  $("clear").addEventListener("click", () => {
    $("code").value = ""; patched = ""; showError("");
    $("results").hidden = true; $("compare").hidden = true; $("empty").hidden = false;
  });
  fetch("/api/health").then((r) => r.json()).then((h) => {
    $("engine").textContent = "Engine: " + (h.model_configured ? "model configured" : "rule-based fallback");
  }).catch(() => { $("engine").textContent = "Engine: unavailable"; });
})();
