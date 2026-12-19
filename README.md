# SentinelPatch – AI-Powered Secure Code Refactoring

SentinelPatch is a defensive code-security workbench. Paste Python, JavaScript or Java code, and it flags common vulnerability patterns, explains the root cause, and proposes a safer patch you can review side by side with the original.

> **Status:** hackathon prototype. The fine-tuning job on Adaption was still running when this project was written. No trained model is bundled, and no accuracy or performance figures are claimed.

## Problem statement
Injection, XSS, leaked secrets, and access-control bugs keep shipping because fixing them correctly takes context that many developers do not have at hand. Scanners report a finding but rarely show a corrected version.

## Proposed solution
1. Deterministic, defensive rules detect risky patterns and classify them by CWE and severity.
2. A rule-based remediation engine rewrites what it can do conservatively (parameterized SQL, no-shell commands, text-only DOM APIs, environment-based secrets, checked file paths) and marks everything else for manual review.
3. An optional fine-tuned model (Qwen base, trained on the Adaption dataset) can later add explanations and patch suggestions. It is kept separate from the rules and clearly labelled when active.

## Key features
- Code editor, language selector (Python, JavaScript, Java), category selector or full scan
- Detection with CWE id, severity, confidence, root-cause explanation
- Patched code with before/after comparison, changed lines highlighted
- Copy patched code, clear input, example loader
- Explicit "rule-based fallback" badge whenever no model is used
- Submitted code is analyzed as text only: never executed, imported, or sent to a shell

| Category | CWE |
|---|---|
| SQL injection | CWE-89 |
| Cross-site scripting | CWE-79 |
| Hardcoded credentials | CWE-798 |
| Command injection | CWE-78 |
| Path traversal | CWE-22 |
| Broken access control (IDOR) | CWE-639 |

## Architecture
```
Browser (HTML/CSS/JS) ──POST /api/analyze──> Flask (app.py)
                                              ├─ src/analyzer.py       validation + rule matching
                                              ├─ src/security_rules.py rule definitions
                                              ├─ src/remediation.py    patch generation
                                              └─ src/model_service.py  optional model (env-configured)
```
See [docs/architecture.md](docs/architecture.md).

## Tech stack
Python 3.10+, Flask, vanilla HTML/CSS/JavaScript, pytest. Optional: Hugging Face `transformers`, `peft`, `torch`.

## Installation
```bash
git clone <your-repo-url> SentinelPatch && cd SentinelPatch
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                # optional
```

## Run
```bash
python app.py
```
Open http://127.0.0.1:5000. The server binds to localhost by default.

## Screenshots
| Workbench | Before / after |
|---|---|
| _screenshot placeholder_ `docs/img/workbench.png` | _screenshot placeholder_ `docs/img/diff.png` |

## Dataset
The Adaption dataset `code_security_remediation` (ID `273b6374-166a-4448-b92f-53fc92be3e08`, 600 examples) is **not included**. `sample_data/sample_examples.json` holds 6 small original demo records only. Fields and import steps: [docs/dataset.md](docs/dataset.md).

## Model training
Configured on Adaption AutoScientist: SFT, base `Qwen/Qwen3.5-2B`, LoRA rank 16, 2 epochs. The job was running at the time of writing; nothing here reports its results. Connecting the exported model: [docs/model_training.md](docs/model_training.md).

## Testing
```bash
python -m pytest
```
Covers SQL injection detection, parameterized remediation, no-finding handling, unsupported language, empty input, and the HTTP API.

## Limitations
Regex-based analysis misses issues and raises false alarms, tracks no data flow, and its patches need review and testing. See [docs/limitations.md](docs/limitations.md).

## Future improvements
AST-based analysis; more CWEs and languages; evaluation of the fine-tuned model against held-out data; patch verification by re-scanning; IDE and CI integration.

## License
MIT, see [LICENSE](LICENSE).
