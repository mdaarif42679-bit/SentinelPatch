# Architecture

**Request flow.** The browser sends `{code, language, category}` to `POST /api/analyze`. `analyzer.validate_input` rejects empty, binary, oversized (>50,000 chars) input and unsupported languages or categories (HTTP 400). `analyzer.analyze` runs line-based regex rules from `security_rules.py`. `remediation.remediate` builds a patch and a changed-line map. `model_service` adds an optional model suggestion. The JSON response contains `findings`, `remediation`, `model`, and `limitations`.

**Separation of concerns.** Deterministic rules and remediation never import the model code. The model layer is lazy: `transformers` and `peft` are imported only when `SENTINELPATCH_MODEL_PATH` is set. If loading or generation fails, the service returns `engine: "rule-based-fallback"` with a message.

**Safety properties.** Submitted code is treated as text: no `exec`, `eval`, import, subprocess, or file access based on it. The model path comes from the environment, never from a request. Model output is shown as plain text (the UI uses `textContent`). Responses carry a restrictive Content-Security-Policy.

**Remediation.** Rewrites are quote- and bracket-aware and conservative. If a line cannot be rewritten confidently, a `SentinelPatch: manual review needed` comment is inserted. Broken-access-control output is a template to adapt.
