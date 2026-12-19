# Limitations

- Detection is line-based regex matching. Multi-line statements, aliased imports, helper wrappers, and framework-specific protections can cause false negatives or false positives.
- No data-flow or taint tracking: a safe-looking line may receive untrusted data, and a flagged line may receive only trusted data.
- Broken access control (CWE-639) is a heuristic: it flags ID lookups when no ownership or auth keyword appears anywhere in the snippet. Confidence is marked low.
- Patches are textual rewrites. SQL placeholders use `?` (SQLite style); other drivers may need `%s` or named parameters. JavaScript `exec` becomes `execFile`, which changes shell semantics. The Java HTML patch needs the OWASP Java Encoder library.
- When one line triggers several categories, only the first fixable one is rewritten.
- A patch never guarantees complete security. Review, test, and run real scanners and code review before use.
- The optional model output is unverified and may be wrong or unsafe.
