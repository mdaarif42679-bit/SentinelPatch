# Dataset

## Adaption dataset (not included)
- Name: `code_security_remediation`
- ID: `273b6374-166a-4448-b92f-53fc92be3e08`
- Size: 600 examples
- Fields: `programming_language`, `source_code`, `vulnerability_detected`, `cwe_id`, `severity`, `root_cause_explanation`, `patched_code`, `category`, `difficulty`

This repository does not contain these rows. Obtain an export only through the platform and only as its terms and your rights allow. Export options depend on the platform, so check Adaption's documentation.

## Demo sample
`sample_data/sample_examples.json` has 6 small, original, hand-written records using the same field names. They are for demonstration and tests, not training.

## Importing an export
Place the file at `data/code_security_remediation.jsonl` (git-ignore it if licensing requires), then:
```python
import json
rows = [json.loads(l) for l in open("data/code_security_remediation.jsonl", encoding="utf-8")]
required = {"programming_language","source_code","vulnerability_detected","cwe_id","severity",
            "root_cause_explanation","patched_code","category","difficulty"}
bad = [i for i, r in enumerate(rows) if not required <= r.keys()]
print(len(rows), "rows;", len(bad), "missing fields")
```
