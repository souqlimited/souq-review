# Souq Review demo

Synthetic files for trying Souq Review without a model key.

```bash
tmp="$(mktemp -d)"
cd "$tmp"
git init -b main
git config user.email demo@example.com
git config user.name Demo
git commit --allow-empty -m base
cp -R /Users/finn/Desktop/souq_limited/_souqreview/examples/demo/. .
souqreview review --repo "$tmp" --dry-run --mode warn
cat souqreview-report/review.md
```

The dry run sends nothing to a provider. `prompt.md` shows the redacted prompt: the AWS key, the BVN value and the database password become `[REDACTED:<rule-id>]`.

Expected deterministic rule IDs include `SEC-AWS-ACCESS-KEY`, `SEC-DB-URL`, `NG-BVN`, `NG-PII-LOGGED`, `NG-PII-COLLECTION`, `IAC-TF-PUBLIC-STORAGE`, `IAC-TF-PUBLIC-DB`, `GH-WF-PULL-REQUEST-TARGET`, `GH-WF-WRITE-ALL-PERMISSIONS`, `GH-WF-UNPINNED-ACTION` and `GH-WF-EXPRESSION-INJECTION`.

To see the AI layer, export `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` and run the same command without `--dry-run`.
