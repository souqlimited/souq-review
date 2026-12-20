# Changelog

All notable changes to Souq Review are recorded here.

## [1.0.0] - 2026-12-20

- Go CLI and GitHub Action for AI pull request review with Nigerian compliance context.
- OpenAI Responses API support for `gpt-6.3-astra`, `gpt-6.1-terra` and `gpt-6-luna` (`store: false`).
- Anthropic Messages API support for `claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5` and `claude-haiku-5-5`.
- Deterministic pre-scan with 45 rules across secrets, Nigerian PII, infrastructure as code, GitHub workflows and application code, mapped to CBN CSF, NDPA 2023 and NDPC GAID 2025, NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS 4.0.
- Redaction before any model call and a second redaction pass over model output, reports, comments and audit details.
- Structured JSON review output parsed and validated: verdict, risk level, plain-English summary, risk explanation, findings, control impact, follow-ups and bounded suggested patches limited to changed files.
- Pull request comment create or update with a stable marker, plus step summary support.
- `dry-run` mode builds the redacted prompt and reports without calling the model or GitHub.
- Gate modes `warn` and `block` with configurable `fail_on` severity; provider errors degrade to a deterministic-only report.
- Commands: `review`, `models`, `rules`, `init`, `version`.
- Ships `action.yml`, `Dockerfile`, CI, release workflow and demo files.

[1.0.0]: https://github.com/souqlimited/souq-review/releases/tag/v1.0.0
