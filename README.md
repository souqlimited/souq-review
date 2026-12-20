# Souq Review

[![Release](https://img.shields.io/github/v/release/souqlimited/souq-review)](https://github.com/souqlimited/souq-review/releases)
[![Go Reference](https://img.shields.io/badge/Go%20Reference-pkg.go.dev-00ADD8?logo=go&logoColor=white)](https://pkg.go.dev/github.com/souqlimited/souq-review)
[![License](https://img.shields.io/github/license/souqlimited/souq-review)](./LICENSE)
[![Public Good](https://img.shields.io/badge/Public%20Good-yes-brightgreen)](https://github.com/souqlimited/souq-review)

AI pull request reviewer with Nigerian compliance context. Souq Review reads the change, runs a deterministic pre-scan for secrets, Nigerian PII, infrastructure, workflow and code risks, masks everything sensitive, then asks a model you choose to review the full context. It explains each risk to founders and risk officers, maps findings to controls, and suggests small patches for engineers.

> [!NOTE]
> BYOLL (Bring Your Own LLM Licence): you choose the provider and model, supply your own API key, and can point the client at your own proxy or regional gateway.

## Why Souq Review exists

Small Nigerian fintech, bank and SME teams rarely have a senior reviewer available on every pull request. Souq Review gives them a second pair of eyes that understands BVN, NIN, TIN, account numbers, consent, retention, CI/CD trust and the control language auditors use. Deterministic checks stay the gate, and the model adds judgement, explanation and patch suggestions.

## Supported models

| Provider | Model ID | Name | Context | Best for |
|---|---|---|---|---|
| OpenAI | `gpt-6.3-astra` | GPT-6.3 Astra | 1.05M | Flagship reasoning and coding; default for complex review |
| OpenAI | `gpt-6.1-terra` | GPT-6.1 Terra | 1.05M | Fast, efficient reasoning and clear writing |
| OpenAI | `gpt-6-luna` | GPT-6 Luna | 1.05M | Cost-sensitive, high-volume review |
| Anthropic | `claude-fable-5-2` | Claude Fable 5.2 | 1M | Demanding reasoning and long-horizon work |
| Anthropic | `claude-opus-5-5` | Claude Opus 5.5 | 1M | Long-running coding and knowledge work; default for Anthropic |
| Anthropic | `claude-sonnet-5-5` | Claude Sonnet 5.5 | 1M | Best balance of speed and intelligence |
| Anthropic | `claude-haiku-5-5` | Claude Haiku 5.5 | 1M | High-volume, latency-sensitive review |

Run `souqreview models` to print this table, or `souqreview models --provider anthropic --json` for automation.

OpenAI models are called through the Responses API (`/v1/responses`) with `store: false`. Anthropic models are called through the Messages API (`/v1/messages`). Model references: [OpenAI models](https://developers.openai.com/api/docs/models) and [Claude models](https://platform.claude.com/docs/en/models/overview).

## BYOLL: Bring Your Own LLM Licence

Souq Review ships no bundled model and runs no Souq-hosted inference. BYOLL means the language model stays a choice you own:

- **Your provider, your account.** Use OpenAI or Anthropic directly with your own API key. There is no Souq subscription key.
- **Your model, per repository.** Pick a flagship model for complex changes or a cheaper model for high-volume review in `.souqreview.yaml`, `--model` or the Action inputs. The provider is inferred from the model ID when you omit it.
- **Your endpoint.** Set `base_url` or `--base-url` to route through an internal proxy or regional gateway that exposes the OpenAI Responses or Anthropic Messages API for the supported model IDs. A self-hosted gateway can map those IDs to whatever backend you run.
- **No key needed to try it.** `--dry-run` builds the redacted prompt and reports locally. Leave the Action at `enabled: false` until you are ready to connect a model.
- **Your provider terms apply.** Data sent to the model is governed by the agreement with the provider or gateway you choose. Souq Review only sends redacted diff and file context, sets `store: false` for OpenAI requests, and adds no telemetry.

## What a review does

1. Collects the diff (`base...head`, or the working tree against `HEAD` plus untracked files when `--base` is empty). Lockfiles, binaries, generated and excluded paths are skipped.
2. Runs 45 deterministic rules on added lines and keeps the evidence with control mappings.
3. Redacts secrets and Nigerian PII from the diff and changed file context, then builds a prompt with explicit instructions to treat code as untrusted data.
4. Calls the selected model and parses a strict JSON response: verdict, risk level, plain-English summary, risk explanation, findings, control impact and follow-ups.
5. Validates suggested patches. A patch stays only when it touches files in this change, stays within size limits and contains no redacted values. Patches are advisory and never applied.
6. Masks the model output again, writes `review.md`, `review.json` and `audit.jsonl`, optionally appends the report to the step summary, and creates or updates one pull request comment identified by `<!-- souqreview:summary -->`.

A provider error or unreadable model response degrades to a deterministic-only report with a clear notice instead of failing the pipeline.

## Deterministic pre-scan

| Category | Examples |
|---|---|
| Secrets | AWS keys, private keys, GitHub and Slack tokens, Stripe live keys, Google API keys, Azure storage keys, database URLs, bearer tokens, JWTs, generic password assignments |
| Nigerian PII | BVN, NIN, TIN, NUBAN account numbers, Nigerian phone numbers in local and international format; PII written to logs, error messages or API responses; BVN/NIN collection and storage points |
| Infrastructure as code | Terraform public buckets, public databases, encryption off, open ingress; Kubernetes privileged and host namespaces; Docker Compose privileged, Docker socket and host network; CloudFormation public resources |
| GitHub workflows | `pull_request_target`, unpinned Actions, `write-all`, expression injection, `secrets: inherit`, long-lived cloud keys |
| Application code | Disabled TLS verification, user input to shell/`eval`, SQL string concatenation, wildcard CORS, unsanitised HTML, weak hashes |

Controls map to CBN CSF, NDPA 2023 and NDPC GAID 2025, NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS 4.0. A mapping is context, not an audit, certification or legal opinion.

## Install

```bash
cd _souqreview
go build -trimpath -o souqreview ./cmd/souqreview
./souqreview version
```

Or use the Docker image built from the [Dockerfile](Dockerfile), or the composite GitHub Action in [action.yml](action.yml).

## Quick start

```bash
./souqreview init
export OPENAI_API_KEY="..."          # use ANTHROPIC_API_KEY for Claude models
./souqreview review --base main --mode warn
```

Try it without a key first. Dry run builds the redacted prompt, the reports and the audit log, and makes no network calls:

```bash
./souqreview review --base main --dry-run
cat souqreview-report/review.md
cat souqreview-report/prompt.md
```

To review a Claude model:

```bash
export ANTHROPIC_API_KEY="..."
./souqreview review --base main --provider anthropic --model claude-sonnet-5-5
```

The provider is inferred from the model ID when `--provider` is omitted.

## Commands

| Command | Purpose |
|---|---|
| `souqreview review` | Review a diff and optionally post a pull request comment |
| `souqreview models` | List supported models (`--provider`, `--json`) |
| `souqreview rules` | List the deterministic rules (`--json`) |
| `souqreview init` | Write `.souqreview.yaml` (`--config`, `--force`) |
| `souqreview version` | Print the version |

### `review` flags

| Flag | Description |
|---|---|
| `--repo PATH` | Repository path (default `.`) |
| `--base REF`, `--head REF` | Diff range. Empty `--base` reviews the working tree against `HEAD` plus untracked files |
| `--config PATH` | Config file (default `.souqreview.yaml`) |
| `--provider NAME`, `--model ID` | Provider and model. See the model table |
| `--api-key-env NAME` | Environment variable that holds the key |
| `--base-url URL` | Override the provider API base URL (proxy, regional gateway, test server) |
| `--mode warn\|block` | Gate mode. Defaults to config, then `warn` |
| `--fail-on critical\|high\|medium\|low` | Minimum severity that blocks in `block` mode (default `high`) |
| `--out DIR`, `--format md,json` | Report directory and formats |
| `--max-diff-chars`, `--max-file-chars`, `--max-files` | Context limits sent to the model |
| `--exclude GLOBS` | Extra comma-separated exclusion globs |
| `--dry-run` | Build the redacted prompt and reports without calling the model or GitHub |
| `--pr NUMBER`, `--repo-slug OWNER/REPO`, `--event PATH` | Pull request context. Derived from the event file when present |
| `--token TOKEN`, `--api-url URL` | GitHub token and API URL for the comment. The token also falls back to `GITHUB_TOKEN` |
| `--no-comment` | Never create or update the pull request comment |
| `--summary` | Append the Markdown report to `GITHUB_STEP_SUMMARY` |
| `--quiet` | Reduce console output |

## Configuration

`souqreview init` writes this starter `.souqreview.yaml`:

```yaml
provider: openai            # openai or anthropic
model: gpt-6.3-astra        # see: souqreview models
mode: warn                  # warn or block
fail_on: high               # critical, high, medium or low

max_diff_chars: 60000
max_file_chars: 12000
max_files: 30
include_untracked: true

exclude:
  - "**/vendor/**"
  - "**/node_modules/**"
  - "**/package-lock.json"
  - "**/go.sum"

output: souqreview-report
formats: [md, json]
comment: true

base_url: ""
```

Precedence: command-line flags override the config file; provider environment variables override `base_url` when no flag is given.

## API keys and endpoints

Souq Review uses the key that belongs to the provider you selected:

- `OPENAI_API_KEY` for OpenAI models (`gpt-6.3-astra`, `gpt-6.1-terra`, `gpt-6-luna`).
- `ANTHROPIC_API_KEY` for Claude models (`claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`).
- The variable named by `--api-key-env`, when you store the key under a different name.

In the GitHub Action, pass the secret through the `api-key` input. The Action exports it as `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` for the selected provider, so the CLI only ever sees the provider variable. You can also set the provider variable directly in the job `env`.

Keys are never written to reports, comments, audit logs or error messages. There is no `--api-key` flag on purpose. Base URL overrides come from `--base-url`, then `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL`, then `base_url` in config.

## Gate behaviour

| Mode | Behaviour |
|---|---|
| `warn` | Writes reports and comments, exits `0` |
| `block` | Same, but exits `1` when any AI or deterministic finding meets `fail_on`, or when the verdict is `request_changes` with risk at or above `fail_on` |

Exit codes: `0` success or not blocked, `1` blocked, `2` usage, configuration, diff or missing-key error. Provider failures degrade gracefully and do not return `2`.

## GitHub Action

The Action is disabled by default for regulated clients. It exits `0` with a notice unless `enabled: true` is set. The caller must check out the repository; `fetch-depth: 0` is recommended so the base commit is available.

```yaml
name: Souq Review

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: souqlimited/souq-review@v1.0.0
        with:
          enabled: true
          provider: openai
          model: gpt-6.3-astra
          mode: warn
          api-key: ${{ secrets.OPENAI_API_KEY }}
```

To review with Claude:

```yaml
      - uses: souqlimited/souq-review@v1.0.0
        with:
          enabled: true
          provider: anthropic
          model: claude-opus-5-5
          api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

Action inputs: `enabled`, `provider`, `model`, `mode`, `fail-on`, `base`, `head`, `config`, `output`, `formats`, `exclude`, `max-diff-chars`, `max-file-chars`, `max-files`, `api-key`, `base-url`, `comment`, `summary`, `dry-run` and `token`. When `provider` and `model` are omitted, the Action falls back to `.souqreview.yaml`, then to OpenAI `gpt-6.3-astra`; set `provider: anthropic` or a Claude model ID to use Claude, which then defaults to `claude-opus-5-5`.

Fork pull requests receive a read-only token, so the comment call fails with a warning while the review, reports and exit code still work.

## Privacy and data handling

- Deterministic scanning, diff parsing, redaction and dry runs happen locally on the runner.
- Souq Review is BYOLL: it sends data only to the provider or gateway you configure with your own key. Only the redacted diff, redacted changed file context, deterministic evidence and control references are sent. Secrets and Nigerian PII are replaced with `[REDACTED:<rule-id>]` before the request leaves the runner.
- OpenAI requests set `store: false`. Anthropic requests use the standard Messages API.
- Use `base-url` or `--base-url` with a proxy or regional gateway when policy requires one. For regulated clients, run on self-hosted runners, keep the Action disabled or use `dry-run` only.
- The audit log records actions, counts, providers, models and masked locations. It never stores code, secrets or personal data.
- Code and comments are treated as untrusted input. The system prompt tells the model to ignore instructions found in them.

## Outputs

| File | Contents |
|---|---|
| `review.md` | Pull request comment and human report: verdict, risk, summary, plain-English explanation, AI findings, deterministic evidence table, control impact, follow-ups |
| `review.json` | Full structured report including metadata, usage, redaction count, blocking reason and exit code |
| `prompt.md` | Redacted prompt, written on `--dry-run` only |
| `audit.jsonl` | Append-only audit log of review activity |

Suggested patches from the model are advisory. Deterministic fixes belong in Souq Guard's `fix` mode.

## Development

```bash
gofmt -l .
go vet ./...
go test ./...
go build ./cmd/souqreview
```

### Licence

This project is licensed under the [MIT License](./LICENSE).

### Security

See [SECURITY.md](SECURITY.md) for reporting a vulnerability in Souq Review itself.

### Copyright

(c) 2026 [Souq Limited](https://souqlimited.org/). All Rights Reserved.
