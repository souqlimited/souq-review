# Security policy

Report suspected vulnerabilities privately to tech@souqlimited.org. Do not open a public issue for a security report.

Include the affected version, the command or workflow, a redacted reproduction and the impact you expect. We acknowledge reports within two working days and share a remediation timeline after triage.

## Handling secrets and personal data

Souq Review is BYOL (bring your own LLM): it sends redacted diff and file context only to the OpenAI or Anthropic provider, or gateway, that you configure with your own key. Do not place API keys in `.souqreview.yaml`, command-line flags, committed `.env` files or logs. Use `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` through environment variables or repository and environment secrets. In the GitHub Action, the `api-key` input is exported as the matching provider variable. Use `--dry-run`, or keep the Action disabled, when no model call is allowed.

If a key or customer identifier reaches a pull request comment, report or audit log, treat it as exposed, rotate it, and open a report so we can trace the path.
