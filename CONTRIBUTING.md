# Contributing

Issues and pull requests are welcome.

1. Open an issue for behaviour changes or new deterministic rules, describing the risk and the expected finding.
2. Keep changes small and deterministic. Run `gofmt -l .`, `go vet ./...` and `go test ./...` before opening a pull request.
3. Never include real customer data, live keys or production endpoints in fixtures or prompts. Use synthetic values.
4. When adding a model, update the catalog, tests, README model table and changelog together.
5. When adding a deterministic rule, include its control references, a test with a masking check and a false-positive case where relevant.

Model output is advisory. Do not add features that auto-apply model patches or auto-rotate secrets.
