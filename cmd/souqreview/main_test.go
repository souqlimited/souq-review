package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-review/internal/config"
	"github.com/souqlimited/souq-review/internal/llm"
	"github.com/souqlimited/souq-review/internal/model"
)

const (
	testAWSKey = "AKIAZ7Q2R4T6Y8U0W2X4"
	testBVN    = "27150938462"
)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	return dir
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDryRunReview(t *testing.T) {
	dir := initRepo(t)
	write(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	write(t, dir, "src/payment.ts", "export function pay(customer: any) {\n  console.log(\"bvn\", customer.bvn);\n  const key = \""+testAWSKey+"\";\n}\n")
	write(t, dir, "infra/main.tf", "resource \"aws_db_instance\" \"db\" {\n  publicly_accessible = true\n}\n")

	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{"review", "--repo", dir, "--dry-run", "--out", out, "--quiet"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dry-run exit = %d, stderr: %s", code, stderr.String())
	}
	for _, name := range []string{"review.md", "review.json", "prompt.md", "audit.jsonl"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	prompt, err := os.ReadFile(filepath.Join(out, "prompt.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{testAWSKey, testBVN} {
		if strings.Contains(string(prompt), leak) {
			t.Errorf("prompt leaked %q", leak)
		}
	}
	if !strings.Contains(string(prompt), "[REDACTED:SEC-AWS-ACCESS-KEY]") {
		t.Errorf("prompt missing redaction marker:\n%s", prompt)
	}
	data, err := os.ReadFile(filepath.Join(out, "review.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rev struct {
		Meta struct {
			Status       string `json:"status"`
			DryRun       bool   `json:"dry_run"`
			Redactions   int    `json:"redactions"`
			FilesChanged int    `json:"files_changed"`
		} `json:"meta"`
		Deterministic []struct {
			ID string `json:"id"`
		} `json:"deterministic_findings"`
	}
	if err := json.Unmarshal(data, &rev); err != nil {
		t.Fatal(err)
	}
	if rev.Meta.Status != "dry_run" || !rev.Meta.DryRun || rev.Meta.Redactions < 1 || rev.Meta.FilesChanged != 2 {
		t.Errorf("unexpected dry-run meta: %+v", rev.Meta)
	}
	ids := map[string]bool{}
	for _, f := range rev.Deterministic {
		ids[f.ID] = true
	}
	for _, id := range []string{"SEC-AWS-ACCESS-KEY", "NG-PII-LOGGED", "IAC-TF-PUBLIC-DB"} {
		if !ids[id] {
			t.Errorf("missing deterministic rule %s in report: %+v", id, rev.Deterministic)
		}
	}

	// Block mode still applies to deterministic findings during a dry run.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"review", "--repo", dir, "--dry-run", "--mode", "block", "--fail-on", "critical", "--out", filepath.Join(t.TempDir(), "out2"), "--quiet"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("block dry-run exit = %d, want 1, stderr: %s", code, stderr.String())
	}
}

func TestReviewMissingAPIKey(t *testing.T) {
	dir := initRepo(t)
	write(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	write(t, dir, "src/app.ts", "export const x = 1;\n")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")

	var stdout, stderr bytes.Buffer
	code := run([]string{"review", "--repo", dir, "--out", filepath.Join(t.TempDir(), "out"), "--quiet"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("missing key exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "missing API key") || !strings.Contains(stderr.String(), "OPENAI_API_KEY") {
		t.Errorf("unexpected stderr: %s", stderr.String())
	}
}

func TestResolveAPIKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "openai-key")
	t.Setenv("ANTHROPIC_API_KEY", "anthropic-key")
	t.Setenv("CUSTOM_KEY", "custom-key")
	cases := []struct {
		provider, custom, want, wantEnv string
	}{
		{"openai", "", "openai-key", "OPENAI_API_KEY"},
		{"anthropic", "", "anthropic-key", "ANTHROPIC_API_KEY"},
		{"openai", "CUSTOM_KEY", "custom-key", "CUSTOM_KEY"},
		{"anthropic", "CUSTOM_KEY", "custom-key", "CUSTOM_KEY"},
	}
	for _, tc := range cases {
		key, envName, err := resolveAPIKey(tc.provider, tc.custom)
		if err != nil {
			t.Errorf("resolveAPIKey(%s, %s): %v", tc.provider, tc.custom, err)
			continue
		}
		if key != tc.want || envName != tc.wantEnv {
			t.Errorf("resolveAPIKey(%s, %s) = %q/%q, want %q/%q", tc.provider, tc.custom, key, envName, tc.want, tc.wantEnv)
		}
	}
	t.Setenv("OPENAI_API_KEY", "")
	if _, _, err := resolveAPIKey("openai", ""); err == nil || !strings.Contains(err.Error(), "OPENAI_API_KEY") {
		t.Errorf("expected missing OPENAI_API_KEY error, got %v", err)
	}
	if _, _, err := resolveAPIKey("openai", "CUSTOM_EMPTY_KEY"); err == nil || !strings.Contains(err.Error(), "CUSTOM_EMPTY_KEY") {
		t.Errorf("expected missing custom env error, got %v", err)
	}
}

func TestModelsRulesInitCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"models"}, &stdout, &stderr); code != 0 {
		t.Fatalf("models exit = %d", code)
	}
	for _, id := range []string{"gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna", "claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"} {
		if !strings.Contains(stdout.String(), id) {
			t.Errorf("models output missing %s", id)
		}
	}
	stdout.Reset()
	if code := run([]string{"models", "--provider", "anthropic", "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("models json exit = %d", code)
	}
	var models []llm.Model
	if err := json.Unmarshal(stdout.Bytes(), &models); err != nil {
		t.Fatalf("models json: %v", err)
	}
	if len(models) != 4 {
		t.Errorf("expected 4 anthropic models, got %d", len(models))
	}

	stdout.Reset()
	if code := run([]string{"rules"}, &stdout, &stderr); code != 0 {
		t.Fatalf("rules exit = %d", code)
	}
	for _, id := range []string{"SEC-AWS-ACCESS-KEY", "NG-BVN", "IAC-TF-PUBLIC-DB", "GH-WF-PULL-REQUEST-TARGET"} {
		if !strings.Contains(stdout.String(), id) {
			t.Errorf("rules output missing %s", id)
		}
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".souqreview.yaml")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init", "--config", cfgPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init exit = %d, stderr: %s", code, stderr.String())
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("init did not write config: %v", err)
	}
	if code := run([]string{"init", "--config", cfgPath}, &stdout, &stderr); code != 2 {
		t.Errorf("second init exit = %d, want 2", code)
	}
	if code := run([]string{"init", "--config", cfgPath, "--force"}, &stdout, &stderr); code != 0 {
		t.Errorf("init --force exit = %d", code)
	}
}

func TestAnthropicProviderWithoutModelUsesAnthropicDefault(t *testing.T) {
	dir := initRepo(t)
	write(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	write(t, dir, "src/app.ts", "export const x = 1;\n")
	cfgPath := filepath.Join(t.TempDir(), ".souqreview.yaml")
	if err := os.WriteFile(cfgPath, []byte("provider: anthropic\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{"review", "--repo", dir, "--config", cfgPath, "--dry-run", "--out", out, "--quiet"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dry-run with anthropic config exit = %d, stderr: %s", code, stderr.String())
	}
	data, err := os.ReadFile(filepath.Join(out, "review.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rev model.Review
	if err := json.Unmarshal(data, &rev); err != nil {
		t.Fatal(err)
	}
	if rev.Meta.Provider != "anthropic" || rev.Meta.Model != "claude-opus-5-5" {
		t.Errorf("expected anthropic default model, got %s/%s", rev.Meta.Provider, rev.Meta.Model)
	}
}

func TestApplyReviewFlags(t *testing.T) {
	cfg := config.Default()
	applyReviewFlags(&cfg, &reviewFlags{modelID: "claude-sonnet-5-5"})
	if cfg.Provider != "anthropic" || cfg.Model != "claude-sonnet-5-5" {
		t.Errorf("model should infer provider: %+v", cfg)
	}
	cfg = config.Default()
	applyReviewFlags(&cfg, &reviewFlags{provider: "anthropic"})
	if cfg.Provider != "anthropic" || cfg.Model != "" {
		t.Errorf("provider switch should clear foreign default model: %+v", cfg)
	}
	m, err := llm.ResolveModel(cfg.Provider, cfg.Model)
	if err != nil || m.ID != "claude-opus-5-5" {
		t.Errorf("expected anthropic default model, got %+v, %v", m, err)
	}
	cfg = config.Default()
	applyReviewFlags(&cfg, &reviewFlags{modelID: "gpt-6-luna", provider: "openai"})
	if cfg.Provider != "openai" || cfg.Model != "gpt-6-luna" {
		t.Errorf("explicit provider/model failed: %+v", cfg)
	}
}

func TestPRReviewEndToEndOpenAI(t *testing.T) {
	dir := initRepo(t)
	write(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	baseSHA := gitRun(t, dir, "rev-parse", "main")
	gitRun(t, dir, "checkout", "-b", "feature")
	write(t, dir, "src/app.ts", "export function handle(customer: any) {\n  console.log(\"bvn\", customer.bvn);\n  const key = \""+testAWSKey+"\";\n}\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")
	headSHA := gitRun(t, dir, "rev-parse", "HEAD")

	eventPath := filepath.Join(t.TempDir(), "event.json")
	event := fmt.Sprintf(`{"number":7,"pull_request":{"number":7,"base":{"sha":%q,"ref":"main"},"head":{"sha":%q,"ref":"feature","repo":{"full_name":"acme/app"}}},"repository":{"full_name":"acme/app"}}`, baseSHA, headSHA)
	if err := os.WriteFile(eventPath, []byte(event), 0o644); err != nil {
		t.Fatal(err)
	}

	reviewJSON := map[string]any{
		"verdict":          "comment",
		"risk_level":       "medium",
		"summary":          "The change logs customer identity data and includes a cloud key.",
		"risk_explanation": "Customer identity data could leak and the cloud key should be rotated.",
		"findings": []map[string]any{{
			"title":           "Customer BVN is logged",
			"severity":        "medium",
			"confidence":      "medium",
			"category":        "PII",
			"file":            "src/app.ts",
			"line":            2,
			"evidence":        `console.log("bvn", customer.bvn)`,
			"explanation":     "The function writes a customer identifier to standard output.",
			"why_it_matters":  "Logs spread to support and monitoring tools.",
			"recommendation":  "Mask or remove the value from the log.",
			"plain_english":   "A customer number may be written to log files.",
			"controls":        []string{"NDPA 2023 s.24 (Security measures)"},
			"suggested_patch": "diff --git a/src/app.ts b/src/app.ts\n--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1,2 +1,2 @@\n-  console.log(\"bvn\", customer.bvn);\n+  console.log(\"bvn\", mask(customer.bvn));",
		}},
		"control_impact": []map[string]any{},
		"follow_ups":     []string{"Rotate the cloud key"},
	}
	reviewText, err := json.Marshal(reviewJSON)
	if err != nil {
		t.Fatal(err)
	}

	var aiInput string
	var aiModel string
	var aiStore any
	openaiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/responses" || r.Method != http.MethodPost {
			t.Errorf("unexpected OpenAI request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected OpenAI auth header: %q", r.Header.Get("Authorization"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		aiModel, _ = body["model"].(string)
		aiStore = body["store"]
		aiInput, _ = body["input"].(string)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"model": "gpt-6.1-terra",
			"output": []map[string]any{{
				"type": "message",
				"content": []map[string]any{{
					"type": "output_text",
					"text": string(reviewText),
				}},
			}},
			"usage": map[string]int{"input_tokens": 150, "output_tokens": 70},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer openaiServer.Close()

	var commentBody map[string]string
	githubServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/7/comments":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/7/comments":
			_ = json.NewDecoder(r.Body).Decode(&commentBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "body": commentBody["body"]})
		default:
			t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer githubServer.Close()

	t.Setenv("OPENAI_API_KEY", "test-key")
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"review", "--repo", dir, "--event", eventPath,
		"--provider", "openai", "--model", "gpt-6.1-terra", "--base-url", openaiServer.URL,
		"--token", "gh-token", "--api-url", githubServer.URL,
		"--out", out, "--mode", "warn",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("review exit = %d, stderr: %s", code, stderr.String())
	}
	if aiModel != "gpt-6.1-terra" || aiStore != false {
		t.Errorf("unexpected OpenAI request: model=%q store=%v", aiModel, aiStore)
	}
	for _, leak := range []string{testAWSKey, testBVN} {
		if strings.Contains(aiInput, leak) {
			t.Errorf("OpenAI input leaked %q", leak)
		}
	}
	if !strings.Contains(aiInput, "[REDACTED:SEC-AWS-ACCESS-KEY]") || !strings.Contains(aiInput, "NG-PII-LOGGED") {
		t.Errorf("OpenAI input missing redaction marker or deterministic evidence:\n%s", aiInput)
	}
	if !strings.Contains(stdout.String(), "Souq Review: completed (openai/gpt-6.1-terra)") {
		t.Errorf("unexpected stdout:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "created comment 42 on PR #7") {
		t.Errorf("expected comment confirmation, got:\n%s", stdout.String())
	}
	body := commentBody["body"]
	for _, want := range []string{"<!-- souqreview:summary -->", "Customer BVN is logged", "`SEC-AWS-ACCESS-KEY`", "Rotate the cloud key", "NDPA 2023 s.24"} {
		if !strings.Contains(body, want) {
			t.Errorf("comment missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, testAWSKey) || strings.Contains(body, testBVN) {
		t.Errorf("comment leaked sensitive data:\n%s", body)
	}

	reportData, err := os.ReadFile(filepath.Join(out, "review.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rev model.Review
	if err := json.Unmarshal(reportData, &rev); err != nil {
		t.Fatal(err)
	}
	if rev.Meta.Status != model.StatusCompleted || rev.Meta.Provider != "openai" || rev.Meta.Model != "gpt-6.1-terra" {
		t.Errorf("unexpected report meta: %+v", rev.Meta)
	}
	if rev.Meta.Base != baseSHA {
		t.Errorf("base from event not used: %q", rev.Meta.Base)
	}
	if len(rev.Findings) != 1 || rev.Findings[0].Title != "Customer BVN is logged" {
		t.Errorf("unexpected AI findings: %+v", rev.Findings)
	}
	if len(rev.Deterministic) != 2 {
		t.Errorf("expected 2 deterministic findings, got %+v", rev.Deterministic)
	}
	if rev.Meta.InputTokens != 150 || rev.Meta.OutputTokens != 70 {
		t.Errorf("usage missing: %+v", rev.Meta)
	}
	auditRaw, err := os.ReadFile(filepath.Join(out, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"provider_call"`, `"action":"comment_created"`, `"action":"report_written"`} {
		if !strings.Contains(string(auditRaw), want) {
			t.Errorf("audit log missing %s:\n%s", want, auditRaw)
		}
	}
}

func TestPRReviewEndToEndAnthropic(t *testing.T) {
	dir := initRepo(t)
	write(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	baseSHA := gitRun(t, dir, "rev-parse", "main")
	gitRun(t, dir, "checkout", "-b", "feature")
	write(t, dir, "src/util.ts", "export const add = (a: number, b: number) => a + b;\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")
	headSHA := gitRun(t, dir, "rev-parse", "HEAD")

	eventPath := filepath.Join(t.TempDir(), "event.json")
	event := fmt.Sprintf(`{"number":9,"pull_request":{"number":9,"base":{"sha":%q},"head":{"sha":%q,"ref":"feature","repo":{"full_name":"acme/app"}}},"repository":{"full_name":"acme/app"}}`, baseSHA, headSHA)
	if err := os.WriteFile(eventPath, []byte(event), 0o644); err != nil {
		t.Fatal(err)
	}

	var gotModel string
	anthropicServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Method != http.MethodPost {
			t.Errorf("unexpected Anthropic request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("x-api-key") != "anthropic-key" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("unexpected Anthropic headers: %v", r.Header)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotModel, _ = body["model"].(string)
		payload, _ := json.Marshal(map[string]any{
			"verdict": "approve", "risk_level": "low",
			"summary":          "The change adds a small helper with no security impact.",
			"risk_explanation": "No customer data or infrastructure settings changed.",
			"findings":         []any{}, "control_impact": []any{}, "follow_ups": []any{},
		})
		resp := map[string]any{
			"model": "claude-fable-5-2",
			"content": []map[string]any{
				{"type": "thinking", "thinking": "internal reasoning"},
				{"type": "text", "text": string(payload)},
			},
			"stop_reason": "end_turn",
			"usage":       map[string]int{"input_tokens": 90, "output_tokens": 40},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer anthropicServer.Close()

	var patchedBody string
	githubServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh-env-token" {
			t.Errorf("unexpected GitHub auth header: %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/9/comments":
			_, _ = w.Write([]byte(`[{"id":9,"body":"<!-- souqreview:summary --> old review"}]`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/comments/9":
			var payload map[string]string
			_ = json.NewDecoder(r.Body).Decode(&payload)
			patchedBody = payload["body"]
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9, "body": patchedBody})
		default:
			t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer githubServer.Close()

	t.Setenv("ANTHROPIC_API_KEY", "anthropic-key")
	t.Setenv("GITHUB_TOKEN", "gh-env-token")
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"review", "--repo", dir, "--event", eventPath,
		"--provider", "anthropic", "--model", "claude-fable-5-2", "--base-url", anthropicServer.URL,
		"--api-url", githubServer.URL, "--out", out,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("review exit = %d, stderr: %s", code, stderr.String())
	}
	if gotModel != "claude-fable-5-2" {
		t.Errorf("Anthropic model = %q", gotModel)
	}
	if !strings.Contains(stdout.String(), "updated comment 9 on PR #9") {
		t.Errorf("expected comment update, got:\n%s", stdout.String())
	}
	if !strings.Contains(patchedBody, "The change adds a small helper") || !strings.Contains(patchedBody, "<!-- souqreview:summary -->") {
		t.Errorf("unexpected patched comment:\n%s", patchedBody)
	}
	reportData, err := os.ReadFile(filepath.Join(out, "review.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rev model.Review
	if err := json.Unmarshal(reportData, &rev); err != nil {
		t.Fatal(err)
	}
	if rev.Meta.Provider != "anthropic" || rev.Meta.Model != "claude-fable-5-2" || rev.Verdict != model.VerdictApprove || rev.RiskLevel != "low" {
		t.Errorf("unexpected review: %+v", rev)
	}
	if len(rev.Findings) != 0 || len(rev.Deterministic) != 0 {
		t.Errorf("expected no findings, got ai=%d det=%d", len(rev.Findings), len(rev.Deterministic))
	}
	auditRaw, _ := os.ReadFile(filepath.Join(out, "audit.jsonl"))
	if !strings.Contains(string(auditRaw), `"action":"comment_updated"`) {
		t.Errorf("audit log missing comment_updated:\n%s", auditRaw)
	}
}
