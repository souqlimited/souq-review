package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-review/internal/audit"
	"github.com/souqlimited/souq-review/internal/llm"
	"github.com/souqlimited/souq-review/internal/model"
	"github.com/souqlimited/souq-review/internal/rules"
)

type fakeProvider struct {
	name  string
	model string
	text  string
	err   error
	calls int
	last  llm.Request
}

func (f *fakeProvider) Name() string  { return f.name }
func (f *fakeProvider) Model() string { return f.model }
func (f *fakeProvider) Complete(_ context.Context, req llm.Request) (llm.Response, error) {
	f.calls++
	f.last = req
	if f.err != nil {
		return llm.Response{}, f.err
	}
	return llm.Response{Text: f.text, Provider: f.name, Model: f.model, InputTokens: 120, OutputTokens: 60}, nil
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const testAWSKey = "AKIAZ7Q2R4T6Y8U0W2X4"
const testBVN = "27150938462"

func featureRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	writeFile(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	gitRun(t, dir, "checkout", "-b", "feature")
	writeFile(t, dir, "src/payment.ts", "export function pay(customer: any) {\n  console.log(\"bvn\", customer.bvn);\n  const key = \""+testAWSKey+"\";\n  return key;\n}\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")
	return dir
}

func testCatalog(t *testing.T) *rules.Catalog {
	t.Helper()
	cat, err := rules.New()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func aiJSON(verdict, risk string, findings string) string {
	return `{
  "verdict": "` + verdict + `",
  "risk_level": "` + risk + `",
  "summary": "The change logs customer identity data and embeds a live cloud key.",
  "risk_explanation": "Customer identity data could leak and the cloud key could be abused.",
  "findings": [` + findings + `],
  "control_impact": [{"control":"NDPA 2023 s.24 (Security measures)","frameworks":["NDPA 2023"],"impact":"Weakens customer data protection","files":["src/payment.ts"]}],
  "follow_ups": ["Confirm the key has been rotated"]
}`
}

func sampleAIFinding(severity string) string {
	return `{
    "title": "Customer BVN is logged",
    "severity": "` + severity + `",
    "confidence": "high",
    "category": "PII",
    "file": "src/payment.ts",
    "line": 2,
    "evidence": "const bvn = ` + "`" + testBVN + "`" + `",
    "explanation": "The function writes the customer BVN to standard output.",
    "why_it_matters": "Logs are copied to systems with wider access than the database.",
    "recommendation": "Remove the BVN from the log or mask it.",
    "plain_english": "A customer's bank identity number may end up in log files.",
    "controls": ["NDPA 2023 s.24 (Security measures)"],
    "suggested_patch": "diff --git a/src/payment.ts b/src/payment.ts\n--- a/src/payment.ts\n+++ b/src/payment.ts\n@@ -1,2 +1,2 @@\n-  console.log(\"bvn\", customer.bvn);\n+  console.log(\"bvn\", mask(customer.bvn));"
  }`
}

func TestRunCompleted(t *testing.T) {
	dir := featureRepo(t)
	provider := &fakeProvider{name: "openai", model: "gpt-6.3-astra", text: aiJSON("request_changes", "high", sampleAIFinding("high"))}
	var logs bytes.Buffer
	logger := audit.NewWriter(&logs, "run-test")
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeBlock, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, logger)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	rev := res.Review
	if provider.calls != 1 {
		t.Fatalf("provider calls = %d, want 1", provider.calls)
	}
	if rev.Meta.Status != model.StatusCompleted {
		t.Errorf("status = %s", rev.Meta.Status)
	}
	if rev.Verdict != model.VerdictRequestChanges || rev.RiskLevel != "critical" {
		t.Errorf("unexpected verdict/risk: %s/%s (risk should be raised to critical by the deterministic AWS key)", rev.Verdict, rev.RiskLevel)
	}
	if !rev.Blocked || rev.ExitCode != 1 {
		t.Errorf("expected blocked exit 1, got blocked=%v exit=%d reason=%q", rev.Blocked, rev.ExitCode, rev.Meta.BlockingRule)
	}
	if len(rev.Findings) != 1 || len(rev.ControlImpact) != 1 || len(rev.FollowUps) != 1 {
		t.Errorf("unexpected AI output sizes: findings=%d impact=%d followups=%d", len(rev.Findings), len(rev.ControlImpact), len(rev.FollowUps))
	}
	if len(rev.Deterministic) != 2 {
		t.Errorf("expected 2 deterministic findings (logged PII + AWS key), got %d: %+v", len(rev.Deterministic), rev.Deterministic)
	}
	if rev.Findings[0].SuggestedPatch == "" {
		t.Error("valid suggested patch for a changed file was dropped")
	}
	if rev.Findings[0].Source != model.SourceAI {
		t.Errorf("source = %q", rev.Findings[0].Source)
	}
	if rev.Meta.InputTokens != 120 || rev.Meta.OutputTokens != 60 {
		t.Errorf("usage not recorded: %+v", rev.Meta)
	}
	if rev.Meta.PromptChars == 0 || rev.Meta.Redactions < 2 {
		t.Errorf("prompt metadata missing: chars=%d redactions=%d", rev.Meta.PromptChars, rev.Meta.Redactions)
	}

	// The prompt must be redacted before it reaches the provider.
	for _, leak := range []string{testAWSKey, testBVN} {
		if strings.Contains(provider.last.User, leak) || strings.Contains(provider.last.System, leak) {
			t.Errorf("prompt leaked %q", leak)
		}
	}
	if !strings.Contains(provider.last.User, "[REDACTED:SEC-AWS-ACCESS-KEY]") {
		t.Errorf("prompt missing AWS redaction marker:\n%s", provider.last.User)
	}
	if !strings.Contains(provider.last.User, "Deterministic pre-scan evidence") || !strings.Contains(provider.last.User, "NG-PII-LOGGED") {
		t.Errorf("prompt missing deterministic evidence:\n%s", provider.last.User)
	}
	if !strings.Contains(provider.last.User, "src/payment.ts") {
		t.Error("prompt missing file context")
	}

	// Model output is sanitised again before it reaches reports.
	if strings.Contains(rev.Findings[0].Evidence, testBVN) || !strings.Contains(rev.Findings[0].Evidence, "[REDACTED:NG-BVN]") {
		t.Errorf("AI evidence was not redacted: %s", rev.Findings[0].Evidence)
	}
	if !strings.Contains(logs.String(), `"action":"review_completed"`) || !strings.Contains(logs.String(), `"action":"provider_call"`) {
		t.Errorf("audit log missing entries:\n%s", logs.String())
	}
}

func TestRunWarnModeDoesNotBlock(t *testing.T) {
	dir := featureRepo(t)
	provider := &fakeProvider{name: "openai", model: "gpt-6.3-astra", text: aiJSON("request_changes", "high", sampleAIFinding("high"))}
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeWarn, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Review.Blocked || res.Review.ExitCode != 0 {
		t.Errorf("warn mode must not block: %+v", res.Review.Meta)
	}
}

func TestRunBlockThreshold(t *testing.T) {
	dir := featureRepo(t)
	provider := &fakeProvider{name: "anthropic", model: "claude-sonnet-5-5", text: aiJSON("comment", "medium", sampleAIFinding("medium"))}
	// Deterministic findings include the critical AWS key, so fail_on critical blocks.
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "anthropic", Model: "claude-sonnet-5-5",
		Mode: model.ModeBlock, FailOn: "critical",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Review.Blocked || res.Review.ExitCode != 1 {
		t.Errorf("critical AWS key should block at fail_on critical: %+v", res.Review.Meta)
	}
	if res.Review.RiskLevel != "critical" {
		t.Errorf("risk should be raised to critical by deterministic finding, got %s", res.Review.RiskLevel)
	}
}

func TestDryRun(t *testing.T) {
	dir := featureRepo(t)
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeWarn, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
		DryRun: true,
	}, testCatalog(t), nil, nil)
	if err != nil {
		t.Fatalf("Run dry: %v", err)
	}
	rev := res.Review
	if rev.Meta.Status != model.StatusDryRun || !rev.Meta.DryRun {
		t.Errorf("unexpected dry-run meta: %+v", rev.Meta)
	}
	if res.Prompt == nil || len(res.Prompt.User) == 0 {
		t.Fatal("dry run should return the prompt")
	}
	for _, leak := range []string{testAWSKey, testBVN} {
		if strings.Contains(res.Prompt.User, leak) {
			t.Errorf("dry-run prompt leaked %q", leak)
		}
	}
	if len(rev.Deterministic) != 2 || rev.Findings == nil {
		t.Errorf("dry run should still include deterministic findings: %+v", rev.Deterministic)
	}
	if rev.ExitCode != 0 {
		t.Errorf("warn dry run exit = %d", rev.ExitCode)
	}
}

func TestProviderFailureDegrades(t *testing.T) {
	dir := featureRepo(t)
	provider := &fakeProvider{name: "openai", model: "gpt-6.3-astra", err: errors.New("upstream unavailable")}
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeWarn, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, nil)
	if err != nil {
		t.Fatalf("Run should degrade rather than fail: %v", err)
	}
	rev := res.Review
	if rev.Meta.Status != model.StatusProviderError || !strings.Contains(rev.ProviderError, "upstream unavailable") {
		t.Errorf("unexpected provider error state: %+v", rev.Meta)
	}
	if len(rev.Deterministic) != 2 || len(rev.Findings) != 0 {
		t.Errorf("deterministic evidence should survive provider failure: %+v", rev)
	}
	if rev.ExitCode != 0 {
		t.Errorf("warn mode should exit 0, got %d", rev.ExitCode)
	}
}

func TestUnparseableResponse(t *testing.T) {
	dir := featureRepo(t)
	provider := &fakeProvider{name: "openai", model: "gpt-6.3-astra", text: "I cannot produce JSON today."}
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeWarn, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Review.Meta.Status != model.StatusProviderError || !strings.Contains(res.Review.ProviderError, "could not be parsed") {
		t.Errorf("expected parse failure state, got %+v", res.Review.Meta)
	}
	if len(res.Review.Deterministic) != 2 {
		t.Errorf("deterministic findings lost: %+v", res.Review.Deterministic)
	}
}

func TestNoChanges(t *testing.T) {
	dir := featureRepo(t)
	gitRun(t, dir, "checkout", "main")
	provider := &fakeProvider{name: "openai", model: "gpt-6.3-astra", text: aiJSON("approve", "low", "")}
	res, err := Run(context.Background(), Options{
		Repo: dir, Base: "main", Head: "HEAD",
		Provider: "openai", Model: "gpt-6.3-astra",
		Mode: model.ModeWarn, FailOn: "high",
		MaxDiffChars: 60000, MaxFileChars: 12000, MaxFiles: 30,
	}, testCatalog(t), provider, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Review.Meta.Status != model.StatusNoChanges || provider.calls != 0 {
		t.Errorf("expected no_changes without provider call, got status=%s calls=%d", res.Review.Meta.Status, provider.calls)
	}
	if res.Review.ExitCode != 0 {
		t.Errorf("exit = %d", res.Review.ExitCode)
	}
}

func responseWithPatch(t *testing.T, patch string) string {
	t.Helper()
	resp := aiResponse{
		Verdict: "comment", RiskLevel: "medium", Summary: "s", RiskExplanation: "r",
		Findings: []aiFinding{{
			Title: "t", Severity: "high", Confidence: "high", Category: "PII",
			File: "src/payment.ts", Line: 2, Evidence: "e", Explanation: "e",
			WhyItMatters: "w", Recommendation: "r", PlainEnglish: "p",
			SuggestedPatch: patch,
		}},
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseAIResponseValidation(t *testing.T) {
	text := "Here is the review:\n```json\n" + aiJSON("approve", "nonsense", sampleAIFinding("HIGH")) + "\n```\nThanks"
	parsed, err := parseAIResponse(text, []string{"src/payment.ts"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Verdict != model.VerdictApprove || parsed.RiskLevel != "high" || len(parsed.Findings) != 1 {
		t.Errorf("unexpected parse result: %+v", parsed)
	}
	if parsed.Findings[0].Severity != "high" || parsed.Findings[0].Confidence != "high" {
		t.Errorf("severity/confidence not normalised: %+v", parsed.Findings[0])
	}

	// A valid patch touching a changed file is kept.
	validPatch := "diff --git a/src/payment.ts b/src/payment.ts\n--- a/src/payment.ts\n+++ b/src/payment.ts\n@@ -1,2 +1,2 @@\n-  console.log(\"bvn\", customer.bvn);\n+  console.log(\"bvn\", mask(customer.bvn));"
	if p, err := parseAIResponse(responseWithPatch(t, validPatch), []string{"src/payment.ts"}); err != nil || p.Findings[0].SuggestedPatch == "" {
		t.Errorf("valid patch should be kept: %+v, %v", p, err)
	}

	// Patches touching other files, traversal or redacted values are dropped.
	badPatches := []string{
		"diff --git a/other.ts b/other.ts\n--- a/other.ts\n+++ b/other.ts\n@@ -1 +1 @@\n-a\n+b",
		"diff --git a/../evil b/../evil\n--- a/../evil\n+++ b/../evil\n@@ -1 +1 @@\n-a\n+b",
		"diff --git a/src/payment.ts b/src/payment.ts\n--- a/src/payment.ts\n+++ b/src/payment.ts\n@@ -1 +1 @@\n-a\n+b\n+bvn = \"[REDACTED:NG-BVN]\"",
		"not a diff",
	}
	for _, patch := range badPatches {
		p, err := parseAIResponse(responseWithPatch(t, patch), []string{"src/payment.ts"})
		if err != nil {
			t.Fatalf("parse patch case: %v", err)
		}
		if len(p.Findings) != 1 || p.Findings[0].SuggestedPatch != "" {
			t.Errorf("expected patch to be dropped for %q, got %q", patch, p.Findings[0].SuggestedPatch)
		}
	}

	if _, err := parseAIResponse("no json here", nil); err == nil {
		t.Error("expected error for missing JSON")
	}
}
