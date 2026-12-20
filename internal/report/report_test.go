package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-review/internal/model"
)

func sampleReview() *model.Review {
	return &model.Review{
		Meta: model.Meta{
			Version: model.Version, RunID: "run-1", GeneratedAt: "2026-12-20T10:00:00Z",
			Provider: "openai", Model: "gpt-6.3-astra", Status: model.StatusCompleted,
			Mode: model.ModeBlock, FailOn: "high", FilesChanged: 1, FilesReviewed: 1,
			Redactions: 3, PromptChars: 1234, BlockingRule: "finding severity high meets fail_on high",
		},
		Verdict:         model.VerdictRequestChanges,
		RiskLevel:       "high",
		Summary:         "The change logs customer identity data.",
		RiskExplanation: "A customer's identity number could leak into logs.",
		Findings: []model.Finding{{
			Source: model.SourceAI, Title: "Customer BVN is logged", Category: "PII",
			Severity: "high", Confidence: "high", File: "src/payment.ts", Line: 2,
			Evidence: "logger.info(mask)", Explanation: "Explanation text.",
			WhyItMatters: "Impact text.", Recommendation: "Remove the field.",
			PlainEnglish:   "A customer number may be logged.",
			Controls:       []string{"NDPA 2023 s.24 (Security measures)"},
			SuggestedPatch: "diff --git a/src/payment.ts b/src/payment.ts\n--- a/src/payment.ts\n+++ b/src/payment.ts\n@@ -1,2 +1,2 @@\n-old\n+new",
		}},
		Deterministic: []model.Finding{{
			ID: "NG-BVN", Source: model.SourceDeterministic, Title: "Bank Verification Number in the change",
			Category: "PII", Severity: "high", Confidence: "high", File: "src/payment.ts", Line: 2,
			Evidence: `const bvn = "••••8462"`, Recommendation: "Remove the value.",
			Controls: []string{"NDPA 2023 s.24 (Security measures)"},
		}},
		ControlImpact: []model.ControlImpact{{
			Control: "NDPA 2023 s.24 (Security measures)", Frameworks: []string{"NDPA 2023"},
			Impact: "Weakens customer data protection", Files: []string{"src/payment.ts"},
		}},
		FollowUps: []string{"Confirm the retention period"},
		Blocked:   true,
		ExitCode:  1,
	}
}

func TestRenderMarkdown(t *testing.T) {
	md := RenderMarkdown(sampleReview())
	for _, want := range []string{
		CommentMarker,
		"# Souq Review",
		"**Verdict:** Request changes",
		"**Risk:** High",
		"blocked: finding severity high meets fail_on high",
		"## Summary",
		"## For founders and risk officers",
		"## AI review findings (1)",
		"### [High] Customer BVN is logged — `src/payment.ts:2`",
		"**Suggested patch (advisory, not applied):**",
		"```diff",
		"## Deterministic evidence (1)",
		"| High | `NG-BVN`",
		"## Control impact",
		"## Follow-ups",
		"3 redaction(s)",
		"not an audit, certification or legal opinion",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestRenderMarkdownEmptyAndProviderError(t *testing.T) {
	rev := &model.Review{
		Meta:          model.Meta{Status: model.StatusProviderError, Mode: model.ModeWarn, Provider: "anthropic", Model: "claude-opus-5-5"},
		Verdict:       model.VerdictComment,
		RiskLevel:     "low",
		Summary:       "The AI review could not complete.",
		ProviderError: "anthropic: HTTP 429: Rate limited",
	}
	md := RenderMarkdown(rev)
	for _, want := range []string{"No additional findings were returned by the model.", "No deterministic findings.", "The model review did not complete", "Rate limited"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "## Control impact") || strings.Contains(md, "## Follow-ups") {
		t.Error("empty sections should be omitted")
	}
}

func TestWriteAllAndPrompt(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	paths, err := WriteAll(out, sampleReview(), []string{"md", "json"})
	if err != nil {
		t.Fatalf("WriteAll: %v", err)
	}
	if paths["md"] == "" || paths["json"] == "" {
		t.Fatalf("missing paths: %+v", paths)
	}
	data, err := os.ReadFile(paths["json"])
	if err != nil {
		t.Fatal(err)
	}
	var decoded model.Review
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Verdict != model.VerdictRequestChanges || len(decoded.Findings) != 1 || !decoded.Blocked {
		t.Errorf("round trip lost data: %+v", decoded)
	}
	promptPath, err := WritePrompt(out, "system text", "user text")
	if err != nil {
		t.Fatalf("WritePrompt: %v", err)
	}
	prompt, err := os.ReadFile(promptPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prompt), "system text") || !strings.Contains(string(prompt), "user text") {
		t.Errorf("prompt file incomplete:\n%s", prompt)
	}
}
