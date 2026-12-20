// Package model defines the review report types shared across Souq Review.
package model

import "strings"

const (
	Version = "1.0.0"
	Tool    = "souqreview"
)

// Gate modes.
const (
	ModeWarn  = "warn"
	ModeBlock = "block"
)

// Review statuses.
const (
	StatusCompleted     = "completed"
	StatusDryRun        = "dry_run"
	StatusNoChanges     = "no_changes"
	StatusProviderError = "provider_error"
)

// Findings sources.
const (
	SourceDeterministic = "deterministic"
	SourceAI            = "ai"
)

// Review verdicts.
const (
	VerdictApprove        = "approve"
	VerdictComment        = "comment"
	VerdictRequestChanges = "request_changes"
)

// Finding is one issue, either from the deterministic pre-scan or from the
// model review.
type Finding struct {
	ID             string   `json:"id,omitempty"`
	Source         string   `json:"source"`
	Title          string   `json:"title"`
	Category       string   `json:"category,omitempty"`
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence,omitempty"`
	File           string   `json:"file,omitempty"`
	Line           int      `json:"line,omitempty"`
	Evidence       string   `json:"evidence,omitempty"`
	Explanation    string   `json:"explanation,omitempty"`
	WhyItMatters   string   `json:"why_it_matters,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	PlainEnglish   string   `json:"plain_english,omitempty"`
	Controls       []string `json:"controls,omitempty"`
	SuggestedPatch string   `json:"suggested_patch,omitempty"`
	Fingerprint    string   `json:"fingerprint,omitempty"`
}

// ControlImpact describes how a change affects a control or framework.
type ControlImpact struct {
	Control    string   `json:"control"`
	Frameworks []string `json:"frameworks,omitempty"`
	Impact     string   `json:"impact"`
	Files      []string `json:"files,omitempty"`
}

// Meta records how the review was produced.
type Meta struct {
	Version       string `json:"version"`
	RunID         string `json:"run_id"`
	GeneratedAt   string `json:"generated_at"`
	Repo          string `json:"repo,omitempty"`
	Base          string `json:"base,omitempty"`
	Head          string `json:"head,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Model         string `json:"model,omitempty"`
	Status        string `json:"status"`
	DryRun        bool   `json:"dry_run"`
	Mode          string `json:"mode"`
	FailOn        string `json:"fail_on,omitempty"`
	FilesChanged  int    `json:"files_changed"`
	FilesReviewed int    `json:"files_reviewed"`
	Redactions    int    `json:"redactions"`
	PromptChars   int    `json:"prompt_chars"`
	InputTokens   int    `json:"input_tokens,omitempty"`
	OutputTokens  int    `json:"output_tokens,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
	Truncated     bool   `json:"truncated,omitempty"`
	BlockingRule  string `json:"blocking_reason,omitempty"`
}

// Review is the full review report.
type Review struct {
	Meta            Meta            `json:"meta"`
	Verdict         string          `json:"verdict"`
	RiskLevel       string          `json:"risk_level"`
	Summary         string          `json:"summary"`
	RiskExplanation string          `json:"risk_explanation"`
	Findings        []Finding       `json:"findings"`
	Deterministic   []Finding       `json:"deterministic_findings"`
	ControlImpact   []ControlImpact `json:"control_impact"`
	FollowUps       []string        `json:"follow_ups"`
	ProviderError   string          `json:"provider_error,omitempty"`
	Blocked         bool            `json:"blocked"`
	ExitCode        int             `json:"exit_code"`
}

var severityRank = map[string]int{
	"critical": 4,
	"high":     3,
	"medium":   2,
	"low":      1,
	"info":     0,
}

// NormalizeSeverity returns a canonical lowercase severity or an empty string.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "blocker":
		return "critical"
	case "high", "major":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "minor":
		return "low"
	case "info", "informational", "none":
		return "info"
	default:
		return ""
	}
}

// SeverityRank orders severities from low to high.
func SeverityRank(s string) int {
	return severityRank[NormalizeSeverity(s)]
}

// MaxSeverity returns the highest severity found across the lists.
func MaxSeverity(lists ...[]Finding) string {
	best := "info"
	rank := -1
	for _, list := range lists {
		for _, f := range list {
			if r := SeverityRank(f.Severity); r > rank {
				rank = r
				best = NormalizeSeverity(f.Severity)
			}
		}
	}
	return best
}

// MeetsSeverity reports whether severity is at least threshold.
func MeetsSeverity(severity, threshold string) bool {
	return SeverityRank(severity) >= SeverityRank(threshold)
}

// NormalizeVerdict returns a valid verdict, defaulting to comment.
func NormalizeVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case VerdictApprove, "approved", "pass":
		return VerdictApprove
	case VerdictRequestChanges, "changes_requested", "request-changes", "block":
		return VerdictRequestChanges
	default:
		return VerdictComment
	}
}

// NormalizeConfidence returns low, medium or high.
func NormalizeConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}
