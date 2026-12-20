// Package review orchestrates diff collection, deterministic pre-scan,
// redacted prompt building, the model call and report assembly.
package review

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/souqlimited/souq-review/internal/audit"
	"github.com/souqlimited/souq-review/internal/diff"
	"github.com/souqlimited/souq-review/internal/llm"
	"github.com/souqlimited/souq-review/internal/model"
	"github.com/souqlimited/souq-review/internal/rules"
)

// Options controls one review run.
type Options struct {
	Repo            string
	Base            string
	Head            string
	Provider        string
	Model           string
	Mode            string
	FailOn          string
	MaxDiffChars    int
	MaxFileChars    int
	MaxFiles        int
	Exclude         []string
	DryRun          bool
	SkipUntracked   bool
	RunID           string
	MaxOutputTokens int
}

// Result is the review report plus the redacted prompt that was built.
type Result struct {
	Review       *model.Review
	Prompt       *Prompt
	ChangedFiles []string
}

// NewRunID returns a short unique run identifier.
func NewRunID() string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(buf)
}

// Run executes a full review. A provider error or unreadable model response
// degrades to a deterministic-only report instead of failing the run.
func Run(ctx context.Context, opts Options, catalog *rules.Catalog, provider llm.Provider, logger *audit.Logger) (*Result, error) {
	start := time.Now()
	if opts.RunID == "" {
		opts.RunID = NewRunID()
	}
	if strings.TrimSpace(opts.Mode) == "" {
		opts.Mode = model.ModeWarn
	}
	diffRes, err := diff.CollectWithOptions(opts.Repo, opts.Base, opts.Head, opts.Exclude, !opts.SkipUntracked)
	if err != nil {
		return nil, err
	}
	changed := make([]string, 0, len(diffRes.Files))
	for _, f := range diffRes.Files {
		changed = append(changed, f.Path)
	}
	rev := &model.Review{
		Meta: model.Meta{
			Version:       model.Version,
			RunID:         opts.RunID,
			GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
			Repo:          opts.Repo,
			Base:          opts.Base,
			Head:          opts.Head,
			Provider:      opts.Provider,
			Model:         opts.Model,
			Mode:          opts.Mode,
			FailOn:        model.NormalizeSeverity(opts.FailOn),
			FilesChanged:  len(diffRes.Files),
			FilesReviewed: 0,
		},
		Verdict:       model.VerdictApprove,
		RiskLevel:     "low",
		Findings:      []model.Finding{},
		Deterministic: []model.Finding{},
		ControlImpact: []model.ControlImpact{},
		FollowUps:     []string{},
	}
	if len(diffRes.Files) == 0 {
		rev.Meta.Status = model.StatusNoChanges
		rev.Summary = "No code changes were found to review."
		rev.RiskExplanation = "Nothing changed in this pull request, so there is no new risk to assess."
		finalize(rev, opts, catalog)
		rev.Meta.DurationMS = time.Since(start).Milliseconds()
		return &Result{Review: rev, ChangedFiles: changed}, nil
	}

	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 30
	}
	reviewed := diffRes.Files
	if len(reviewed) > maxFiles {
		reviewed = reviewed[:maxFiles]
	}
	rev.Meta.FilesReviewed = len(reviewed)

	det := []model.Finding{}
	for _, f := range reviewed {
		for _, ln := range f.Added {
			det = append(det, catalog.ScanLine(f.Path, ln.Text, ln.Number)...)
		}
	}
	if len(det) > 400 {
		det = det[:400]
	}
	rev.Deterministic = det
	if detSev := model.MaxSeverity(det); model.SeverityRank(detSev) > model.SeverityRank(rev.RiskLevel) {
		rev.RiskLevel = detSev
	}
	if len(det) > 0 {
		rev.Verdict = model.VerdictComment
	}
	rev.Summary = deterministicSummary(det, len(reviewed))
	rev.RiskExplanation = deterministicRiskExplanation(det)

	contents := map[string]string{}
	contentRef := ""
	if strings.TrimSpace(opts.Base) != "" {
		contentRef = strings.TrimSpace(opts.Head)
		if contentRef == "" {
			contentRef = "HEAD"
		}
	}
	for _, f := range reviewed {
		ref := contentRef
		if f.Untracked {
			ref = ""
		}
		data, err := diff.FileContent(opts.Repo, ref, f.Path)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		contents[f.Path] = string(data)
	}

	prompt := BuildPrompt(catalog, PromptInput{
		Repo:          opts.Repo,
		Base:          opts.Base,
		Head:          opts.Head,
		DiffText:      diffRes.Text,
		Files:         diffRes.Files,
		FileContents:  contents,
		Deterministic: det,
		MaxDiffChars:  opts.MaxDiffChars,
		MaxFileChars:  opts.MaxFileChars,
		MaxFiles:      maxFiles,
	})
	rev.Meta.Redactions = prompt.Redactions
	rev.Meta.PromptChars = len(prompt.System) + len(prompt.User)
	rev.Meta.Truncated = prompt.Truncated

	if opts.DryRun {
		rev.Meta.Status = model.StatusDryRun
		rev.Meta.DryRun = true
		rev.Summary = fmt.Sprintf("Dry run: prepared a redacted review prompt for %d changed file(s). No model was called.", len(reviewed))
		finalize(rev, opts, catalog)
		rev.Meta.DurationMS = time.Since(start).Milliseconds()
		logger.Log(audit.Entry{Action: "dry_run", Provider: opts.Provider, Model: opts.Model, Detail: fmt.Sprintf("files=%d prompt_chars=%d redactions=%d", len(reviewed), rev.Meta.PromptChars, prompt.Redactions)})
		return &Result{Review: rev, Prompt: prompt, ChangedFiles: changed}, nil
	}
	if provider == nil {
		return nil, errors.New("no model provider configured")
	}
	logger.Log(audit.Entry{Action: "provider_call", Provider: opts.Provider, Model: opts.Model, Detail: fmt.Sprintf("files=%d prompt_chars=%d redactions=%d", len(reviewed), rev.Meta.PromptChars, prompt.Redactions)})

	maxTokens := opts.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = 8000
	}
	resp, err := provider.Complete(ctx, llm.Request{System: prompt.System, User: prompt.User, MaxOutputTokens: maxTokens})
	if err != nil {
		logger.Log(audit.Entry{Action: "provider_error", Provider: opts.Provider, Model: opts.Model, Detail: err.Error()})
		providerFailure(rev, "The AI review could not complete: "+err.Error(), opts, catalog)
		rev.Meta.DurationMS = time.Since(start).Milliseconds()
		return &Result{Review: rev, Prompt: prompt, ChangedFiles: changed}, nil
	}
	rev.Meta.InputTokens = resp.InputTokens
	rev.Meta.OutputTokens = resp.OutputTokens
	if strings.TrimSpace(resp.Model) != "" {
		rev.Meta.Model = resp.Model
	}
	ai, parseErr := parseAIResponse(resp.Text, changed)
	if parseErr != nil {
		logger.Log(audit.Entry{Action: "provider_error", Provider: opts.Provider, Model: rev.Meta.Model, Detail: parseErr.Error()})
		providerFailure(rev, "The model response could not be parsed: "+parseErr.Error(), opts, catalog)
		rev.Meta.DurationMS = time.Since(start).Milliseconds()
		return &Result{Review: rev, Prompt: prompt, ChangedFiles: changed}, nil
	}
	applyAI(rev, ai)
	rev.Meta.Status = model.StatusCompleted
	finalize(rev, opts, catalog)
	rev.Meta.DurationMS = time.Since(start).Milliseconds()
	logger.Log(audit.Entry{
		Action: "review_completed", Provider: rev.Meta.Provider, Model: rev.Meta.Model,
		Detail: fmt.Sprintf("status=%s verdict=%s risk=%s findings=%d deterministic=%d blocked=%v", rev.Meta.Status, rev.Verdict, rev.RiskLevel, len(rev.Findings), len(rev.Deterministic), rev.Blocked),
	})
	return &Result{Review: rev, Prompt: prompt, ChangedFiles: changed}, nil
}

func applyAI(rev *model.Review, ai *aiResponse) {
	rev.Verdict = ai.Verdict
	rev.RiskLevel = ai.RiskLevel
	rev.Summary = ai.Summary
	rev.RiskExplanation = ai.RiskExplanation
	rev.Findings = make([]model.Finding, 0, len(ai.Findings))
	for _, f := range ai.Findings {
		rev.Findings = append(rev.Findings, model.Finding{
			Source:         model.SourceAI,
			Title:          f.Title,
			Category:       f.Category,
			Severity:       f.Severity,
			Confidence:     f.Confidence,
			File:           f.File,
			Line:           f.Line,
			Evidence:       f.Evidence,
			Explanation:    f.Explanation,
			WhyItMatters:   f.WhyItMatters,
			Recommendation: f.Recommendation,
			PlainEnglish:   f.PlainEnglish,
			Controls:       f.Controls,
			SuggestedPatch: f.SuggestedPatch,
			Fingerprint:    rules.Hash("ai|" + f.Title + "|" + f.File + "|" + fmt.Sprint(f.Line)),
		})
	}
	rev.ControlImpact = ai.ControlImpact
	rev.FollowUps = ai.FollowUps

	maxSev := model.MaxSeverity(rev.Findings, rev.Deterministic)
	if model.SeverityRank(maxSev) > model.SeverityRank(rev.RiskLevel) {
		rev.RiskLevel = maxSev
	}
	if rev.Verdict == model.VerdictApprove {
		switch {
		case model.SeverityRank(maxSev) >= model.SeverityRank("high"):
			rev.Verdict = model.VerdictRequestChanges
		case model.SeverityRank(maxSev) >= model.SeverityRank("medium"):
			rev.Verdict = model.VerdictComment
		}
	}
}

func providerFailure(rev *model.Review, msg string, opts Options, catalog *rules.Catalog) {
	rev.Meta.Status = model.StatusProviderError
	rev.ProviderError = msg
	if len(rev.Deterministic) == 0 {
		rev.Verdict = model.VerdictComment
		rev.Summary = "Souq Review could not complete the AI review. The deterministic pre-scan found no issues, but this change has not been reviewed by the model."
		rev.RiskExplanation = "The automated review did not run, so a person should review this change before it is merged."
	} else {
		rev.Summary = fmt.Sprintf("Souq Review could not complete the AI review. The deterministic pre-scan found %d issue(s) for review.", len(rev.Deterministic))
	}
	finalize(rev, opts, catalog)
}

func finalize(rev *model.Review, opts Options, catalog *rules.Catalog) {
	rev.Meta.Redactions += sanitizeReview(rev, catalog)
	threshold := model.NormalizeSeverity(opts.FailOn)
	if threshold == "" || threshold == "info" {
		threshold = "high"
	}
	mode := opts.Mode
	if mode == "" {
		mode = model.ModeWarn
	}
	rev.Meta.Mode = mode
	rev.Meta.FailOn = threshold

	blocked := false
	reason := ""
	if mode == model.ModeBlock {
		max := model.MaxSeverity(rev.Findings, rev.Deterministic)
		if max != "info" && model.MeetsSeverity(max, threshold) {
			blocked = true
			reason = "finding severity " + max + " meets fail_on " + threshold
		}
		if !blocked && rev.Verdict == model.VerdictRequestChanges && model.MeetsSeverity(rev.RiskLevel, threshold) {
			blocked = true
			reason = "verdict request_changes with risk " + rev.RiskLevel + " meets fail_on " + threshold
		}
	}
	rev.Blocked = blocked
	rev.Meta.BlockingRule = reason
	rev.ExitCode = 0
	if blocked {
		rev.ExitCode = 1
	}
}

func sanitizeReview(rev *model.Review, catalog *rules.Catalog) int {
	total := 0
	clean := func(s string) string {
		out, n := catalog.RedactText(s)
		total += n
		return out
	}
	rev.Summary = clean(rev.Summary)
	rev.RiskExplanation = clean(rev.RiskExplanation)
	rev.ProviderError = clean(rev.ProviderError)
	cleanFindings := func(list []model.Finding) {
		for i := range list {
			f := &list[i]
			f.Title = clean(f.Title)
			f.Evidence = clean(f.Evidence)
			f.Explanation = clean(f.Explanation)
			f.WhyItMatters = clean(f.WhyItMatters)
			f.Recommendation = clean(f.Recommendation)
			f.PlainEnglish = clean(f.PlainEnglish)
			for j := range f.Controls {
				f.Controls[j] = clean(f.Controls[j])
			}
			if f.SuggestedPatch != "" {
				out, n := catalog.RedactText(f.SuggestedPatch)
				if n > 0 {
					total += n
					f.SuggestedPatch = ""
				} else {
					f.SuggestedPatch = out
				}
			}
		}
	}
	cleanFindings(rev.Findings)
	cleanFindings(rev.Deterministic)
	for i := range rev.FollowUps {
		rev.FollowUps[i] = clean(rev.FollowUps[i])
	}
	for i := range rev.ControlImpact {
		rev.ControlImpact[i].Control = clean(rev.ControlImpact[i].Control)
		rev.ControlImpact[i].Impact = clean(rev.ControlImpact[i].Impact)
		for j := range rev.ControlImpact[i].Frameworks {
			rev.ControlImpact[i].Frameworks[j] = clean(rev.ControlImpact[i].Frameworks[j])
		}
		for j := range rev.ControlImpact[i].Files {
			rev.ControlImpact[i].Files[j] = clean(rev.ControlImpact[i].Files[j])
		}
	}
	return total
}

func deterministicSummary(det []model.Finding, files int) string {
	if len(det) == 0 {
		return fmt.Sprintf("The deterministic pre-scan found no secrets, Nigerian PII, infrastructure, workflow or code issues in %d changed file(s).", files)
	}
	counts := map[string]int{}
	for _, f := range det {
		counts[model.NormalizeSeverity(f.Severity)]++
	}
	parts := []string{}
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[sev], sev))
		}
	}
	return fmt.Sprintf("The deterministic pre-scan found %d issue(s) in %d changed file(s): %s.", len(det), files, strings.Join(parts, ", "))
}

func deterministicRiskExplanation(det []model.Finding) string {
	if len(det) == 0 {
		return "No objective pattern matches were found. The model review below looks for risks that patterns cannot catch."
	}
	return fmt.Sprintf("The pre-scan flagged %d objective pattern match(es). These are strong signals, not final judgements: confirm each one before merging.", len(det))
}
