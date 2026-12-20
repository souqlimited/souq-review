// Package report renders review reports as Markdown, JSON and a saved prompt.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/souqlimited/souq-review/internal/model"
)

// CommentMarker identifies the Souq Review comment on a pull request.
const CommentMarker = "<!-- souqreview:summary -->"

// RenderJSON serialises a review with indentation.
func RenderJSON(rev *model.Review) ([]byte, error) {
	data, err := json.MarshalIndent(rev, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// RenderMarkdown renders the pull request comment and report.
func RenderMarkdown(rev *model.Review) string {
	var b strings.Builder
	b.WriteString(CommentMarker)
	b.WriteString("\n# Souq Review\n\n")

	gate := "not blocked"
	if rev.Blocked {
		gate = "blocked: " + rev.Meta.BlockingRule
	}
	fmt.Fprintf(&b, "**Verdict:** %s · **Risk:** %s · **Mode:** %s · **Gate:** %s  \n",
		titleCase(rev.Verdict), titleCase(rev.RiskLevel), nonEmpty(rev.Meta.Mode, model.ModeWarn), gate)
	providerLine := nonEmpty(rev.Meta.Provider, "n/a") + " / " + nonEmpty(rev.Meta.Model, "n/a")
	fmt.Fprintf(&b, "**Provider:** %s · **Status:** %s", providerLine, nonEmpty(rev.Meta.Status, "n/a"))
	if rev.Meta.RunID != "" {
		fmt.Fprintf(&b, " · **Run:** `%s`", rev.Meta.RunID)
	}
	b.WriteString("\n\n")

	b.WriteString("## Summary\n\n")
	b.WriteString(strings.TrimSpace(rev.Summary))
	b.WriteString("\n\n")

	b.WriteString("## For founders and risk officers\n\n")
	b.WriteString(strings.TrimSpace(rev.RiskExplanation))
	b.WriteString("\n\n")

	fmt.Fprintf(&b, "## AI review findings (%d)\n\n", len(rev.Findings))
	if rev.ProviderError != "" {
		fmt.Fprintf(&b, "> The model review did not complete: %s\n> Deterministic evidence is listed below.\n\n", singleLine(rev.ProviderError))
	}
	if len(rev.Findings) == 0 {
		b.WriteString("No additional findings were returned by the model.\n\n")
	} else {
		for _, f := range rev.Findings {
			sev := titleCase(model.NormalizeSeverity(f.Severity))
			if sev == "" {
				sev = "Medium"
			}
			fmt.Fprintf(&b, "### [%s] %s", sev, singleLine(f.Title))
			if f.File != "" {
				fmt.Fprintf(&b, " — `%s", f.File)
				if f.Line > 0 {
					fmt.Fprintf(&b, ":%d", f.Line)
				}
				b.WriteString("`")
			}
			b.WriteString("\n\n")
			if f.Category != "" {
				fmt.Fprintf(&b, "- **Category:** %s\n", singleLine(f.Category))
			}
			if f.Confidence != "" {
				fmt.Fprintf(&b, "- **Confidence:** %s\n", singleLine(f.Confidence))
			}
			if f.Evidence != "" {
				fmt.Fprintf(&b, "- **Evidence:** %s\n", singleLine(f.Evidence))
			}
			if f.Explanation != "" {
				fmt.Fprintf(&b, "- **Explanation:** %s\n", strings.TrimSpace(f.Explanation))
			}
			if f.WhyItMatters != "" {
				fmt.Fprintf(&b, "- **Why it matters:** %s\n", strings.TrimSpace(f.WhyItMatters))
			}
			if f.Recommendation != "" {
				fmt.Fprintf(&b, "- **Recommendation:** %s\n", strings.TrimSpace(f.Recommendation))
			}
			if f.PlainEnglish != "" {
				fmt.Fprintf(&b, "- **Plain English:** %s\n", strings.TrimSpace(f.PlainEnglish))
			}
			if len(f.Controls) > 0 {
				fmt.Fprintf(&b, "- **Controls:** %s\n", strings.Join(f.Controls, "; "))
			}
			if f.SuggestedPatch != "" {
				b.WriteString("\n**Suggested patch (advisory, not applied):**\n\n```diff\n")
				b.WriteString(strings.TrimRight(f.SuggestedPatch, "\n"))
				b.WriteString("\n```\n")
			}
			b.WriteString("\n")
		}
	}

	fmt.Fprintf(&b, "## Deterministic evidence (%d)\n\n", len(rev.Deterministic))
	if len(rev.Deterministic) == 0 {
		b.WriteString("No deterministic findings.\n\n")
	} else {
		b.WriteString("| Severity | Rule | Location | Evidence | Controls |\n| --- | --- | --- | --- | --- |\n")
		for _, f := range rev.Deterministic {
			loc := f.File
			if loc != "" && f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Fprintf(&b, "| %s | `%s` %s | `%s` | %s | %s |\n",
				titleCase(f.Severity),
				f.ID,
				tableCell(f.Title),
				loc,
				tableCell(truncate(f.Evidence, 140)),
				tableCell(strings.Join(f.Controls, "; ")),
			)
		}
		b.WriteString("\n")
		for _, f := range rev.Deterministic {
			if f.Recommendation == "" {
				continue
			}
			fmt.Fprintf(&b, "- **%s** (`%s`): %s\n", f.ID, nonEmpty(f.File, "change"), singleLine(f.Recommendation))
		}
		b.WriteString("\n")
	}

	if len(rev.ControlImpact) > 0 {
		b.WriteString("## Control impact\n\n")
		b.WriteString("| Control | Frameworks | Impact | Files |\n| --- | --- | --- | --- |\n")
		for _, c := range rev.ControlImpact {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				tableCell(c.Control), tableCell(strings.Join(c.Frameworks, ", ")),
				tableCell(c.Impact), tableCell(strings.Join(c.Files, ", ")))
		}
		b.WriteString("\n")
	}

	if len(rev.FollowUps) > 0 {
		b.WriteString("## Follow-ups\n\n")
		for _, f := range rev.FollowUps {
			fmt.Fprintf(&b, "- %s\n", singleLine(f))
		}
		b.WriteString("\n")
	}

	b.WriteString("---\n")
	fmt.Fprintf(&b, "Secrets and personal data were masked before any model call (%d redaction(s)). Deterministic pre-scan found %d issue(s) across %d reviewed file(s) of %d changed. This review is advisory, not an audit, certification or legal opinion.\n",
		rev.Meta.Redactions, len(rev.Deterministic), rev.Meta.FilesReviewed, rev.Meta.FilesChanged)
	return b.String()
}

// WriteAll writes the requested report formats into outDir.
func WriteAll(outDir string, rev *model.Review, formats []string) (map[string]string, error) {
	if strings.TrimSpace(outDir) == "" {
		outDir = "souqreview-report"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	paths := map[string]string{}
	for _, f := range formats {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "md":
			p := filepath.Join(outDir, "review.md")
			if err := os.WriteFile(p, []byte(RenderMarkdown(rev)), 0o644); err != nil {
				return nil, err
			}
			paths["md"] = p
		case "json":
			p := filepath.Join(outDir, "review.json")
			data, err := RenderJSON(rev)
			if err != nil {
				return nil, err
			}
			if err := os.WriteFile(p, data, 0o644); err != nil {
				return nil, err
			}
			paths["json"] = p
		}
	}
	return paths, nil
}

// WritePrompt saves the redacted prompt for dry runs and debugging.
func WritePrompt(outDir, system, user string) (string, error) {
	if strings.TrimSpace(outDir) == "" {
		outDir = "souqreview-report"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(outDir, "prompt.md")
	var b strings.Builder
	b.WriteString("# Souq Review prompt (redacted)\n\n## System\n\n")
	b.WriteString(system)
	b.WriteString("\n\n## User\n\n")
	b.WriteString(user)
	b.WriteString("\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		return "", err
	}
	return p, nil
}

func titleCase(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ToLower(s), "_", " "))
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func tableCell(s string) string {
	s = singleLine(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
