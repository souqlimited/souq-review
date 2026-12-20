package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/souqlimited/souq-review/internal/model"
)

type aiFinding struct {
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence"`
	Category       string   `json:"category"`
	File           string   `json:"file"`
	Line           int      `json:"line"`
	Evidence       string   `json:"evidence"`
	Explanation    string   `json:"explanation"`
	WhyItMatters   string   `json:"why_it_matters"`
	Recommendation string   `json:"recommendation"`
	PlainEnglish   string   `json:"plain_english"`
	Controls       []string `json:"controls"`
	SuggestedPatch string   `json:"suggested_patch"`
}

type aiResponse struct {
	Verdict         string                `json:"verdict"`
	RiskLevel       string                `json:"risk_level"`
	Summary         string                `json:"summary"`
	RiskExplanation string                `json:"risk_explanation"`
	Findings        []aiFinding           `json:"findings"`
	ControlImpact   []model.ControlImpact `json:"control_impact"`
	FollowUps       []string              `json:"follow_ups"`
}

func parseAIResponse(text string, allowedFiles []string) (*aiResponse, error) {
	raw, err := extractJSONObject(text)
	if err != nil {
		return nil, err
	}
	var out aiResponse
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	risk := model.NormalizeSeverity(out.RiskLevel)
	if model.SeverityRank(risk) < 1 {
		risk = "low"
	}
	norm := aiResponse{
		Verdict:         model.NormalizeVerdict(out.Verdict),
		RiskLevel:       risk,
		Summary:         truncate(strings.TrimSpace(out.Summary), 4000),
		RiskExplanation: truncate(strings.TrimSpace(out.RiskExplanation), 3000),
		Findings:        []aiFinding{},
		ControlImpact:   []model.ControlImpact{},
		FollowUps:       []string{},
	}
	if norm.Summary == "" {
		norm.Summary = "The model did not return a summary."
	}
	if norm.RiskExplanation == "" {
		norm.RiskExplanation = norm.Summary
	}

	allowed := map[string]bool{}
	for _, f := range allowedFiles {
		if rel := cleanRel(f); rel != "" {
			allowed[rel] = true
		}
	}
	for i, f := range out.Findings {
		if i >= 50 {
			break
		}
		af := aiFinding{
			Title:          truncate(strings.TrimSpace(f.Title), 200),
			Severity:       model.NormalizeSeverity(f.Severity),
			Confidence:     model.NormalizeConfidence(f.Confidence),
			Category:       truncate(strings.TrimSpace(f.Category), 60),
			File:           cleanRel(f.File),
			Line:           f.Line,
			Evidence:       truncate(strings.TrimSpace(f.Evidence), 2000),
			Explanation:    truncate(strings.TrimSpace(f.Explanation), 4000),
			WhyItMatters:   truncate(strings.TrimSpace(f.WhyItMatters), 2000),
			Recommendation: truncate(strings.TrimSpace(f.Recommendation), 4000),
			PlainEnglish:   truncate(strings.TrimSpace(f.PlainEnglish), 1000),
			Controls:       cleanStringList(f.Controls, 12, 160),
			SuggestedPatch: sanitizePatch(f.SuggestedPatch, allowed),
		}
		if af.Title == "" {
			af.Title = "Review finding"
		}
		if af.Severity == "" {
			af.Severity = "medium"
		}
		if af.Confidence == "" {
			af.Confidence = "medium"
		}
		if af.Category == "" {
			af.Category = "Security"
		}
		if af.PlainEnglish == "" {
			af.PlainEnglish = af.Explanation
		}
		if af.Recommendation == "" {
			af.Recommendation = "Review this change and add the missing control."
		}
		if af.Line < 0 {
			af.Line = 0
		}
		norm.Findings = append(norm.Findings, af)
		if model.SeverityRank(af.Severity) > model.SeverityRank(norm.RiskLevel) {
			norm.RiskLevel = af.Severity
		}
	}
	for i, c := range out.ControlImpact {
		if i >= 20 {
			break
		}
		ci := model.ControlImpact{
			Control:    truncate(strings.TrimSpace(c.Control), 200),
			Frameworks: cleanStringList(c.Frameworks, 8, 100),
			Impact:     truncate(strings.TrimSpace(c.Impact), 1500),
			Files:      cleanStringList(c.Files, 20, 300),
		}
		if ci.Control != "" && ci.Impact != "" {
			norm.ControlImpact = append(norm.ControlImpact, ci)
		}
	}
	norm.FollowUps = cleanStringList(out.FollowUps, 15, 400)
	return &norm, nil
}

func extractJSONObject(text string) (string, error) {
	t := strings.TrimSpace(text)
	if idx := strings.Index(t, "```"); idx >= 0 {
		rest := t[idx+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			rest = rest[:end]
		}
		t = strings.TrimSpace(rest)
	}
	if strings.HasPrefix(t, "{") && json.Valid([]byte(t)) {
		return t, nil
	}
	for start := 0; start < len(t); start++ {
		if t[start] != '{' {
			continue
		}
		depth := 0
		inString := false
		escaped := false
		for i := start; i < len(t); i++ {
			c := t[i]
			if inString {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					inString = false
				}
				continue
			}
			switch c {
			case '"':
				inString = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					cand := t[start : i+1]
					if json.Valid([]byte(cand)) {
						return cand, nil
					}
				}
			}
			if depth < 0 {
				break
			}
		}
	}
	return "", errors.New("no JSON object found in model response")
}

func sanitizePatch(patch string, allowed map[string]bool) string {
	p := strings.TrimSpace(patch)
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "```") {
		rest := strings.TrimPrefix(p, "```")
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			rest = rest[:end]
		}
		p = strings.TrimSpace(rest)
	}
	if !strings.HasPrefix(p, "diff --git ") {
		return ""
	}
	if strings.Contains(p, "[REDACTED") || strings.Contains(p, "••••") {
		return ""
	}
	lines := strings.Split(p, "\n")
	if len(lines) > 400 {
		return ""
	}
	touched := map[string]bool{}
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "+++ "):
			rel := patchPath(strings.TrimPrefix(line, "+++ "), "b/")
			if rel == "" || !allowed[rel] {
				return ""
			}
			touched[rel] = true
		case strings.HasPrefix(line, "--- "):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "--- "))
			if raw == "/dev/null" {
				continue
			}
			rel := patchPath(raw, "a/")
			if rel == "" || !allowed[rel] {
				return ""
			}
		}
	}
	if len(touched) == 0 {
		return ""
	}
	return p
}

func patchPath(raw, prefix string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, prefix)
	return cleanRel(raw)
}

func cleanRel(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	if p == "" || strings.HasPrefix(p, "/") {
		return ""
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func cleanStringList(in []string, maxItems, maxLen int) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		s = truncate(strings.TrimSpace(s), maxLen)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
