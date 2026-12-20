package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/souqlimited/souq-review/internal/audit"
	"github.com/souqlimited/souq-review/internal/config"
	"github.com/souqlimited/souq-review/internal/github"
	"github.com/souqlimited/souq-review/internal/llm"
	"github.com/souqlimited/souq-review/internal/model"
	"github.com/souqlimited/souq-review/internal/report"
	"github.com/souqlimited/souq-review/internal/review"
	"github.com/souqlimited/souq-review/internal/rules"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "review":
		return cmdReview(args[1:], stdout, stderr)
	case "models":
		return cmdModels(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "%s %s\n", model.Tool, model.Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Souq Review %s — AI pull request reviewer with Nigerian compliance context

Usage:
  souqreview review   Review a pull request or local diff
  souqreview models   List supported OpenAI and Anthropic models
  souqreview rules    List deterministic pre-scan rules
  souqreview init     Write a starter .souqreview.yaml
  souqreview version  Print version

Run "souqreview review -h" for review flags.
`, model.Version)
}

func printReviewUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage: souqreview review [flags]

Config and model flags override .souqreview.yaml. A GitHub token can be passed
with --token or the GITHUB_TOKEN environment variable.

Diff and config:
  --repo PATH             Repository path (default ".")
  --base REF              Base ref; with --head reviews base...head. Empty reviews the working tree against HEAD plus untracked files
  --head REF              Head ref (default "HEAD")
  --config PATH           Config file (default ".souqreview.yaml")
  --exclude GLOBS         Extra comma-separated exclusion globs
  --max-diff-chars N      Maximum diff characters sent to the model
  --max-file-chars N      Maximum characters per changed file sent to the model
  --max-files N           Maximum changed files reviewed
  --dry-run               Build the redacted prompt and reports without calling the model or GitHub
  --out DIR               Output directory (default "souqreview-report")
  --format LIST           Comma-separated report formats: md,json
  --quiet                 Reduce console output

Model:
  --provider NAME         openai or anthropic (inferred from --model when omitted)
  --model ID              Model ID (see "souqreview models")
  --api-key-env NAME      Environment variable that holds the API key
  --base-url URL          Override the provider API base URL
  --mode MODE             warn or block (default from config, then warn)
  --fail-on SEVERITY      critical, high, medium or low (default high)

Pull request comment:
  --pr NUMBER             Pull request number (or from --event)
  --repo-slug OWNER/REPO  Repository slug (or from --event)
  --token TOKEN           GitHub token with pull-requests write (defaults to GITHUB_TOKEN)
  --api-url URL           GitHub API URL (default from event or https://api.github.com)
  --event PATH            GitHub event JSON file
  --no-comment            Do not post or update the pull request comment
  --summary               Append the Markdown report to GITHUB_STEP_SUMMARY

API keys are read from OPENAI_API_KEY for OpenAI models or ANTHROPIC_API_KEY for
Claude models, or from the variable named by --api-key-env.
Nothing is sent to a model unless --dry-run is absent and a key is provided.
`)
}

type reviewFlags struct {
	repo         string
	base         string
	head         string
	configPath   string
	provider     string
	modelID      string
	mode         string
	failOn       string
	apiKeyEnv    string
	baseURL      string
	outDir       string
	formats      string
	exclude      string
	maxDiffChars int
	maxFileChars int
	maxFiles     int
	dryRun       bool
	noComment    bool
	summary      bool
	prNumber     int
	repoSlug     string
	token        string
	apiURL       string
	eventPath    string
	quiet        bool
	maxOutput    int
}

func cmdReview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printReviewUsage(stderr) }
	f := &reviewFlags{}
	fs.StringVar(&f.repo, "repo", ".", "repository path")
	fs.StringVar(&f.base, "base", "", "base ref")
	fs.StringVar(&f.head, "head", "", "head ref")
	fs.StringVar(&f.configPath, "config", ".souqreview.yaml", "config file")
	fs.StringVar(&f.provider, "provider", "", "openai or anthropic")
	fs.StringVar(&f.modelID, "model", "", "model ID")
	fs.StringVar(&f.mode, "mode", "", "warn or block")
	fs.StringVar(&f.failOn, "fail-on", "", "critical, high, medium or low")
	fs.StringVar(&f.apiKeyEnv, "api-key-env", "", "environment variable holding the API key")
	fs.StringVar(&f.baseURL, "base-url", "", "provider API base URL")
	fs.StringVar(&f.outDir, "out", "", "output directory")
	fs.StringVar(&f.formats, "format", "", "comma-separated report formats")
	fs.StringVar(&f.exclude, "exclude", "", "extra comma-separated exclusion globs")
	fs.IntVar(&f.maxDiffChars, "max-diff-chars", 0, "maximum diff characters")
	fs.IntVar(&f.maxFileChars, "max-file-chars", 0, "maximum characters per file")
	fs.IntVar(&f.maxFiles, "max-files", 0, "maximum changed files")
	fs.IntVar(&f.maxOutput, "max-output-tokens", 0, "maximum output tokens")
	fs.BoolVar(&f.dryRun, "dry-run", false, "prepare the prompt without calling the model")
	fs.BoolVar(&f.noComment, "no-comment", false, "do not post a pull request comment")
	fs.BoolVar(&f.summary, "summary", false, "append the report to GITHUB_STEP_SUMMARY")
	fs.IntVar(&f.prNumber, "pr", 0, "pull request number")
	fs.StringVar(&f.repoSlug, "repo-slug", "", "repository owner/name")
	fs.StringVar(&f.token, "token", "", "GitHub token")
	fs.StringVar(&f.apiURL, "api-url", "", "GitHub API URL")
	fs.StringVar(&f.eventPath, "event", "", "GitHub event JSON path")
	fs.BoolVar(&f.quiet, "quiet", false, "reduce output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	ghToken := strings.TrimSpace(f.token)
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	cfg, err := config.Load(f.configPath)
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}
	applyReviewFlags(&cfg, f)
	if f.modelID == "" && strings.EqualFold(cfg.Provider, llm.ProviderAnthropic) && cfg.Model == config.Default().Model {
		// The config selected Anthropic without naming a model; do not carry
		// the OpenAI default across.
		cfg.Model = ""
	}
	resolved, err := llm.ResolveModel(cfg.Provider, cfg.Model)
	if err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 2
	}
	cfg.Provider = resolved.Provider
	cfg.Model = resolved.ID
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}

	var ev *github.Event
	if strings.TrimSpace(f.eventPath) != "" {
		ev, err = github.ParseEventFile(f.eventPath)
		if err != nil && !f.dryRun {
			fmt.Fprintln(stderr, "event:", err)
			return 2
		}
	}
	prNumber := f.prNumber
	if prNumber == 0 && ev != nil {
		prNumber = ev.PRNumber()
	}
	slug := strings.TrimSpace(f.repoSlug)
	if slug == "" && ev != nil {
		slug = ev.BaseRepo()
	}
	base := strings.TrimSpace(f.base)
	if base == "" && ev != nil {
		base = ev.BaseSHA()
	}
	head := strings.TrimSpace(f.head)

	runID := review.NewRunID()
	logger, err := audit.NewFile(filepath.Join(cfg.Output, "audit.jsonl"), runID)
	if err != nil {
		fmt.Fprintln(stderr, "audit log:", err)
		return 2
	}
	defer logger.Close()
	logger.Log(audit.Entry{Action: "review_started", Provider: cfg.Provider, Model: cfg.Model, Detail: fmt.Sprintf("dry_run=%v mode=%s", f.dryRun, cfg.Mode)})

	var provider llm.Provider
	if !f.dryRun {
		apiKey, keyEnv, err := resolveAPIKey(cfg.Provider, f.apiKeyEnv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
		_ = keyEnv
		baseURL := strings.TrimSpace(f.baseURL)
		if baseURL == "" {
			baseURL = strings.TrimSpace(os.Getenv(baseURLEnv(cfg.Provider)))
		}
		if baseURL == "" {
			baseURL = strings.TrimSpace(cfg.BaseURL)
		}
		provider, err = llm.New(cfg.Provider, cfg.Model, llm.Options{APIKey: apiKey, BaseURL: baseURL})
		if err != nil {
			fmt.Fprintln(stderr, "provider:", err)
			return 2
		}
	}

	catalog, err := rules.New()
	if err != nil {
		fmt.Fprintln(stderr, "rules:", err)
		return 2
	}
	opts := review.Options{
		Repo:            f.repo,
		Base:            base,
		Head:            head,
		Provider:        cfg.Provider,
		Model:           cfg.Model,
		Mode:            cfg.Mode,
		FailOn:          cfg.FailOn,
		MaxDiffChars:    cfg.MaxDiffChars,
		MaxFileChars:    cfg.MaxFileChars,
		MaxFiles:        cfg.MaxFiles,
		Exclude:         cfg.Exclude,
		DryRun:          f.dryRun,
		SkipUntracked:   !cfg.IncludeUntracked,
		RunID:           runID,
		MaxOutputTokens: f.maxOutput,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := review.Run(ctx, opts, catalog, provider, logger)
	if err != nil {
		fmt.Fprintf(stderr, "review failed: %v\n", err)
		return 2
	}
	rev := res.Review

	formats := cfg.Formats
	if len(formats) == 0 {
		formats = []string{"md", "json"}
	}
	paths, err := report.WriteAll(cfg.Output, rev, formats)
	if err != nil {
		fmt.Fprintln(stderr, "write report:", err)
		return 2
	}
	if f.dryRun && res.Prompt != nil {
		if p, err := report.WritePrompt(cfg.Output, res.Prompt.System, res.Prompt.User); err == nil {
			paths["prompt"] = p
		} else {
			fmt.Fprintf(stderr, "Souq Review: write prompt: %v\n", err)
		}
	}
	logger.Log(audit.Entry{Action: "report_written", Detail: fmt.Sprintf("formats=%s", strings.Join(formats, ","))})

	if rev.Blocked {
		logger.Log(audit.Entry{Action: "gate_blocked", Mode: rev.Meta.Mode, Detail: rev.Meta.BlockingRule})
	}
	if f.summary {
		appendStepSummary(rev, stderr)
	}

	// Pull request comment.
	if prNumber > 0 && cfg.Comment && !f.noComment {
		switch {
		case f.dryRun:
			if !f.quiet {
				fmt.Fprintf(stdout, "Dry run: would create or update the Souq Review comment on PR #%d.\n", prNumber)
			}
		case ghToken == "" || strings.TrimSpace(slug) == "":
			fmt.Fprintln(stderr, "Souq Review: skipping PR comment (need --pr, --repo-slug and --token)")
			logger.Log(audit.Entry{Action: "comment_skipped", Detail: "missing PR number, repository or token"})
		default:
			owner, repoName, ok := splitSlug(slug)
			if !ok {
				fmt.Fprintf(stderr, "Souq Review: invalid repository slug %q (want owner/name)\n", slug)
				return 2
			}
			apiURL := strings.TrimSpace(f.apiURL)
			if apiURL == "" && ev != nil {
				apiURL = "https://api.github.com"
			}
			client := github.NewClient(ghToken, apiURL, nil)
			comment, created, err := client.UpsertIssueComment(ctx, owner, repoName, prNumber, report.CommentMarker, report.RenderMarkdown(rev))
			if err != nil {
				fmt.Fprintf(stderr, "Souq Review: comment failed: %v\n", err)
				logger.Log(audit.Entry{Action: "comment_error", Detail: err.Error()})
			} else {
				action := "comment_updated"
				if created {
					action = "comment_created"
				}
				logger.Log(audit.Entry{Action: action, Detail: fmt.Sprintf("comment_id=%d pr=%d", comment.ID, prNumber)})
				if !f.quiet {
					if created {
						fmt.Fprintf(stdout, "Souq Review: created comment %d on PR #%d.\n", comment.ID, prNumber)
					} else {
						fmt.Fprintf(stdout, "Souq Review: updated comment %d on PR #%d.\n", comment.ID, prNumber)
					}
				}
			}
		}
	}

	if !f.quiet {
		printSummary(stdout, rev, paths)
	}
	return rev.ExitCode
}

func applyReviewFlags(cfg *config.Config, f *reviewFlags) {
	if f.provider != "" {
		p := strings.ToLower(strings.TrimSpace(f.provider))
		if f.modelID == "" {
			if _, err := llm.ResolveModel(p, cfg.Model); err != nil {
				cfg.Model = ""
			}
		}
		cfg.Provider = p
	}
	if f.modelID != "" {
		cfg.Model = strings.TrimSpace(f.modelID)
		if f.provider == "" {
			if m, err := llm.ResolveModel("", f.modelID); err == nil {
				cfg.Provider = m.Provider
			}
		}
	}
	if f.mode != "" {
		cfg.Mode = strings.ToLower(strings.TrimSpace(f.mode))
	}
	if f.failOn != "" {
		cfg.FailOn = strings.ToLower(strings.TrimSpace(f.failOn))
	}
	if f.outDir != "" {
		cfg.Output = f.outDir
	}
	if f.formats != "" {
		cfg.Formats = splitList(f.formats)
	}
	if f.exclude != "" {
		cfg.Exclude = append(cfg.Exclude, splitList(f.exclude)...)
	}
	if f.maxDiffChars > 0 {
		cfg.MaxDiffChars = f.maxDiffChars
	}
	if f.maxFileChars > 0 {
		cfg.MaxFileChars = f.maxFileChars
	}
	if f.maxFiles > 0 {
		cfg.MaxFiles = f.maxFiles
	}
	if f.baseURL != "" {
		cfg.BaseURL = strings.TrimSpace(f.baseURL)
	}
}

func resolveAPIKey(provider, customEnv string) (string, string, error) {
	custom := strings.TrimSpace(customEnv)
	envName := custom
	if envName == "" {
		envName = llm.DefaultKeyEnv(provider)
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v, envName, nil
	}
	if custom != "" {
		return "", envName, fmt.Errorf("missing API key: environment variable %s is empty", envName)
	}
	return "", envName, fmt.Errorf("missing API key: set %s for provider %s (or pass --api-key-env)", envName, provider)
}

func baseURLEnv(provider string) string {
	if provider == llm.ProviderAnthropic {
		return "ANTHROPIC_BASE_URL"
	}
	return "OPENAI_BASE_URL"
}

func appendStepSummary(rev *model.Review, stderr io.Writer) {
	path := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintf(stderr, "Souq Review: step summary: %v\n", err)
		return
	}
	defer f.Close()
	_, _ = f.WriteString(report.RenderMarkdown(rev) + "\n")
}

func printSummary(stdout io.Writer, rev *model.Review, paths map[string]string) {
	fmt.Fprintf(stdout, "Souq Review: %s (%s/%s)\n", rev.Meta.Status, nonEmpty(rev.Meta.Provider, "n/a"), nonEmpty(rev.Meta.Model, "n/a"))
	fmt.Fprintf(stdout, "Verdict: %s | Risk: %s | Findings: %d AI, %d deterministic | Redactions: %d\n",
		rev.Verdict, rev.RiskLevel, len(rev.Findings), len(rev.Deterministic), rev.Meta.Redactions)
	if rev.Blocked {
		fmt.Fprintf(stdout, "Blocked: %s\n", rev.Meta.BlockingRule)
	}
	if rev.ProviderError != "" {
		fmt.Fprintf(stdout, "Provider note: %s\n", rev.ProviderError)
	}
	if rev.Meta.DryRun {
		fmt.Fprintln(stdout, "Dry run: no model call was made.")
	}
	for _, key := range []string{"md", "json", "prompt"} {
		if p := paths[key]; p != "" {
			fmt.Fprintf(stdout, "Wrote %s\n", p)
		}
	}
}

func cmdModels(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("models", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "filter by provider")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	filter := strings.ToLower(strings.TrimSpace(*provider))
	models := []llm.Model{}
	for _, m := range llm.Models() {
		if filter != "" && m.Provider != filter {
			continue
		}
		models = append(models, m)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(models); err != nil {
			return 2
		}
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "PROVIDER\tMODEL ID\tNAME\tCONTEXT\tMAX OUTPUT\tBEST FOR")
	for _, m := range models {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", m.Provider, m.ID, m.Name, formatTokens(m.ContextWindow), formatTokens(m.MaxOutput), m.BestFor)
	}
	_ = w.Flush()
	return 0
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	catalog, err := rules.New()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	list := []rules.Rule{}
	for _, r := range catalog.Rules() {
		if r.RedactOnly {
			continue
		}
		list = append(list, r)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(list); err != nil {
			return 2
		}
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(w, "DETERMINISTIC RULES\t%d\n\n", len(list))
	fmt.Fprintln(w, "ID\tCATEGORY\tSEVERITY\tCONFIDENCE\tTITLE")
	for _, r := range list {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Category, r.Severity, r.Confidence, r.Title)
	}
	_ = w.Flush()
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", ".souqreview.yaml", "path to write")
	force := fs.Bool("force", false, "overwrite an existing file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if _, err := os.Stat(*configPath); err == nil && !*force {
		fmt.Fprintf(stderr, "Souq Review: %s already exists (use --force to overwrite)\n", *configPath)
		return 2
	}
	if err := os.WriteFile(*configPath, []byte(config.Template()), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "Wrote %s\n", *configPath)
	return 0
}

func splitList(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitSlug(slug string) (string, string, bool) {
	parts := strings.Split(strings.Trim(strings.TrimSpace(slug), "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func formatTokens(n int) string {
	if n >= 1000000 {
		if n%1000000 == 0 {
			return fmt.Sprintf("%dM", n/1000000)
		}
		return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", float64(n)/1000000), "0"), ".") + "M"
	}
	if n >= 1000 {
		return fmt.Sprintf("%dK", n/1000)
	}
	return fmt.Sprintf("%d", n)
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
