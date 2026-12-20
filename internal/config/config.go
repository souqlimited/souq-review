// Package config loads and validates .souqreview.yaml.
package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/souqlimited/souq-review/internal/model"
)

// Config holds the review configuration. Defaults are applied before parsing
// so omitted fields keep their default value.
type Config struct {
	Provider         string   `yaml:"provider"`
	Model            string   `yaml:"model"`
	Mode             string   `yaml:"mode"`
	FailOn           string   `yaml:"fail_on"`
	MaxDiffChars     int      `yaml:"max_diff_chars"`
	MaxFileChars     int      `yaml:"max_file_chars"`
	MaxFiles         int      `yaml:"max_files"`
	IncludeUntracked bool     `yaml:"include_untracked"`
	Exclude          []string `yaml:"exclude"`
	Output           string   `yaml:"output"`
	Formats          []string `yaml:"formats"`
	Comment          bool     `yaml:"comment"`
	BaseURL          string   `yaml:"base_url"`
}

// Default returns the default configuration.
func Default() Config {
	return Config{
		Provider:         "openai",
		Model:            "gpt-6.3-astra",
		Mode:             model.ModeWarn,
		FailOn:           "high",
		MaxDiffChars:     60000,
		MaxFileChars:     12000,
		MaxFiles:         30,
		IncludeUntracked: true,
		Exclude: []string{
			"**/package-lock.json",
			"**/yarn.lock",
			"**/pnpm-lock.yaml",
			"**/go.sum",
			"**/Cargo.lock",
			"**/composer.lock",
			"**/poetry.lock",
			"**/Gemfile.lock",
			"**/vendor/**",
			"**/node_modules/**",
			"**/*.min.js",
			"**/*.min.css",
			"**/*.map",
		},
		Output:  "souqreview-report",
		Formats: []string{"md", "json"},
		Comment: true,
	}
}

// ModeWarn and ModeBlock are the two gate modes.
const (
	ModeWarn  = model.ModeWarn
	ModeBlock = model.ModeBlock
)

// Load reads a YAML config on top of defaults. A missing file returns the
// defaults without error.
func Load(path string) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}

// Validate checks configuration constraints.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Provider) == "" {
		return errors.New("provider must be openai or anthropic")
	}
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case ModeWarn, ModeBlock:
	default:
		return fmt.Errorf("mode must be warn or block, got %q", c.Mode)
	}
	if model.NormalizeSeverity(c.FailOn) == "" {
		return fmt.Errorf("fail_on must be critical, high, medium or low, got %q", c.FailOn)
	}
	if c.MaxDiffChars <= 0 {
		return errors.New("max_diff_chars must be positive")
	}
	if c.MaxFileChars <= 0 {
		return errors.New("max_file_chars must be positive")
	}
	if c.MaxFiles <= 0 {
		return errors.New("max_files must be positive")
	}
	if strings.TrimSpace(c.Output) == "" {
		return errors.New("output must not be empty")
	}
	for _, f := range c.Formats {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "md", "json":
		default:
			return fmt.Errorf("unsupported format %q (use md or json)", f)
		}
	}
	return nil
}

// Template returns a commented starter config.
func Template() string {
	return `# Souq Review configuration
# The GitHub Action stays disabled until you set enabled: true and provide a
# model API key. Use a self-hosted runner for regulated code.

provider: openai            # openai or anthropic
model: gpt-6.3-astra        # see: souqreview models
mode: warn                  # warn or block
fail_on: high               # critical, high, medium or low

# Context limits. Everything sent to the model is redacted first.
max_diff_chars: 60000
max_file_chars: 12000
max_files: 30
include_untracked: true

exclude:
  - "**/vendor/**"
  - "**/node_modules/**"
  - "**/package-lock.json"
  - "**/go.sum"

output: souqreview-report
formats: [md, json]
comment: true

# Optional API endpoint override (for a proxy or regional gateway).
base_url: ""
`
}
