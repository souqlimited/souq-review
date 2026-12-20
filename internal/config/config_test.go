package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMissingReturnsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Provider != "openai" || cfg.Model != "gpt-6.3-astra" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if cfg.Mode != "warn" || cfg.FailOn != "high" || !cfg.Comment {
		t.Errorf("unexpected gate defaults: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("defaults should validate: %v", err)
	}
}

func TestLoadOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".souqreview.yaml")
	yaml := "provider: anthropic\nmodel: claude-sonnet-5-5\nmode: block\nfail_on: critical\nmax_files: 5\ncomment: false\nformats: [json]\nexclude:\n  - '**/dist/**'\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Provider != "anthropic" || cfg.Model != "claude-sonnet-5-5" {
		t.Errorf("provider/model not loaded: %+v", cfg)
	}
	if cfg.Mode != "block" || cfg.FailOn != "critical" || cfg.MaxFiles != 5 {
		t.Errorf("gate fields not loaded: %+v", cfg)
	}
	if cfg.Comment {
		t.Error("comment: false was ignored")
	}
	if len(cfg.Formats) != 1 || cfg.Formats[0] != "json" {
		t.Errorf("formats not loaded: %+v", cfg.Formats)
	}
	if len(cfg.Exclude) != 1 || cfg.Exclude[0] != "**/dist/**" {
		t.Errorf("exclude not loaded: %+v", cfg.Exclude)
	}
	if cfg.MaxDiffChars != 60000 {
		t.Errorf("unspecified defaults were overwritten: %+v", cfg)
	}
}

func TestValidate(t *testing.T) {
	good := Default()
	if err := good.Validate(); err != nil {
		t.Fatalf("default invalid: %v", err)
	}
	bad := []func(*Config){
		func(c *Config) { c.Mode = "off" },
		func(c *Config) { c.FailOn = "urgent" },
		func(c *Config) { c.MaxDiffChars = 0 },
		func(c *Config) { c.MaxFiles = -1 },
		func(c *Config) { c.Output = "" },
		func(c *Config) { c.Formats = []string{"pdf"} },
		func(c *Config) { c.Provider = "" },
	}
	for i, mutate := range bad {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, c)
		}
	}
}

func TestTemplateLoadsCleanly(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".souqreview.yaml")
	if err := os.WriteFile(path, []byte(Template()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load template: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("template should validate: %v", err)
	}
	if cfg.Model != "gpt-6.3-astra" || cfg.Provider != "openai" {
		t.Errorf("unexpected template values: %+v", cfg)
	}
}
