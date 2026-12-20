// Package llm holds the model catalog and the OpenAI and Anthropic clients.
// Only the official HTTPS APIs are called; no telemetry is sent anywhere.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Providers.
const (
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"
)

// Model is one supported model.
type Model struct {
	Provider      string `json:"provider"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	ContextWindow int    `json:"context_window"`
	MaxOutput     int    `json:"max_output"`
	BestFor       string `json:"best_for"`
}

var modelCatalog = []Model{
	{
		Provider: ProviderOpenAI, ID: "gpt-6.3-astra", Name: "GPT-6.3 Astra",
		ContextWindow: 1050000, MaxOutput: 128000,
		BestFor: "Flagship reasoning and coding; default for complex review",
	},
	{
		Provider: ProviderOpenAI, ID: "gpt-6.1-terra", Name: "GPT-6.1 Terra",
		ContextWindow: 1050000, MaxOutput: 128000,
		BestFor: "Fast, efficient reasoning and clear, natural writing",
	},
	{
		Provider: ProviderOpenAI, ID: "gpt-6-luna", Name: "GPT-6 Luna",
		ContextWindow: 1050000, MaxOutput: 128000,
		BestFor: "Cost-sensitive, high-volume review",
	},
	{
		Provider: ProviderAnthropic, ID: "claude-fable-5-2", Name: "Claude Fable 5.2",
		ContextWindow: 1000000, MaxOutput: 128000,
		BestFor: "Demanding reasoning and long-horizon work",
	},
	{
		Provider: ProviderAnthropic, ID: "claude-opus-5-5", Name: "Claude Opus 5.5",
		ContextWindow: 1000000, MaxOutput: 128000,
		BestFor: "Long-running agentic coding and knowledge work; default for Anthropic",
	},
	{
		Provider: ProviderAnthropic, ID: "claude-sonnet-5-5", Name: "Claude Sonnet 5.5",
		ContextWindow: 1000000, MaxOutput: 128000,
		BestFor: "Best balance of speed and intelligence",
	},
	{
		Provider: ProviderAnthropic, ID: "claude-haiku-5-5", Name: "Claude Haiku 5.5",
		ContextWindow: 1000000, MaxOutput: 128000,
		BestFor: "High-volume, latency-sensitive review",
	},
}

// Models returns the supported model catalog.
func Models() []Model {
	out := make([]Model, len(modelCatalog))
	copy(out, modelCatalog)
	return out
}

// Providers lists the supported provider names.
func Providers() []string {
	return []string{ProviderOpenAI, ProviderAnthropic}
}

// DefaultModel returns the default model ID for a provider.
func DefaultModel(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case ProviderAnthropic:
		return "claude-opus-5-5"
	default:
		return "gpt-6.3-astra"
	}
}

// DefaultKeyEnv returns the conventional API key environment variable.
func DefaultKeyEnv(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case ProviderAnthropic:
		return "ANTHROPIC_API_KEY"
	default:
		return "OPENAI_API_KEY"
	}
}

// ResolveModel validates a provider and model pair, inferring the provider
// from the model prefix when needed.
func ResolveModel(provider, model string) (Model, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	model = strings.TrimSpace(model)
	if provider == "" {
		if model == "" {
			return Model{}, errors.New("no provider or model selected")
		}
		if strings.HasPrefix(strings.ToLower(model), "claude") {
			provider = ProviderAnthropic
		} else {
			provider = ProviderOpenAI
		}
	}
	if provider != ProviderOpenAI && provider != ProviderAnthropic {
		return Model{}, fmt.Errorf("unsupported provider %q (use openai or anthropic)", provider)
	}
	if model == "" {
		model = DefaultModel(provider)
	}
	for _, m := range modelCatalog {
		if m.Provider == provider && m.ID == model {
			return m, nil
		}
	}
	for _, m := range modelCatalog {
		if m.ID == model {
			return Model{}, fmt.Errorf("model %s belongs to provider %s, not %s", model, m.Provider, provider)
		}
	}
	ids := make([]string, 0)
	for _, m := range modelCatalog {
		if m.Provider == provider {
			ids = append(ids, m.ID)
		}
	}
	return Model{}, fmt.Errorf("unsupported model %q for provider %s; supported: %s", model, provider, strings.Join(ids, ", "))
}

// Request is a single completion request.
type Request struct {
	System          string
	User            string
	MaxOutputTokens int
}

// Response is a single completion response.
type Response struct {
	Text         string
	Provider     string
	Model        string
	InputTokens  int
	OutputTokens int
	StopReason   string
}

// Provider is implemented by each model vendor client.
type Provider interface {
	Name() string
	Model() string
	Complete(ctx context.Context, req Request) (Response, error)
}

// Options configures a provider client.
type Options struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
}

// New builds a provider client for a validated provider and model.
func New(provider, model string, opts Options) (Provider, error) {
	m, err := ResolveModel(provider, model)
	if err != nil {
		return nil, err
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 180 * time.Second}
	}
	switch m.Provider {
	case ProviderOpenAI:
		return NewOpenAI(opts.APIKey, opts.BaseURL, m.ID, hc), nil
	case ProviderAnthropic:
		return NewAnthropic(opts.APIKey, opts.BaseURL, m.ID, hc), nil
	default:
		return nil, fmt.Errorf("unsupported provider %q", m.Provider)
	}
}

// APIError is a structured provider error that never includes credentials.
type APIError struct {
	Provider string
	Status   int
	Message  string
}

func (e *APIError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("%s: HTTP %d: %s", e.Provider, e.Status, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Provider, e.Message)
}

type httpError struct {
	status int
	body   []byte
}

func (e *httpError) Error() string {
	return fmt.Sprintf("HTTP %d", e.status)
}

func doJSON(ctx context.Context, hc *http.Client, method, url string, headers map[string]string, payload any) ([]byte, int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return data, resp.StatusCode, &httpError{status: resp.StatusCode, body: data}
	}
	return data, resp.StatusCode, nil
}

func providerError(provider string, err error, fallback string) error {
	var he *httpError
	if errors.As(err, &he) {
		return &APIError{Provider: provider, Status: he.status, Message: apiErrorMessage(he.body, fallback)}
	}
	return fmt.Errorf("%s request: %w", provider, err)
}

func apiErrorMessage(body []byte, fallback string) string {
	var parsed struct {
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && len(parsed.Error) > 0 {
		var obj struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(parsed.Error, &obj); err == nil && strings.TrimSpace(obj.Message) != "" {
			return truncateMessage(obj.Message)
		}
		var s string
		if err := json.Unmarshal(parsed.Error, &s); err == nil && strings.TrimSpace(s) != "" {
			return truncateMessage(s)
		}
	}
	if msg := strings.TrimSpace(string(body)); msg != "" {
		return truncateMessage(msg)
	}
	return fallback
}

func truncateMessage(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
