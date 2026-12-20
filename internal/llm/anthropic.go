package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	anthropicVersion        = "2023-06-01"
)

// Anthropic calls the Messages API.
type Anthropic struct {
	apiKey  string
	baseURL string
	modelID string
	hc      *http.Client
}

// NewAnthropic builds an Anthropic Messages API client.
func NewAnthropic(apiKey, baseURL, modelID string, hc *http.Client) *Anthropic {
	return &Anthropic{apiKey: apiKey, baseURL: baseURL, modelID: modelID, hc: hc}
}

// Name returns the provider name.
func (a *Anthropic) Name() string { return ProviderAnthropic }

// Model returns the model ID.
func (a *Anthropic) Model() string { return a.modelID }

// Complete sends one request to POST /v1/messages.
func (a *Anthropic) Complete(ctx context.Context, req Request) (Response, error) {
	if strings.TrimSpace(a.apiKey) == "" {
		return Response{}, errors.New("anthropic: API key is empty")
	}
	base := strings.TrimRight(strings.TrimSpace(a.baseURL), "/")
	if base == "" {
		base = defaultAnthropicBaseURL
	}
	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = 8000
	}
	payload := map[string]any{
		"model":      a.modelID,
		"max_tokens": maxTokens,
		"system":     req.System,
		"messages": []map[string]string{
			{"role": "user", "content": req.User},
		},
	}
	data, status, err := doJSON(ctx, a.hc, http.MethodPost, base+"/v1/messages", map[string]string{
		"x-api-key":         a.apiKey,
		"anthropic-version": anthropicVersion,
	}, payload)
	if err != nil {
		return Response{}, providerError(ProviderAnthropic, err, "request failed")
	}
	var parsed struct {
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return Response{}, fmt.Errorf("anthropic: decode response: %w", err)
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return Response{}, &APIError{Provider: ProviderAnthropic, Status: status, Message: truncateMessage(parsed.Error.Message)}
	}
	parts := []string{}
	for _, block := range parsed.Content {
		if block.Type == "text" && block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	text := strings.Join(parts, "\n")
	if strings.TrimSpace(text) == "" {
		return Response{}, errors.New("anthropic: empty response text")
	}
	model := parsed.Model
	if model == "" {
		model = a.modelID
	}
	return Response{
		Text:         text,
		Provider:     ProviderAnthropic,
		Model:        model,
		InputTokens:  parsed.Usage.InputTokens,
		OutputTokens: parsed.Usage.OutputTokens,
		StopReason:   parsed.StopReason,
	}, nil
}
