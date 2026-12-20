package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const defaultOpenAIBaseURL = "https://api.openai.com/v1"

// OpenAI calls the Responses API.
type OpenAI struct {
	apiKey  string
	baseURL string
	modelID string
	hc      *http.Client
}

// NewOpenAI builds an OpenAI Responses API client.
func NewOpenAI(apiKey, baseURL, modelID string, hc *http.Client) *OpenAI {
	return &OpenAI{apiKey: apiKey, baseURL: baseURL, modelID: modelID, hc: hc}
}

// Name returns the provider name.
func (o *OpenAI) Name() string { return ProviderOpenAI }

// Model returns the model ID.
func (o *OpenAI) Model() string { return o.modelID }

// Complete sends one request to POST /responses.
func (o *OpenAI) Complete(ctx context.Context, req Request) (Response, error) {
	if strings.TrimSpace(o.apiKey) == "" {
		return Response{}, errors.New("openai: API key is empty")
	}
	base := strings.TrimRight(strings.TrimSpace(o.baseURL), "/")
	if base == "" {
		base = defaultOpenAIBaseURL
	}
	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = 8000
	}
	payload := map[string]any{
		"model":             o.modelID,
		"instructions":      req.System,
		"input":             req.User,
		"max_output_tokens": maxTokens,
		"store":             false,
	}
	data, status, err := doJSON(ctx, o.hc, http.MethodPost, base+"/responses", map[string]string{
		"Authorization": "Bearer " + o.apiKey,
	}, payload)
	if err != nil {
		return Response{}, providerError(ProviderOpenAI, err, "request failed")
	}
	var parsed struct {
		Model      string `json:"model"`
		OutputText string `json:"output_text"`
		Output     []struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return Response{}, fmt.Errorf("openai: decode response: %w", err)
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return Response{}, &APIError{Provider: ProviderOpenAI, Status: status, Message: truncateMessage(parsed.Error.Message)}
	}
	text := parsed.OutputText
	if strings.TrimSpace(text) == "" {
		parts := []string{}
		for _, item := range parsed.Output {
			if item.Type != "" && item.Type != "message" {
				continue
			}
			for _, c := range item.Content {
				if c.Type == "output_text" || c.Type == "text" {
					parts = append(parts, c.Text)
				}
			}
		}
		text = strings.Join(parts, "\n")
	}
	if strings.TrimSpace(text) == "" {
		if parsed.IncompleteDetails != nil && parsed.IncompleteDetails.Reason != "" {
			return Response{}, fmt.Errorf("openai: incomplete response (%s)", parsed.IncompleteDetails.Reason)
		}
		return Response{}, errors.New("openai: empty response text")
	}
	model := parsed.Model
	if model == "" {
		model = o.modelID
	}
	return Response{
		Text:         text,
		Provider:     ProviderOpenAI,
		Model:        model,
		InputTokens:  parsed.Usage.InputTokens,
		OutputTokens: parsed.Usage.OutputTokens,
	}, nil
}
