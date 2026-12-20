package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	want := []string{
		"gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna",
		"claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5",
	}
	models := Models()
	if len(models) != len(want) {
		t.Fatalf("expected %d models, got %d", len(want), len(models))
	}
	got := map[string]bool{}
	for _, m := range models {
		got[m.ID] = true
		if m.ContextWindow <= 0 || m.MaxOutput <= 0 || m.Name == "" || m.BestFor == "" {
			t.Errorf("incomplete model entry: %+v", m)
		}
	}
	for _, id := range want {
		if !got[id] {
			t.Errorf("missing model %s", id)
		}
	}
}

func TestResolveModel(t *testing.T) {
	cases := []struct {
		provider string
		model    string
		wantID   string
		wantProv string
	}{
		{"openai", "gpt-6.3-astra", "gpt-6.3-astra", "openai"},
		{"openai", "", "gpt-6.3-astra", "openai"},
		{"anthropic", "", "claude-opus-5-5", "anthropic"},
		{"", "claude-fable-5-2", "claude-fable-5-2", "anthropic"},
		{"", "gpt-6-luna", "gpt-6-luna", "openai"},
		{"OpenAI", " gpt-6.1-terra ", "gpt-6.1-terra", "openai"},
		{"anthropic", "claude-haiku-5-5", "claude-haiku-5-5", "anthropic"},
	}
	for _, tc := range cases {
		m, err := ResolveModel(tc.provider, tc.model)
		if err != nil {
			t.Errorf("ResolveModel(%q, %q): %v", tc.provider, tc.model, err)
			continue
		}
		if m.ID != tc.wantID || m.Provider != tc.wantProv {
			t.Errorf("ResolveModel(%q, %q) = %s/%s, want %s/%s", tc.provider, tc.model, m.Provider, m.ID, tc.wantProv, tc.wantID)
		}
	}
	if _, err := ResolveModel("openai", "claude-opus-5-5"); err == nil || !strings.Contains(err.Error(), "belongs to provider anthropic") {
		t.Errorf("expected provider mismatch error, got %v", err)
	}
	if _, err := ResolveModel("openai", "gpt-5"); err == nil || !strings.Contains(err.Error(), "gpt-6.3-astra") {
		t.Errorf("expected unsupported model error listing models, got %v", err)
	}
	if _, err := ResolveModel("gemini", "gemini-3"); err == nil {
		t.Error("expected unsupported provider error")
	}
	if DefaultKeyEnv("anthropic") != "ANTHROPIC_API_KEY" || DefaultKeyEnv("openai") != "OPENAI_API_KEY" {
		t.Error("unexpected default key env names")
	}
}

func TestOpenAIComplete(t *testing.T) {
	var gotBody map[string]any
	var gotAuth, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{
			"id":"resp_1",
			"model":"gpt-6.3-astra",
			"output":[
				{"type":"reasoning","content":[]},
				{"type":"message","content":[{"type":"output_text","text":"{\"ok\":true}"}]}
			],
			"usage":{"input_tokens":21,"output_tokens":9}
		}`))
	}))
	defer server.Close()

	p := NewOpenAI("test-key", server.URL, "gpt-6.3-astra", server.Client())
	resp, err := p.Complete(context.Background(), Request{System: "sys", User: "hello", MaxOutputTokens: 512})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if gotPath != "/responses" {
		t.Errorf("unexpected path %s", gotPath)
	}
	if gotAuth != "Bearer test-key" {
		t.Errorf("unexpected auth header %q", gotAuth)
	}
	if gotBody["model"] != "gpt-6.3-astra" || gotBody["instructions"] != "sys" || gotBody["input"] != "hello" {
		t.Errorf("unexpected request body: %+v", gotBody)
	}
	if gotBody["store"] != false {
		t.Errorf("store must be false, got %v", gotBody["store"])
	}
	if gotBody["max_output_tokens"] != float64(512) {
		t.Errorf("unexpected max_output_tokens: %v", gotBody["max_output_tokens"])
	}
	if resp.Text != `{"ok":true}` || resp.Provider != "openai" || resp.Model != "gpt-6.3-astra" {
		t.Errorf("unexpected response: %+v", resp)
	}
	if resp.InputTokens != 21 || resp.OutputTokens != 9 {
		t.Errorf("unexpected usage: %+v", resp)
	}
}

func TestOpenAIOutputTextAndErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "bad") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Incorrect API key provided"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"output_text":"plain text","model":"gpt-6.1-terra"}`))
	}))
	defer server.Close()

	p := NewOpenAI("ok-key", server.URL, "gpt-6.1-terra", server.Client())
	resp, err := p.Complete(context.Background(), Request{User: "hi"})
	if err != nil || resp.Text != "plain text" {
		t.Fatalf("output_text fallback: %+v, %v", resp, err)
	}

	bad := NewOpenAI("bad-key", server.URL, "gpt-6.1-terra", server.Client())
	_, err = bad.Complete(context.Background(), Request{User: "hi"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("expected APIError 401, got %v", err)
	}
	if !strings.Contains(apiErr.Error(), "Incorrect API key") || strings.Contains(apiErr.Error(), "bad-key") {
		t.Errorf("unexpected error text: %v", apiErr)
	}

	empty := NewOpenAI("", server.URL, "gpt-6.1-terra", server.Client())
	if _, err := empty.Complete(context.Background(), Request{User: "hi"}); err == nil {
		t.Error("expected error for empty API key")
	}
}

func TestAnthropicComplete(t *testing.T) {
	var gotBody map[string]any
	var gotKey, gotVersion, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{
			"id":"msg_1",
			"type":"message",
			"role":"assistant",
			"model":"claude-opus-5-5",
			"content":[
				{"type":"thinking","thinking":"internal"},
				{"type":"text","text":"{\"ok\":true}"}
			],
			"stop_reason":"end_turn",
			"usage":{"input_tokens":17,"output_tokens":6}
		}`))
	}))
	defer server.Close()

	p := NewAnthropic("test-key", server.URL, "claude-opus-5-5", server.Client())
	resp, err := p.Complete(context.Background(), Request{System: "sys", User: "hello", MaxOutputTokens: 1024})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if gotPath != "/v1/messages" {
		t.Errorf("unexpected path %s", gotPath)
	}
	if gotKey != "test-key" || gotVersion != anthropicVersion {
		t.Errorf("unexpected headers: key=%q version=%q", gotKey, gotVersion)
	}
	if gotBody["model"] != "claude-opus-5-5" || gotBody["system"] != "sys" || gotBody["max_tokens"] != float64(1024) {
		t.Errorf("unexpected request body: %+v", gotBody)
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("expected one message, got %+v", gotBody["messages"])
	}
	first, _ := msgs[0].(map[string]any)
	if first["role"] != "user" || first["content"] != "hello" {
		t.Errorf("unexpected message: %+v", first)
	}
	if resp.Text != `{"ok":true}` || resp.Model != "claude-opus-5-5" || resp.Provider != "anthropic" {
		t.Errorf("unexpected response: %+v", resp)
	}
	if resp.StopReason != "end_turn" || resp.InputTokens != 17 || resp.OutputTokens != 6 {
		t.Errorf("unexpected metadata: %+v", resp)
	}
}

func TestAnthropicErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"Rate limited"}}`))
	}))
	defer server.Close()
	p := NewAnthropic("test-key", server.URL, "claude-sonnet-5-5", server.Client())
	_, err := p.Complete(context.Background(), Request{User: "hi"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 429 {
		t.Fatalf("expected APIError 429, got %v", err)
	}
	if !strings.Contains(apiErr.Error(), "Rate limited") {
		t.Errorf("unexpected error text: %v", apiErr)
	}
	if _, err := NewAnthropic("", server.URL, "claude-sonnet-5-5", server.Client()).Complete(context.Background(), Request{User: "hi"}); err == nil {
		t.Error("expected error for empty API key")
	}
}

func TestNewProvider(t *testing.T) {
	p, err := New("openai", "gpt-6.1-terra", Options{APIKey: "k"})
	if err != nil {
		t.Fatalf("New openai: %v", err)
	}
	if p.Name() != "openai" || p.Model() != "gpt-6.1-terra" {
		t.Errorf("unexpected provider: %s/%s", p.Name(), p.Model())
	}
	p, err = New("", "claude-haiku-5-5", Options{APIKey: "k"})
	if err != nil {
		t.Fatalf("New anthropic: %v", err)
	}
	if p.Name() != "anthropic" || p.Model() != "claude-haiku-5-5" {
		t.Errorf("unexpected provider: %s/%s", p.Name(), p.Model())
	}
	if _, err := New("openai", "claude-opus-5-5", Options{APIKey: "k"}); err == nil {
		t.Error("expected mismatch error")
	}
}
