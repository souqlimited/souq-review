package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event.json")
	raw := `{
		"number": 7,
		"pull_request": {"number": 7, "base": {"sha": "base1", "ref": "main"}, "head": {"sha": "head1", "ref": "feature/x", "repo": {"full_name": "acme/app"}}},
		"repository": {"full_name": "acme/app"}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := ParseEventFile(path)
	if err != nil {
		t.Fatalf("ParseEventFile: %v", err)
	}
	if ev.PRNumber() != 7 || ev.BaseSHA() != "base1" || ev.HeadSHA() != "head1" || ev.HeadRef() != "feature/x" {
		t.Errorf("unexpected event values: %+v", ev)
	}
	if ev.BaseRepo() != "acme/app" || ev.HeadRepo() != "acme/app" || ev.IsFork() {
		t.Errorf("unexpected repo values: %+v", ev)
	}

	fork := &Event{}
	fork.Repository.FullName = "acme/app"
	fork.PullRequest.Head.Repo.FullName = "outside/app"
	if !fork.IsFork() {
		t.Error("expected fork detection")
	}
	if _, err := ParseEventFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("expected error for missing event file")
	}
}

func TestUpsertIssueCommentCreate(t *testing.T) {
	var methods []string
	var posted map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/7/comments":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/7/comments":
			if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
				t.Errorf("decode body: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":42,"body":"created"}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := NewClient("test-token", server.URL, server.Client())
	comment, created, err := client.UpsertIssueComment(context.Background(), "acme", "app", 7, "<!-- marker -->", "hello body")
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if !created || comment.ID != 42 {
		t.Errorf("unexpected result: created=%v comment=%+v", created, comment)
	}
	if posted["body"] != "hello body" {
		t.Errorf("unexpected posted body: %+v", posted)
	}
	if len(methods) != 2 {
		t.Errorf("unexpected requests: %v", methods)
	}
}

func TestUpsertIssueCommentUpdate(t *testing.T) {
	var patched map[string]string
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/7/comments":
			_, _ = w.Write([]byte(`[{"id":5,"body":"other comment"},{"id":6,"body":"<!-- marker --> old"}]`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/comments/6":
			_ = json.NewDecoder(r.Body).Decode(&patched)
			_, _ = w.Write([]byte(`{"id":6,"body":"new"}`))
		case r.Method == http.MethodPost:
			created = true
			t.Error("update path should not create a new comment")
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := NewClient("test-token", server.URL, server.Client())
	comment, isNew, err := client.UpsertIssueComment(context.Background(), "acme", "app", 7, "<!-- marker -->", "new")
	if err != nil {
		t.Fatalf("Upsert update: %v", err)
	}
	if isNew || created || comment.ID != 6 {
		t.Errorf("unexpected result: new=%v created=%v comment=%+v", isNew, created, comment)
	}
	if patched["body"] != "new" {
		t.Errorf("unexpected patch body: %+v", patched)
	}

	// Identical body means no PATCH request.
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[{"id":6,"body":"<!-- marker --> same"}]`))
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	defer server2.Close()
	client2 := NewClient("test-token", server2.URL, server2.Client())
	if _, _, err := client2.UpsertIssueComment(context.Background(), "acme", "app", 7, "<!-- marker -->", "<!-- marker --> same"); err != nil {
		t.Fatalf("identical comment should be a no-op: %v", err)
	}
}

func TestClientErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	}))
	defer server.Close()
	client := NewClient("token", server.URL, server.Client())
	_, err := client.CreateIssueComment(context.Background(), "acme", "app", 7, "body")
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "Resource not accessible") {
		t.Fatalf("unexpected error: %v", err)
	}
	empty := NewClient("", server.URL, server.Client())
	if _, err := empty.ListIssueComments(context.Background(), "acme", "app", 7); err == nil {
		t.Error("expected error for empty token")
	}
}
