package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultAPIURL = "https://api.github.com"

// Client is a minimal GitHub REST client for issue comments.
type Client struct {
	Token   string
	BaseURL string
	HTTP    *http.Client
}

// Comment is a pull request issue comment.
type Comment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

// NewClient builds a client. baseURL may be empty for github.com.
func NewClient(token, baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = defaultAPIURL
	}
	return &Client{Token: strings.TrimSpace(token), BaseURL: base, HTTP: hc}
}

// ListIssueComments lists comments on a pull request or issue, up to five
// pages of 100.
func (c *Client) ListIssueComments(ctx context.Context, owner, repo string, number int) ([]Comment, error) {
	all := []Comment{}
	for page := 1; page <= 5; page++ {
		path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100&page=%d", url.PathEscape(owner), url.PathEscape(repo), number, page)
		body, status, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, c.wrapError(status, body, err)
		}
		var pageComments []Comment
		if err := json.Unmarshal(body, &pageComments); err != nil {
			return nil, fmt.Errorf("parse comments: %w", err)
		}
		all = append(all, pageComments...)
		if len(pageComments) < 100 {
			break
		}
	}
	return all, nil
}

// CreateIssueComment posts a new comment.
func (c *Client) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) (Comment, error) {
	path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), number)
	data, status, err := c.do(ctx, http.MethodPost, path, map[string]string{"body": body})
	if err != nil {
		return Comment{}, c.wrapError(status, data, err)
	}
	var out Comment
	if err := json.Unmarshal(data, &out); err != nil {
		return Comment{}, fmt.Errorf("parse comment: %w", err)
	}
	return out, nil
}

// UpdateIssueComment edits an existing comment.
func (c *Client) UpdateIssueComment(ctx context.Context, owner, repo string, id int64, body string) (Comment, error) {
	path := fmt.Sprintf("/repos/%s/%s/issues/comments/%d", url.PathEscape(owner), url.PathEscape(repo), id)
	data, status, err := c.do(ctx, http.MethodPatch, path, map[string]string{"body": body})
	if err != nil {
		return Comment{}, c.wrapError(status, data, err)
	}
	var out Comment
	if err := json.Unmarshal(data, &out); err != nil {
		return Comment{}, fmt.Errorf("parse comment: %w", err)
	}
	return out, nil
}

// UpsertIssueComment creates the comment or updates the one carrying marker.
// It returns the comment and whether a new comment was created.
func (c *Client) UpsertIssueComment(ctx context.Context, owner, repo string, number int, marker, body string) (Comment, bool, error) {
	comments, err := c.ListIssueComments(ctx, owner, repo, number)
	if err != nil {
		return Comment{}, false, err
	}
	for _, existing := range comments {
		if !strings.Contains(existing.Body, marker) {
			continue
		}
		if existing.Body == body {
			return existing, false, nil
		}
		updated, err := c.UpdateIssueComment(ctx, owner, repo, existing.ID, body)
		if err != nil {
			return Comment{}, false, err
		}
		return updated, false, nil
	}
	created, err := c.CreateIssueComment(ctx, owner, repo, number, body)
	if err != nil {
		return Comment{}, false, err
	}
	return created, true, nil
}

func (c *Client) do(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
	var reader io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(data)
	}
	if strings.TrimSpace(c.Token) == "" {
		return nil, 0, errors.New("github: token is empty")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

func (c *Client) wrapError(status int, body []byte, err error) error {
	if status == 0 {
		return fmt.Errorf("github request: %w", err)
	}
	var parsed struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.Message) != "" {
		return fmt.Errorf("github: HTTP %d: %s", status, parsed.Message)
	}
	return fmt.Errorf("github: HTTP %d", status)
}
