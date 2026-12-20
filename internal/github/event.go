// Package github reads GitHub Actions event payloads and posts pull request
// comments through the REST API.
package github

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Event is the subset of a GitHub pull_request or pull_request_target payload
// used by Souq Review.
type Event struct {
	Number      int `json:"number"`
	PullRequest struct {
		Number int `json:"number"`
		Base   struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Ref  string `json:"ref"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
		Name     string `json:"name"`
		Owner    struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"repository"`
}

// ParseEventFile loads a GitHub event JSON file.
func ParseEventFile(path string) (*Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ev Event
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("parse event: %w", err)
	}
	return &ev, nil
}

// PRNumber returns the pull request number from either field.
func (e *Event) PRNumber() int {
	if e == nil {
		return 0
	}
	if e.PullRequest.Number > 0 {
		return e.PullRequest.Number
	}
	return e.Number
}

// BaseSHA returns the base commit SHA.
func (e *Event) BaseSHA() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.PullRequest.Base.SHA)
}

// HeadSHA returns the head commit SHA.
func (e *Event) HeadSHA() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.PullRequest.Head.SHA)
}

// HeadRef returns the head branch name.
func (e *Event) HeadRef() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.PullRequest.Head.Ref)
}

// BaseRepo returns the full repository name that owns the pull request.
func (e *Event) BaseRepo() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.Repository.FullName)
}

// HeadRepo returns the full repository name that owns the head branch.
func (e *Event) HeadRepo() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.PullRequest.Head.Repo.FullName)
}

// IsFork reports whether the pull request head lives in another repository.
func (e *Event) IsFork() bool {
	base, head := e.BaseRepo(), e.HeadRepo()
	return base != "" && head != "" && base != head
}
