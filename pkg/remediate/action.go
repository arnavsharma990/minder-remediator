// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package remediate contains the render/apply split that lets a remediation be
// previewed without touching the target system.
package remediate

import (
	"fmt"
	"strings"
)

// Kind identifies the type of a remediation action.
type Kind string

const (
	// KindREST is an HTTP API call.
	KindREST Kind = "rest"
	// KindPullRequest is a Git branch plus a pull request.
	KindPullRequest Kind = "pull_request"
	// KindNoop is a remediation that intentionally does nothing.
	KindNoop Kind = "noop"
)

// Plan is the complete, side-effect-free description of a remediation.
type Plan struct {
	RuleType string   `json:"rule_type"`
	Rule     string   `json:"rule,omitempty"`
	Entity   string   `json:"entity"`
	Actions  []Action `json:"actions"`
}

// Empty reports whether the plan has no actions.
func (p Plan) Empty() bool {
	return len(p.Actions) == 0
}

// Action is one rendered remediation step.
type Action struct {
	Kind        Kind        `json:"kind"`
	Summary     string      `json:"summary"`
	REST        *RESTAction `json:"rest,omitempty"`
	PullRequest *PRAction   `json:"pull_request,omitempty"`
	Warnings    []string    `json:"warnings,omitempty"`
}

// Validate checks that the action payload matches its kind.
func (a Action) Validate() error {
	switch a.Kind {
	case KindREST:
		if a.REST == nil {
			return fmt.Errorf("rest action has no rest payload")
		}
		if a.REST.Method == "" || a.REST.URL == "" {
			return fmt.Errorf("rest action is missing method or URL")
		}
	case KindPullRequest:
		if a.PullRequest == nil {
			return fmt.Errorf("pull_request action has no pull_request payload")
		}
		if a.PullRequest.Owner == "" || a.PullRequest.Repo == "" {
			return fmt.Errorf("pull_request action is missing owner or repository")
		}
		if a.PullRequest.HeadBranch == "" || a.PullRequest.BaseBranch == "" {
			return fmt.Errorf("pull_request action is missing a branch")
		}
		if a.PullRequest.Title == "" {
			return fmt.Errorf("pull_request action is missing a title")
		}
	case KindNoop:
	default:
		return fmt.Errorf("unknown action kind %q", a.Kind)
	}
	return nil
}

// RESTAction is a rendered HTTP request.
type RESTAction struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// PRAction is a rendered pull request.
type PRAction struct {
	Owner      string       `json:"owner"`
	Repo       string       `json:"repo"`
	CloneURL   string       `json:"clone_url,omitempty"`
	BaseBranch string       `json:"base_branch"`
	HeadBranch string       `json:"head_branch"`
	Title      string       `json:"title"`
	Body       string       `json:"body"`
	Changes    []FileChange `json:"changes"`

	// DeletePatterns are resolved against the checked-out worktree at apply
	// time. They let `plan` stay useful without a local clone.
	DeletePatterns []string `json:"delete_patterns,omitempty"`
}

// FileChange describes one file to create, replace, or delete.
type FileChange struct {
	Path    string `json:"path"`
	Mode    string `json:"mode,omitempty"`
	Content string `json:"content,omitempty"`
	Delete  bool   `json:"delete,omitempty"`
}

// Result is the outcome of applying one action.
type Result struct {
	Kind     Kind   `json:"kind"`
	Summary  string `json:"summary"`
	Details  string `json:"details,omitempty"`
	URL      string `json:"url,omitempty"`
	PRNumber int    `json:"pr_number,omitempty"`
	Skipped  bool   `json:"skipped,omitempty"`
}

// RedactedHeaders returns a copy of headers with credential values removed.
func RedactedHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Proxy-Authorization") {
			out[k] = "<redacted>"
			continue
		}
		out[k] = v
	}
	return out
}
