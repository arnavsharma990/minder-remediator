// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package remediate contains the render/apply split that lets a remediation be
// previewed without touching the target system.
package remediate

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SchemaVersion is the version of the JSON plan format. It is bumped when a
// change is not backwards compatible.
const SchemaVersion = "1"

// Kind identifies the type of a remediation action.
type Kind string

const (
	// KindREST is an HTTP API call.
	KindREST Kind = "rest"
	// KindPullRequest is a Git branch plus a pull request.
	KindPullRequest Kind = "pull_request"
	// KindBranchProtection updates GitHub branch protection with a JSON merge
	// patch on top of the current protection settings.
	KindBranchProtection Kind = "gh_branch_protection"
	// KindNoop is a remediation that intentionally does nothing.
	KindNoop Kind = "noop"
)

// Plan is the complete, side-effect-free description of a remediation.
//
// A plan is safe to store, attach to a ticket, or hand to another process:
// it contains no credentials and no server state. The content of file changes
// is included so apply does not need to re-render templates.
type Plan struct {
	SchemaVersion string    `json:"schema_version,omitempty"`
	GeneratedAt   time.Time `json:"generated_at"`
	RuleType      string    `json:"rule_type"`
	Rule          string    `json:"rule,omitempty"`
	Entity        string    `json:"entity"`
	Provider      string    `json:"provider,omitempty"`
	Actions       []Action  `json:"actions"`
	Warnings      []string  `json:"warnings,omitempty"`
}

// Empty reports whether the plan has no actions.
func (p Plan) Empty() bool {
	if len(p.Actions) == 0 {
		return true
	}
	for _, action := range p.Actions {
		if action.Kind != KindNoop {
			return false
		}
	}
	return true
}

// Validate checks every action before anything is applied.
func (p Plan) Validate() error {
	if len(p.Actions) == 0 {
		return fmt.Errorf("plan has no actions")
	}
	for i, action := range p.Actions {
		if err := action.Validate(); err != nil {
			return fmt.Errorf("action %d: %w", i+1, err)
		}
	}
	return nil
}

// Action is one rendered remediation step.
type Action struct {
	Kind             Kind                    `json:"kind"`
	Summary          string                  `json:"summary"`
	REST             *RESTAction             `json:"rest,omitempty"`
	PullRequest      *PRAction               `json:"pull_request,omitempty"`
	BranchProtection *BranchProtectionAction `json:"branch_protection,omitempty"`
	Warnings         []string                `json:"warnings,omitempty"`
}

// Validate checks that the action payload matches its kind.
func (a Action) Validate() error {
	switch a.Kind {
	case KindREST:
		if a.REST == nil {
			return fmt.Errorf("rest action has no rest payload")
		}
		if strings.TrimSpace(a.REST.Method) == "" || strings.TrimSpace(a.REST.URL) == "" {
			return fmt.Errorf("rest action is missing method or URL")
		}
		parsed, err := url.Parse(a.REST.URL)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("rest action has invalid URL %q", a.REST.URL)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("rest action has unsupported URL scheme %q", parsed.Scheme)
		}
		if a.REST.Body != "" && !json.Valid([]byte(a.REST.Body)) {
			return fmt.Errorf("rest action body is not valid JSON")
		}
		for name, value := range a.REST.Headers {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
				return fmt.Errorf("rest action has an invalid header name")
			}
			if strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("rest action header %q contains a newline", name)
			}
		}
	case KindPullRequest:
		if a.PullRequest == nil {
			return fmt.Errorf("pull_request action has no pull_request payload")
		}
		if err := a.PullRequest.Validate(); err != nil {
			return err
		}
	case KindBranchProtection:
		if a.BranchProtection == nil {
			return fmt.Errorf("gh_branch_protection action has no payload")
		}
		if err := a.BranchProtection.Validate(); err != nil {
			return err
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

// Host returns the host the request will be sent to.
func (r *RESTAction) Host() string {
	if r == nil {
		return ""
	}
	parsed, err := url.Parse(r.URL)
	if err != nil {
		return ""
	}
	return parsed.Host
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

// Validate checks the PR coordinates and every planned file change.
func (p *PRAction) Validate() error {
	if p == nil {
		return fmt.Errorf("pull_request action has no payload")
	}
	if strings.TrimSpace(p.Owner) == "" || strings.TrimSpace(p.Repo) == "" {
		return fmt.Errorf("pull_request action is missing owner or repository")
	}
	if strings.TrimSpace(p.HeadBranch) == "" || strings.TrimSpace(p.BaseBranch) == "" {
		return fmt.Errorf("pull_request action is missing a branch")
	}
	if strings.TrimSpace(p.Title) == "" {
		return fmt.Errorf("pull_request action is missing a title")
	}
	if p.HeadBranch == p.BaseBranch {
		return fmt.Errorf("pull_request action uses the same head and base branch")
	}
	if len(p.Changes) == 0 && len(p.DeletePatterns) == 0 {
		return fmt.Errorf("pull_request action has no file changes")
	}

	seen := make(map[string]struct{}, len(p.Changes))
	for i, change := range p.Changes {
		if err := change.Validate(); err != nil {
			return fmt.Errorf("change %d: %w", i+1, err)
		}
		if _, ok := seen[change.Path]; ok {
			return fmt.Errorf("change %d: duplicate path %q", i+1, change.Path)
		}
		seen[change.Path] = struct{}{}
	}
	return nil
}

// FileChange describes one file to create, replace, or delete.
type FileChange struct {
	Path    string `json:"path"`
	Mode    string `json:"mode,omitempty"`
	Content string `json:"content,omitempty"`
	Delete  bool   `json:"delete,omitempty"`
}

// Validate checks that a file change stays inside the repository.
func (f FileChange) Validate() error {
	path := strings.TrimSpace(f.Path)
	if path == "" {
		return fmt.Errorf("path is empty")
	}
	if strings.ContainsAny(path, "\\:\x00") {
		return fmt.Errorf("path %q contains a forbidden character", path)
	}
	if strings.HasPrefix(path, "/") || path == "." || path == ".." ||
		strings.HasPrefix(path, "../") || strings.Contains(path, "/../") {
		return fmt.Errorf("path %q is not a clean repository-relative path", path)
	}
	if f.Delete {
		return nil
	}
	if strings.TrimSpace(f.Content) == "" {
		return fmt.Errorf("path %q has no content", path)
	}
	if f.Mode != "" && strings.Trim(f.Mode, "01234567") != "" {
		return fmt.Errorf("path %q has invalid Git mode %q", path, f.Mode)
	}
	return nil
}

// BranchProtectionAction is a rendered GitHub branch-protection update.
//
// Patch is a JSON merge patch (RFC 7386) applied to the branch's current
// protection settings at apply time, matching Minder's gh_branch_protection
// behavior. Keeping the patch rather than the final request means a plan can be
// rendered without a network read.
type BranchProtectionAction struct {
	Owner  string `json:"owner"`
	Repo   string `json:"repo"`
	Branch string `json:"branch"`
	Patch  string `json:"patch"`
}

// Validate checks the repository coordinates and the merge patch.
func (b *BranchProtectionAction) Validate() error {
	if b == nil {
		return fmt.Errorf("gh_branch_protection action has no payload")
	}
	if strings.TrimSpace(b.Owner) == "" || strings.TrimSpace(b.Repo) == "" {
		return fmt.Errorf("gh_branch_protection action is missing owner or repository")
	}
	if strings.ContainsAny(b.Owner, "/\r\n") || strings.ContainsAny(b.Repo, "/\r\n") {
		return fmt.Errorf("gh_branch_protection action has invalid repository coordinates")
	}
	if strings.TrimSpace(b.Branch) == "" {
		return fmt.Errorf("gh_branch_protection action is missing a branch")
	}
	if strings.ContainsAny(b.Branch, " \t\r\n") {
		return fmt.Errorf("gh_branch_protection action has an invalid branch name %q", b.Branch)
	}
	patch := strings.TrimSpace(b.Patch)
	if patch == "" {
		return fmt.Errorf("gh_branch_protection action has an empty patch")
	}
	if !json.Valid([]byte(patch)) {
		return fmt.Errorf("gh_branch_protection patch is not valid JSON")
	}
	var object map[string]any
	if err := json.Unmarshal([]byte(patch), &object); err != nil || object == nil {
		return fmt.Errorf("gh_branch_protection patch must be a JSON object")
	}
	return nil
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
