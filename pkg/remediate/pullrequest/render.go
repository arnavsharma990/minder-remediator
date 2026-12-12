// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package pullrequest renders and applies Minder pull-request remediations.
package pullrequest

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/templatex"
)

const (
	// Type is the Minder remediation type handled by this package.
	Type = "pull_request"

	// MethodContent replaces file contents with rendered templates.
	MethodContent = "minder.content"
	// MethodDelete deletes files matching glob patterns.
	MethodDelete = "minder.delete"

	defaultMode     = "100644"
	titleLimit      = 256
	bodyLimit       = 5120
	pathLimit       = 200
	contentLimit    = 5120
	defaultBaseName = "main"
	branchPrefix    = "minder"
)

// Renderer turns a Minder PullRequestRemediation into a branch and PR plan.
type Renderer struct {
	cfg *minderv1.RuleType_Definition_Remediate_PullRequestRemediation
}

// NewRenderer creates a pull-request renderer.
func NewRenderer(
	cfg *minderv1.RuleType_Definition_Remediate_PullRequestRemediation,
) (*Renderer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("pull_request remediation config is nil")
	}
	if strings.TrimSpace(cfg.GetTitle()) == "" {
		return nil, fmt.Errorf("pull_request remediation title is empty")
	}
	if strings.TrimSpace(cfg.GetBody()) == "" {
		return nil, fmt.Errorf("pull_request remediation body is empty")
	}
	return &Renderer{cfg: cfg}, nil
}

// Type implements remediate.Renderer.
func (*Renderer) Type() string {
	return Type
}

// Render implements remediate.Renderer.
func (r *Renderer) Render(ctx context.Context, in remediate.Input) (remediate.Action, error) {
	if in.Entity == nil {
		return remediate.Action{}, fmt.Errorf("entity is required")
	}
	if in.Entity.Owner == "" || in.Entity.Name == "" {
		return remediate.Action{}, fmt.Errorf("entity owner and name are required for pull_request remediation")
	}

	data := remediate.NewTemplateData(in)
	title, err := templatex.Render("title", r.cfg.GetTitle(), data, titleLimit)
	if err != nil {
		return remediate.Action{}, err
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return remediate.Action{}, fmt.Errorf("rendered pull_request title is empty")
	}

	body, err := templatex.Render("body", r.cfg.GetBody(), data, bodyLimit)
	if err != nil {
		return remediate.Action{}, err
	}

	method := r.cfg.GetMethod()
	if method == "" {
		method = MethodContent
	}

	var changes []remediate.FileChange
	var deletePatterns []string
	var warnings []string

	switch method {
	case MethodContent:
		changes, err = r.renderContent(data)
	case MethodDelete:
		changes, deletePatterns, warnings, err = r.renderDelete(in)
	default:
		return remediate.Action{}, fmt.Errorf(
			"unsupported pull_request method %q; this prototype supports %s and %s",
			method, MethodContent, MethodDelete,
		)
	}
	if err != nil {
		return remediate.Action{}, err
	}
	if len(changes) == 0 && len(deletePatterns) == 0 {
		return remediate.Action{}, fmt.Errorf("pull_request remediation selected no files to change")
	}

	baseBranch := in.Entity.DefaultBranch
	if baseBranch == "" {
		baseBranch = defaultBaseName
	}
	ruleName := in.RuleName
	headBranch := BranchName(ruleName, title)

	cloneURL := in.Entity.CloneURL
	if cloneURL == "" {
		cloneURL = fmt.Sprintf("https://github.com/%s/%s.git", in.Entity.Owner, in.Entity.Name)
	}

	return remediate.Action{
		Kind:    remediate.KindPullRequest,
		Summary: fmt.Sprintf("Open pull request %s/%s %s -> %s", in.Entity.Owner, in.Entity.Name, baseBranch, headBranch),
		PullRequest: &remediate.PRAction{
			Owner:          in.Entity.Owner,
			Repo:           in.Entity.Name,
			CloneURL:       cloneURL,
			BaseBranch:     baseBranch,
			HeadBranch:     headBranch,
			Title:          title,
			Body:           body,
			Changes:        changes,
			DeletePatterns: deletePatterns,
		},
		Warnings: warnings,
	}, nil
}

func (r *Renderer) renderContent(data remediate.TemplateData) ([]remediate.FileChange, error) {
	if len(r.cfg.GetContents()) == 0 {
		return nil, fmt.Errorf("pull_request method %s requires at least one content entry", MethodContent)
	}

	changes := make([]remediate.FileChange, 0, len(r.cfg.GetContents()))
	seen := make(map[string]struct{}, len(r.cfg.GetContents()))
	for i, entry := range r.cfg.GetContents() {
		if entry.GetAction() != "" && entry.GetAction() != "replace" {
			return nil, fmt.Errorf("contents[%d]: unsupported action %q", i, entry.GetAction())
		}

		renderedPath, err := templatex.Render("path", entry.GetPath(), data, pathLimit)
		if err != nil {
			return nil, fmt.Errorf("contents[%d]: %w", i, err)
		}
		renderedPath, err = safeRepoPath(renderedPath)
		if err != nil {
			return nil, fmt.Errorf("contents[%d]: %w", i, err)
		}
		if _, ok := seen[renderedPath]; ok {
			return nil, fmt.Errorf("contents[%d]: duplicate path %q", i, renderedPath)
		}
		seen[renderedPath] = struct{}{}

		renderedContent, err := templatex.Render("content", entry.GetContent(), data, contentLimit)
		if err != nil {
			return nil, fmt.Errorf("contents[%d]: %w", i, err)
		}
		if renderedContent == "" {
			return nil, fmt.Errorf("contents[%d]: rendered content is empty", i)
		}

		mode := entry.GetMode()
		if mode == "" {
			mode = defaultMode
		}
		if err := validateMode(mode); err != nil {
			return nil, fmt.Errorf("contents[%d]: %w", i, err)
		}

		changes = append(changes, remediate.FileChange{
			Path:    renderedPath,
			Mode:    mode,
			Content: renderedContent,
		})
	}
	return changes, nil
}

func (r *Renderer) renderDelete(in remediate.Input) ([]remediate.FileChange, []string, []string, error) {
	params := map[string]any{}
	if r.cfg.GetParams() != nil {
		params = r.cfg.GetParams().AsMap()
	}
	patterns, err := parseDeletePatterns(params)
	if err != nil {
		return nil, nil, nil, err
	}

	patternsOnly := append([]string(nil), patterns...)

	if in.RepoDir == "" {
		return nil, patternsOnly, []string{
			"delete patterns are resolved against the checkout when the plan is applied",
		}, nil
	}

	changes, err := expandDeletePatterns(in.RepoDir, patterns)
	if err != nil {
		return nil, nil, nil, err
	}
	return changes, nil, nil, nil
}

func parseDeletePatterns(params map[string]any) ([]string, error) {
	raw, ok := params["patterns"]
	if !ok {
		return nil, fmt.Errorf("pull_request method %s requires params.patterns", MethodDelete)
	}

	// Round-trip through JSON so both structpb maps and plain YAML maps work.
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("cannot encode delete patterns: %w", err)
	}
	var parsed []struct {
		Pattern string `json:"pattern"`
		Type    string `json:"type"`
	}
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		return nil, fmt.Errorf("cannot decode delete patterns: %w", err)
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("pull_request method %s requires at least one pattern", MethodDelete)
	}

	patterns := make([]string, 0, len(parsed))
	for i, p := range parsed {
		if p.Pattern == "" {
			return nil, fmt.Errorf("patterns[%d]: missing pattern", i)
		}
		if p.Type != "" && p.Type != "glob" {
			return nil, fmt.Errorf("patterns[%d]: unsupported type %q; only glob is supported", i, p.Type)
		}
		if err := safeGlobPattern(p.Pattern); err != nil {
			return nil, fmt.Errorf("patterns[%d]: %w", i, err)
		}
		patterns = append(patterns, p.Pattern)
	}
	return patterns, nil
}

func expandDeletePatterns(repoDir string, patterns []string) ([]remediate.FileChange, error) {
	repoDir, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve repo directory: %w", err)
	}
	info, err := os.Stat(repoDir)
	if err != nil {
		return nil, fmt.Errorf("cannot stat repo directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("repo directory %q is not a directory", repoDir)
	}

	seen := map[string]struct{}{}
	changes := make([]remediate.FileChange, 0)
	// WalkDir does not follow symlinked directories, so a link inside the
	// checkout cannot pull the expansion outside the repository.
	err = filepath.WalkDir(repoDir, func(fullPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == repoDir {
			return nil
		}
		rel, err := filepath.Rel(repoDir, fullPath)
		if err != nil {
			return fmt.Errorf("cannot relativize %s: %w", fullPath, err)
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git" || strings.HasPrefix(rel, ".git/") {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}

		matched := false
		for _, pattern := range patterns {
			if matchGlob(pattern, rel) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
		if _, ok := seen[rel]; ok {
			return nil
		}
		seen[rel] = struct{}{}
		changes = append(changes, remediate.FileChange{Path: rel, Delete: true})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cannot expand delete patterns: %w", err)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

// matchGlob implements the subset of glob semantics Minder uses for
// `minder.delete`: `*` and `?` within a path segment, character classes, and
// `**` across segments. It is intentionally implemented on slash-separated
// repository paths so it cannot be confused by a platform separator.
func matchGlob(pattern, rel string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	relParts := strings.Split(strings.Trim(rel, "/"), "/")
	return matchGlobParts(patternParts, relParts)
}

func matchGlobParts(pattern, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	if pattern[0] == "**" {
		if matchGlobParts(pattern[1:], name) {
			return true
		}
		if len(name) == 0 {
			return false
		}
		return matchGlobParts(pattern, name[1:])
	}
	if len(name) == 0 {
		return false
	}
	ok, err := path.Match(segmentForMatch(pattern[0]), name[0])
	if err != nil || !ok {
		return false
	}
	return matchGlobParts(pattern[1:], name[1:])
}

// segmentForMatch accepts the common `[!abc]` negation form in addition to
// Go's `[^abc]` spelling.
func segmentForMatch(segment string) string {
	return strings.ReplaceAll(segment, "[!", "[^")
}

// BranchName matches Minder's branch naming so the local tool updates the same
// branch the server would use for the same rule and title.
func BranchName(ruleName, title string) string {
	base := branchPrefix
	normalizedTitle := strings.ReplaceAll(strings.ToLower(title), " ", "_")
	if ruleName == "" {
		return sanitizeBranchName(fmt.Sprintf("%s_%s", base, normalizedTitle))
	}
	normalizedRule := strings.ReplaceAll(strings.ToLower(ruleName), " ", "_")
	return sanitizeBranchName(fmt.Sprintf("%s_%s_%s", base, normalizedRule, normalizedTitle))
}

func sanitizeBranchName(name string) string {
	if plumbing.NewBranchReferenceName(name).Validate() == nil {
		return name
	}
	return strings.Map(func(r rune) rune {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, name)
}

func safeRepoPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("path is empty")
	}
	if strings.ContainsAny(p, "\\:\x00") {
		return "", fmt.Errorf("path %q contains a forbidden character", p)
	}
	if !fs.ValidPath(p) || p == "." {
		return "", fmt.Errorf("path %q is not a clean repository-relative path", p)
	}
	return p, nil
}

func safeGlobPattern(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("pattern is empty")
	}
	if strings.ContainsAny(p, "\\:\x00") {
		return fmt.Errorf("pattern %q contains a forbidden character", p)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("pattern %q must be repository-relative", p)
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("pattern %q escapes the repository", p)
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "**" {
			continue
		}
		if _, err := path.Match(segmentForMatch(segment), ""); err != nil {
			return fmt.Errorf("pattern %q is not a valid glob: %w", p, err)
		}
	}
	return nil
}

func validateMode(mode string) error {
	if mode == "" {
		return fmt.Errorf("mode is empty")
	}
	if strings.Trim(mode, "01234567") != "" {
		return fmt.Errorf("mode %q is not an octal Git mode", mode)
	}
	return nil
}
