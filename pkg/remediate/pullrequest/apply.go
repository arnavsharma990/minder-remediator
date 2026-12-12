// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package pullrequest

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

// PullRequest is the subset of a forge pull request the tool needs.
type PullRequest struct {
	Number int    `json:"number"`
	URL    string `json:"url"`
	State  string `json:"state,omitempty"`
}

// CreatePullRequestInput describes a pull request to open.
type CreatePullRequestInput struct {
	Owner string
	Repo  string
	Title string
	Body  string
	Head  string
	Base  string
}

// Forge creates and finds pull requests. Implementations are provided for
// GitHub; tests use a fake.
type Forge interface {
	FindPullRequest(ctx context.Context, owner, repo, head string) (*PullRequest, error)
	CreatePullRequest(ctx context.Context, in CreatePullRequestInput) (*PullRequest, error)
}

// Executor applies a rendered pull-request action using the user's credentials.
type Executor struct {
	Forge Forge
	Token string

	GitUsername string
	GitPassword string

	AuthorName  string
	AuthorEmail string

	// WorkDir is the parent directory for temporary clones. Empty uses the OS
	// temporary directory.
	WorkDir string
}

// Type implements remediate.Executor.
func (*Executor) Type() string {
	return Type
}

// Apply implements remediate.Executor.
func (e *Executor) Apply(ctx context.Context, action remediate.Action) (remediate.Result, error) {
	if action.Kind != remediate.KindPullRequest || action.PullRequest == nil {
		return remediate.Result{}, fmt.Errorf("expected a pull_request action")
	}
	pr := action.PullRequest
	if e.Forge == nil {
		return remediate.Result{}, fmt.Errorf("no forge configured; a token is required to open a pull request")
	}

	existing, err := e.Forge.FindPullRequest(ctx, pr.Owner, pr.Repo, pr.HeadBranch)
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot look up existing pull request: %w", err)
	}
	if existing != nil {
		return remediate.Result{
			Kind:     remediate.KindPullRequest,
			Summary:  fmt.Sprintf("Pull request already open: %s", existing.URL),
			URL:      existing.URL,
			PRNumber: existing.Number,
			Skipped:  true,
		}, nil
	}

	dir, err := os.MkdirTemp(e.WorkDir, "minder-remediator-")
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot create temporary directory: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(dir)
	}()

	repo, err := e.clone(ctx, pr, dir)
	if err != nil {
		return remediate.Result{}, err
	}

	wt, err := repo.Worktree()
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot get worktree: %w", err)
	}
	if err := wt.Checkout(&git.CheckoutOptions{
		Branch: plumbing.NewBranchReferenceName(pr.HeadBranch),
		Create: true,
	}); err != nil {
		return remediate.Result{}, fmt.Errorf("cannot create branch %q: %w", pr.HeadBranch, err)
	}

	changed, err := e.applyChanges(wt, dir, pr)
	if err != nil {
		return remediate.Result{}, err
	}
	if !changed {
		return remediate.Result{
			Kind:    remediate.KindPullRequest,
			Summary: "No changes needed; the target files already match the plan",
			Skipped: true,
		}, nil
	}

	commit, err := wt.Commit(pr.Title, &git.CommitOptions{
		Author: &object.Signature{
			Name:  e.authorName(),
			Email: e.authorEmail(),
			When:  time.Now(),
		},
	})
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot commit changes: %w", err)
	}

	if err := e.push(ctx, repo, pr); err != nil {
		return remediate.Result{}, err
	}

	created, err := e.Forge.CreatePullRequest(ctx, CreatePullRequestInput{
		Owner: pr.Owner,
		Repo:  pr.Repo,
		Title: pr.Title,
		Body:  pr.Body,
		Head:  pr.HeadBranch,
		Base:  pr.BaseBranch,
	})
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot create pull request: %w", err)
	}

	return remediate.Result{
		Kind:     remediate.KindPullRequest,
		Summary:  fmt.Sprintf("Opened pull request %s", created.URL),
		Details:  fmt.Sprintf("commit %s on %s", commit.String()[:12], pr.HeadBranch),
		URL:      created.URL,
		PRNumber: created.Number,
	}, nil
}

func (e *Executor) clone(ctx context.Context, pr *remediate.PRAction, dir string) (*git.Repository, error) {
	if pr.CloneURL == "" {
		return nil, fmt.Errorf("clone URL is empty")
	}
	opts := &git.CloneOptions{
		URL:           pr.CloneURL,
		ReferenceName: plumbing.NewBranchReferenceName(pr.BaseBranch),
		SingleBranch:  true,
		Depth:         1,
	}
	if isHTTPURL(pr.CloneURL) {
		opts.Auth = e.auth()
	}
	repo, err := git.PlainCloneContext(ctx, dir, false, opts)
	if err != nil {
		return nil, fmt.Errorf("cannot clone %s: %w", pr.CloneURL, err)
	}
	return repo, nil
}

func (e *Executor) push(ctx context.Context, repo *git.Repository, pr *remediate.PRAction) error {
	refspec := gitconfig.RefSpec(fmt.Sprintf(
		"refs/heads/%s:refs/heads/%s", pr.HeadBranch, pr.HeadBranch,
	))
	opts := &git.PushOptions{
		RemoteName: "origin",
		RefSpecs:   []gitconfig.RefSpec{refspec},
	}
	if isHTTPURL(pr.CloneURL) {
		opts.Auth = e.auth()
	}
	err := repo.PushContext(ctx, opts)
	if err == nil || errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil
	}
	return fmt.Errorf("cannot push branch %q (delete the stale branch and retry): %w", pr.HeadBranch, err)
}

func (e *Executor) applyChanges(
	wt *git.Worktree,
	dir string,
	pr *remediate.PRAction,
) (bool, error) {
	changes := append([]remediate.FileChange(nil), pr.Changes...)
	if len(pr.DeletePatterns) > 0 {
		// Re-validate even though the renderer checked: the plan may have been
		// edited or produced by an older version.
		for _, pattern := range pr.DeletePatterns {
			if err := safeGlobPattern(pattern); err != nil {
				return false, err
			}
		}
		expanded, err := expandDeletePatterns(dir, pr.DeletePatterns)
		if err != nil {
			return false, err
		}
		changes = append(changes, expanded...)
	}

	seen := make(map[string]struct{}, len(changes))
	changed := false
	for _, change := range changes {
		if _, ok := seen[change.Path]; ok {
			return false, fmt.Errorf("plan changes %q more than once", change.Path)
		}
		seen[change.Path] = struct{}{}

		applied, err := applyChange(wt, dir, change)
		if err != nil {
			return false, err
		}
		changed = changed || applied
	}
	return changed, nil
}

func applyChange(wt *git.Worktree, dir string, change remediate.FileChange) (bool, error) {
	cleanPath, err := safeRepoPath(change.Path)
	if err != nil {
		return false, err
	}
	if err := checkSymlinkParents(dir, cleanPath, change.Delete); err != nil {
		return false, err
	}
	fullPath := filepath.Join(dir, filepath.FromSlash(cleanPath))
	rel, err := filepath.Rel(dir, fullPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, fmt.Errorf("path %q escapes the repository", change.Path)
	}

	if change.Delete {
		info, err := os.Lstat(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				return false, nil
			}
			return false, fmt.Errorf("cannot stat %s: %w", cleanPath, err)
		}
		if info.IsDir() {
			return false, fmt.Errorf("refusing to delete directory %q; minder.delete only removes files", cleanPath)
		}
		if _, err := wt.Remove(cleanPath); err != nil {
			return false, fmt.Errorf("cannot delete %s: %w", cleanPath, err)
		}
		return true, nil
	}

	existing, readErr := os.ReadFile(fullPath)
	if readErr == nil && string(existing) == change.Content {
		return false, nil
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, fmt.Errorf("cannot read %s: %w", cleanPath, readErr)
	}

	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return false, fmt.Errorf("cannot create parent directory for %s: %w", cleanPath, err)
	}
	osMode, err := modeToOS(change.Mode)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(fullPath, []byte(change.Content), osMode); err != nil {
		return false, fmt.Errorf("cannot write %s: %w", cleanPath, err)
	}
	if _, err := wt.Add(cleanPath); err != nil {
		return false, fmt.Errorf("cannot stage %s: %w", cleanPath, err)
	}
	return true, nil
}

func checkSymlinkParents(root, relPath string, allowFinalLink bool) error {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	current := root
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				// Nothing below a missing component can be a link.
				return nil
			}
			return fmt.Errorf("cannot inspect %s: %w", relPath, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if allowFinalLink && i == len(parts)-1 {
			// Deleting a link removes the link itself, not its target.
			return nil
		}
		return fmt.Errorf("refusing to follow symbolic link at %q", strings.Join(parts[:i+1], "/"))
	}
	return nil
}

func modeToOS(mode string) (os.FileMode, error) {
	if mode == "" {
		return 0o644, nil
	}
	if err := validateMode(mode); err != nil {
		return 0, err
	}
	parsed, err := filemode.New(mode)
	if err != nil {
		return 0, fmt.Errorf("invalid Git mode %q: %w", mode, err)
	}
	osMode, err := parsed.ToOSFileMode()
	if err != nil {
		return 0, fmt.Errorf("cannot convert Git mode %q: %w", mode, err)
	}
	return osMode, nil
}

func (e *Executor) auth() *githttp.BasicAuth {
	if e.Token != "" {
		return &githttp.BasicAuth{
			Username: "x-access-token",
			Password: e.Token,
		}
	}
	if e.GitPassword != "" {
		username := e.GitUsername
		if username == "" {
			username = "git"
		}
		return &githttp.BasicAuth{Username: username, Password: e.GitPassword}
	}
	return nil
}

func (e *Executor) authorName() string {
	if e.AuthorName != "" {
		return e.AuthorName
	}
	return "minder-remediator"
}

func (e *Executor) authorEmail() string {
	if e.AuthorEmail != "" {
		return e.AuthorEmail
	}
	return "minder-remediator@users.noreply.github.com"
}

func isHTTPURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return parsed.Scheme == "http" || parsed.Scheme == "https"
}
