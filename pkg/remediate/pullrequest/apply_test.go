// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package pullrequest_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
)

func TestExecutorCreatesPullRequest(t *testing.T) {
	t.Parallel()

	bare := initRemote(t)
	forge := &fakeForge{}
	executor := newExecutor(forge)

	action := prAction(bare, "minder_test_add_security.md", []remediate.FileChange{
		{Path: "SECURITY.md", Mode: "100644", Content: "# Security\n"},
	})

	result, err := executor.Apply(context.Background(), action)
	require.NoError(t, err)
	assert.False(t, result.Skipped)
	assert.Equal(t, 1, result.PRNumber)
	assert.Equal(t, "https://example.com/pr/1", result.URL)
	require.Len(t, forge.created, 1)
	assert.Equal(t, "minder_test_add_security.md", forge.created[0].Head)
	assert.Equal(t, "master", forge.created[0].Base)

	content := readFileAtBranch(t, bare, "minder_test_add_security.md", "SECURITY.md")
	assert.Equal(t, "# Security\n", content)
}

func TestExecutorSkipsWhenNothingChanged(t *testing.T) {
	t.Parallel()

	bare := initRemote(t)
	forge := &fakeForge{}
	executor := newExecutor(forge)

	action := prAction(bare, "minder_test_noop", []remediate.FileChange{
		{Path: "README.md", Mode: "100644", Content: "readme"},
	})

	result, err := executor.Apply(context.Background(), action)
	require.NoError(t, err)
	assert.True(t, result.Skipped)
	assert.Empty(t, forge.created)
}

func TestExecutorExistingPullRequest(t *testing.T) {
	t.Parallel()

	forge := &fakeForge{
		existing: &pullrequest.PullRequest{
			Number: 7,
			URL:    "https://example.com/pr/7",
		},
	}
	executor := newExecutor(forge)

	action := prAction("/does/not/exist", "minder_test_existing", []remediate.FileChange{
		{Path: "SECURITY.md", Content: "content"},
	})

	result, err := executor.Apply(context.Background(), action)
	require.NoError(t, err)
	assert.True(t, result.Skipped)
	assert.Equal(t, 7, result.PRNumber)
	assert.Empty(t, forge.created)
}

func TestExecutorDeletesFiles(t *testing.T) {
	t.Parallel()

	bare := initRemoteWithFiles(t, map[string]string{
		"README.md":      "readme",
		"docs/old.md":    "old",
		"docs/keep.md":   "keep",
		"docs/sub/x.txt": "x",
	})
	forge := &fakeForge{}
	executor := newExecutor(forge)

	action := prAction(bare, "minder_test_delete", []remediate.FileChange{
		{Path: "docs/old.md", Delete: true},
	})
	action.PullRequest.DeletePatterns = []string{"docs/sub/*"}

	result, err := executor.Apply(context.Background(), action)
	require.NoError(t, err)
	assert.False(t, result.Skipped)

	tree := treeAtBranch(t, bare, "minder_test_delete")
	_, err = tree.File("docs/old.md")
	require.ErrorIs(t, err, object.ErrFileNotFound)
	_, err = tree.File("docs/sub/x.txt")
	require.ErrorIs(t, err, object.ErrFileNotFound)
	_, err = tree.File("docs/keep.md")
	require.NoError(t, err)
}

func TestExecutorRequiresForge(t *testing.T) {
	t.Parallel()

	executor := newExecutor(nil)
	_, err := executor.Apply(context.Background(), prAction("/tmp/nope", "branch", nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no forge configured")
}

type fakeForge struct {
	existing *pullrequest.PullRequest
	created  []pullrequest.CreatePullRequestInput
}

func (f *fakeForge) FindPullRequest(
	_ context.Context, _, _, _ string,
) (*pullrequest.PullRequest, error) {
	return f.existing, nil
}

func (f *fakeForge) CreatePullRequest(
	_ context.Context, in pullrequest.CreatePullRequestInput,
) (*pullrequest.PullRequest, error) {
	f.created = append(f.created, in)
	return &pullrequest.PullRequest{
		Number: 1,
		URL:    "https://example.com/pr/1",
	}, nil
}

func newExecutor(forge pullrequest.Forge) *pullrequest.Executor {
	return &pullrequest.Executor{
		Forge:       forge,
		AuthorName:  "test",
		AuthorEmail: "test@example.com",
	}
}

func prAction(cloneURL, head string, changes []remediate.FileChange) remediate.Action {
	return remediate.Action{
		Kind:    remediate.KindPullRequest,
		Summary: "test",
		PullRequest: &remediate.PRAction{
			Owner:      "acme",
			Repo:       "demo",
			CloneURL:   cloneURL,
			BaseBranch: "master",
			HeadBranch: head,
			Title:      "Add a security policy",
			Body:       "body",
			Changes:    changes,
		},
	}
}

func initRemote(t *testing.T) string {
	t.Helper()
	return initRemoteWithFiles(t, map[string]string{"README.md": "readme"})
}

func initRemoteWithFiles(t *testing.T, files map[string]string) string {
	t.Helper()

	work := t.TempDir()
	repo, err := git.PlainInit(work, false)
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)

	for name, content := range files {
		full := filepath.Join(work, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
		_, err = wt.Add(name)
		require.NoError(t, err)
	}
	_, err = wt.Commit("init", &git.CommitOptions{
		Author: &object.Signature{
			Name:  "test",
			Email: "test@example.com",
			When:  time.Now(),
		},
	})
	require.NoError(t, err)

	bare := t.TempDir()
	_, err = git.PlainClone(bare, true, &git.CloneOptions{URL: work})
	require.NoError(t, err)
	return bare
}

func treeAtBranch(t *testing.T, bare, branch string) *object.Tree {
	t.Helper()

	repo, err := git.PlainOpen(bare)
	require.NoError(t, err)
	ref, err := repo.Reference(plumbing.NewBranchReferenceName(branch), true)
	require.NoError(t, err)
	commit, err := repo.CommitObject(ref.Hash())
	require.NoError(t, err)
	tree, err := commit.Tree()
	require.NoError(t, err)
	return tree
}

func readFileAtBranch(t *testing.T, bare, branch, path string) string {
	t.Helper()

	tree := treeAtBranch(t, bare, branch)
	file, err := tree.File(path)
	require.NoError(t, err)
	content, err := file.Contents()
	require.NoError(t, err)
	return content
}
