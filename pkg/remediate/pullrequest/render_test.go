// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package pullrequest_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
)

func TestRendererContent(t *testing.T) {
	t.Parallel()

	renderer, err := pullrequest.NewRenderer(contentConfig())
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), testInput())
	require.NoError(t, err)
	require.NotNil(t, action.PullRequest)
	assert.Equal(t, remediate.KindPullRequest, action.Kind)
	assert.Equal(t, "acme", action.PullRequest.Owner)
	assert.Equal(t, "demo", action.PullRequest.Repo)
	assert.Equal(t, "main", action.PullRequest.BaseBranch)
	assert.Equal(t, "minder_require_security_policy_add_security.md", action.PullRequest.HeadBranch)
	assert.Equal(t, "Add SECURITY.md", action.PullRequest.Title)
	assert.Contains(t, action.PullRequest.Body, "demo needs SECURITY.md")
	assert.Equal(t, "https://github.com/acme/demo.git", action.PullRequest.CloneURL)
	require.Len(t, action.PullRequest.Changes, 1)
	assert.Equal(t, "SECURITY.md", action.PullRequest.Changes[0].Path)
	assert.Equal(t, "100644", action.PullRequest.Changes[0].Mode)
	assert.Equal(t, "# Security for acme\n", action.PullRequest.Changes[0].Content)
}

func TestRendererCopyConfig(t *testing.T) {
	t.Parallel()

	mode := "100755"
	cfg := contentConfig()
	cfg.Contents[0].Mode = &mode
	cfg.Contents = append(cfg.Contents, &minderv1.RuleType_Definition_Remediate_PullRequestRemediation_Content{
		Path:    "docs/second.md",
		Action:  "replace",
		Content: "second",
	})
	renderer, err := pullrequest.NewRenderer(cfg)
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), testInput())
	require.NoError(t, err)
	require.Len(t, action.PullRequest.Changes, 2)
	assert.Equal(t, "100755", action.PullRequest.Changes[0].Mode)
	assert.Equal(t, "100644", action.PullRequest.Changes[1].Mode)
}

func TestRendererRejectsUnsafePaths(t *testing.T) {
	t.Parallel()

	paths := []string{
		"../SECURITY.md",
		"/etc/passwd",
		"docs/../../SECURITY.md",
		`docs\SECURITY.md`,
		"docs/SECURITY.md:stream",
		"",
	}
	for _, path := range paths {
		path := path
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			cfg := contentConfig()
			cfg.Contents[0].Path = path
			renderer, err := pullrequest.NewRenderer(cfg)
			require.NoError(t, err)
			_, err = renderer.Render(context.Background(), testInput())
			require.Error(t, err)
		})
	}
}

func TestRendererRejectsDuplicatePaths(t *testing.T) {
	t.Parallel()

	cfg := contentConfig()
	cfg.Contents = append(cfg.Contents, cfg.Contents[0])
	renderer, err := pullrequest.NewRenderer(cfg)
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), testInput())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate path")
}

func TestRendererRejectsUnsupportedMethod(t *testing.T) {
	t.Parallel()

	cfg := contentConfig()
	cfg.Method = "minder.yq.evaluate"
	renderer, err := pullrequest.NewRenderer(cfg)
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), testInput())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported pull_request method")
}

func TestRendererDeletePatternsPending(t *testing.T) {
	t.Parallel()

	renderer, err := pullrequest.NewRenderer(deleteConfig())
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), testInput())
	require.NoError(t, err)
	require.NotNil(t, action.PullRequest)
	assert.Empty(t, action.PullRequest.Changes)
	assert.Equal(t, []string{"docs/*.md"}, action.PullRequest.DeletePatterns)
	require.Len(t, action.Warnings, 1)
}

func TestRendererDeletePatternsExpanded(t *testing.T) {
	t.Parallel()

	repoDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repoDir, "docs", "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "docs", "a.md"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "docs", "b.md"), []byte("b"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "docs", "sub", "c.md"), []byte("c"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "other.txt"), []byte("x"), 0o644))

	in := testInput()
	in.RepoDir = repoDir
	renderer, err := pullrequest.NewRenderer(deleteConfig())
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), in)
	require.NoError(t, err)
	require.Len(t, action.PullRequest.Changes, 2)
	paths := []string{
		action.PullRequest.Changes[0].Path,
		action.PullRequest.Changes[1].Path,
	}
	assert.ElementsMatch(t, []string{"docs/a.md", "docs/b.md"}, paths)
}

func TestRendererRejectsBadDeletePatterns(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params map[string]any
	}{
		{name: "missing", params: map[string]any{}},
		{name: "empty", params: map[string]any{"patterns": []any{}}},
		{name: "escape", params: map[string]any{"patterns": []any{
			map[string]any{"type": "glob", "pattern": "../*"},
		}}},
		{name: "unsupported type", params: map[string]any{"patterns": []any{
			map[string]any{"type": "exact", "pattern": "docs/a.md"},
		}}},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := deleteConfig()
			params, err := structpb.NewStruct(tt.params)
			require.NoError(t, err)
			cfg.Params = params
			renderer, err := pullrequest.NewRenderer(cfg)
			require.NoError(t, err)
			_, err = renderer.Render(context.Background(), testInput())
			require.Error(t, err)
		})
	}
}

func TestBranchName(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "minder_rule_add_security.md", pullrequest.BranchName("rule", "Add SECURITY.md"))
	assert.Equal(t, "minder_add_security.md", pullrequest.BranchName("", "Add SECURITY.md"))
	assert.Equal(t, "minder_rule_add__security_md", pullrequest.BranchName("rule", "Add: SECURITY.md"))
}

func TestNewRendererValidation(t *testing.T) {
	t.Parallel()

	_, err := pullrequest.NewRenderer(nil)
	require.Error(t, err)

	cfg := contentConfig()
	cfg.Title = ""
	_, err = pullrequest.NewRenderer(cfg)
	require.Error(t, err)

	cfg = contentConfig()
	cfg.Body = ""
	_, err = pullrequest.NewRenderer(cfg)
	require.Error(t, err)
}

func TestRendererRequiresEntityCoordinates(t *testing.T) {
	t.Parallel()

	renderer, err := pullrequest.NewRenderer(contentConfig())
	require.NoError(t, err)

	in := testInput()
	in.Entity.Owner = ""
	_, err = renderer.Render(context.Background(), in)
	require.Error(t, err)
}

func contentConfig() *minderv1.RuleType_Definition_Remediate_PullRequestRemediation {
	mode := "100644"
	return &minderv1.RuleType_Definition_Remediate_PullRequestRemediation{
		Title:  "Add {{ .Params.file }}",
		Body:   "{{ .Entity.Name }} needs {{ .EvalResultOutput.missing }}",
		Method: "minder.content",
		Contents: []*minderv1.RuleType_Definition_Remediate_PullRequestRemediation_Content{
			{
				Path:    "{{ .Params.file }}",
				Action:  "replace",
				Content: "# Security for {{ .Entity.Owner }}\n",
				Mode:    &mode,
			},
		},
	}
}

func deleteConfig() *minderv1.RuleType_Definition_Remediate_PullRequestRemediation {
	params, _ := structpb.NewStruct(map[string]any{
		"patterns": []any{
			map[string]any{"type": "glob", "pattern": "docs/*.md"},
		},
	})
	return &minderv1.RuleType_Definition_Remediate_PullRequestRemediation{
		Title:  "Remove deprecated docs",
		Body:   "Removes old documentation",
		Method: "minder.delete",
		Params: params,
	}
}

func testInput() remediate.Input {
	return remediate.Input{
		RuleTypeName: "require_security_policy",
		RuleName:     "require_security_policy",
		RuleParams:   map[string]any{"file": "SECURITY.md"},
		Entity: &remediate.Entity{
			Owner:         "acme",
			Name:          "demo",
			DefaultBranch: "main",
			CloneURL:      "https://github.com/acme/demo.git",
		},
		EvalResultOutput: map[string]any{"missing": "SECURITY.md"},
	}
}
