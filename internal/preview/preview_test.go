// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package preview_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/internal/preview"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

func TestBuildREST(t *testing.T) {
	t.Parallel()

	view := preview.Build(remediate.Plan{
		RuleType: "secret_scanning",
		Entity:   "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindREST,
			Summary: "PATCH https://api.github.com/repos/acme/demo",
			REST: &remediate.RESTAction{
				Method: "PATCH",
				URL:    "https://api.github.com/repos/acme/demo",
				Headers: map[string]string{
					"Authorization": "Bearer secret",
					"Accept":        "application/json",
				},
				Body: `{"enabled":true}`,
			},
		}},
	}, "")

	require.Len(t, view.Actions, 1)
	rest := view.Actions[0].REST
	require.NotNil(t, rest)
	assert.Equal(t, "api.github.com", rest.Host)
	assert.Equal(t, "<redacted>", rest.Headers["Authorization"])
	assert.Contains(t, rest.Curl, "curl -sS -X PATCH")
	assert.Contains(t, rest.Curl, "$GITHUB_TOKEN")
	assert.Contains(t, rest.Curl, "--data-raw")
	assert.NotContains(t, rest.Curl, "Bearer secret")
	assert.True(t, view.CanApply)
}

func TestBuildPRDiff(t *testing.T) {
	t.Parallel()

	repoDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repoDir, "docs"), 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(repoDir, "SECURITY.md"),
		[]byte("# Old policy\n\nReport issues somewhere.\n"),
		0o644,
	))

	view := preview.Build(remediate.Plan{
		RuleType:      "security_policy",
		Entity:        "acme/demo",
		GeneratedAt:   time.Now(),
		SchemaVersion: remediate.SchemaVersion,
		Actions: []remediate.Action{{
			Kind:    remediate.KindPullRequest,
			Summary: "Open pull request",
			PullRequest: &remediate.PRAction{
				Owner:      "acme",
				Repo:       "demo",
				BaseBranch: "main",
				HeadBranch: "minder_security_policy_add_security",
				Title:      "Add a security policy",
				Body:       "body",
				Changes: []remediate.FileChange{{
					Path:    "SECURITY.md",
					Mode:    "100644",
					Content: "# New policy\n\nReport issues to security@example.com.\n",
				}},
			},
		}},
	}, repoDir)

	require.Len(t, view.Actions, 1)
	pr := view.Actions[0].PullRequest
	require.NotNil(t, pr)
	require.Len(t, pr.Files, 1)
	file := pr.Files[0]
	assert.Equal(t, "modified", file.Status)
	assert.Positive(t, file.Additions)
	assert.Positive(t, file.Deletions)
	assert.Equal(t, filepath.Join(repoDir, "SECURITY.md"), file.SourcePath)
	assert.NotEmpty(t, file.Lines)
	assert.True(t, containsLine(file.Lines, "add", "Report issues to security@example.com."))
	assert.True(t, containsLine(file.Lines, "del", "Report issues somewhere."))
}

func TestBuildDeleteWithoutCheckout(t *testing.T) {
	t.Parallel()

	view := preview.Build(remediate.Plan{
		Actions: []remediate.Action{{
			Kind: remediate.KindPullRequest,
			PullRequest: &remediate.PRAction{
				Owner:          "acme",
				Repo:           "demo",
				BaseBranch:     "main",
				HeadBranch:     "minder_delete",
				Title:          "Delete docs",
				Changes:        []remediate.FileChange{{Path: "docs/old.md", Delete: true}},
				DeletePatterns: []string{"docs/*.md"},
			},
		}},
	}, "")

	pr := view.Actions[0].PullRequest
	require.NotNil(t, pr)
	require.Len(t, pr.Files, 1)
	assert.Equal(t, "deleted", pr.Files[0].Status)
	assert.Contains(t, pr.Files[0].Note, "not available locally")
}

func TestAnnotateBaseHost(t *testing.T) {
	t.Parallel()

	view := preview.Build(remediate.Plan{
		Actions: []remediate.Action{{
			Kind: remediate.KindREST,
			REST: &remediate.RESTAction{Method: "PATCH", URL: "https://example.com/hook"},
		}},
	}, "").AnnotateBaseHost("https://api.github.com")

	rest := view.Actions[0].REST
	require.NotNil(t, rest)
	assert.True(t, rest.ExternalHost)
	assert.Equal(t, "api.github.com", rest.APIBaseHost)
}

func TestBuildBranchProtection(t *testing.T) {
	t.Parallel()

	view := preview.Build(remediate.Plan{
		Actions: []remediate.Action{{
			Kind: remediate.KindBranchProtection,
			BranchProtection: &remediate.BranchProtectionAction{
				Owner:  "acme",
				Repo:   "demo",
				Branch: "release/1.0",
				Patch:  `{"enforce_admins":true}`,
			},
		}},
	}, "").AnnotateBaseHost("https://api.github.com")

	require.Len(t, view.Actions, 1)
	protection := view.Actions[0].BranchProtection
	require.NotNil(t, protection)
	assert.Equal(t, "PUT", protection.Method)
	assert.Equal(t, "https://api.github.com/repos/acme/demo/branches/release%2F1.0/protection", protection.URL)
	assert.Contains(t, protection.Patch, "\"enforce_admins\": true")
}

func containsLine(lines []preview.DiffLine, kind, text string) bool {
	for _, line := range lines {
		if line.Type == kind && strings.TrimSpace(line.Text) == text {
			return true
		}
	}
	return false
}
