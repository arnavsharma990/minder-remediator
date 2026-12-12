// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/internal/cli"
	"github.com/arnavsharma990/minder-remediator/internal/input"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

const examplesDir = "../../examples"

func TestPlanCommandText(t *testing.T) {
	t.Parallel()

	out := &bytes.Buffer{}
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{
		"plan",
		"--rule-type", filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"),
		"--profile", filepath.Join(examplesDir, "rest-secret-scanning", "profile.yaml"),
		"--entity", filepath.Join(examplesDir, "rest-secret-scanning", "entity.yaml"),
		"--eval-result", filepath.Join(examplesDir, "rest-secret-scanning", "eval-result.json"),
	})

	require.NoError(t, root.Execute())
	assert.Contains(t, out.String(), "PATCH https://api.github.com/repos/stacklok/demo-repo-go")
	assert.Contains(t, out.String(), "secret_scanning")
}

func TestPlanCommandJSON(t *testing.T) {
	t.Parallel()

	out := &bytes.Buffer{}
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{
		"plan",
		"--rule-type", filepath.Join(examplesDir, "pull-request-security-policy", "rule-type.yaml"),
		"--profile", filepath.Join(examplesDir, "pull-request-security-policy", "profile.yaml"),
		"--entity", filepath.Join(examplesDir, "pull-request-security-policy", "entity.yaml"),
		"--eval-result", filepath.Join(examplesDir, "pull-request-security-policy", "eval-result.json"),
		"--format", "json",
	})

	require.NoError(t, root.Execute())
	var plan remediate.Plan
	require.NoError(t, json.Unmarshal(out.Bytes(), &plan))
	require.Len(t, plan.Actions, 1)
	assert.Equal(t, remediate.KindPullRequest, plan.Actions[0].Kind)
	assert.Equal(t, "SECURITY.md", plan.Actions[0].PullRequest.Changes[0].Path)
}

func TestApplyCommandREST(t *testing.T) {
	t.Parallel()

	type request struct {
		method string
		path   string
		auth   string
		body   string
	}
	requests := make(chan request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- request{
			method: r.Method,
			path:   r.URL.Path,
			auth:   r.Header.Get("Authorization"),
			body:   string(body),
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	out := &bytes.Buffer{}
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{
		"apply",
		"--yes",
		"--api-base", server.URL,
		"--token", "test-token",
		"--rule-type", filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"),
		"--profile", filepath.Join(examplesDir, "rest-secret-scanning", "profile.yaml"),
		"--entity", filepath.Join(examplesDir, "rest-secret-scanning", "entity.yaml"),
		"--eval-result", filepath.Join(examplesDir, "rest-secret-scanning", "eval-result.json"),
	})

	require.NoError(t, root.Execute())
	assert.Contains(t, out.String(), "[ok]")

	got := <-requests
	assert.Equal(t, http.MethodPatch, got.method)
	assert.Equal(t, "/repos/stacklok/demo-repo-go", got.path)
	assert.Equal(t, "Bearer test-token", got.auth)
	assert.JSONEq(t, `{"security_and_analysis":{"secret_scanning":{"status":"enabled"}}}`, got.body)
}

func TestPlanCommandWritesFile(t *testing.T) {
	t.Parallel()

	out := &bytes.Buffer{}
	planPath := filepath.Join(t.TempDir(), "plan.json")
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{
		"plan",
		"--rule-type", filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"),
		"--profile", filepath.Join(examplesDir, "rest-secret-scanning", "profile.yaml"),
		"--entity", filepath.Join(examplesDir, "rest-secret-scanning", "entity.yaml"),
		"--eval-result", filepath.Join(examplesDir, "rest-secret-scanning", "eval-result.json"),
		"--out", planPath,
	})

	require.NoError(t, root.Execute())
	data, err := os.ReadFile(planPath)
	require.NoError(t, err)
	var plan remediate.Plan
	require.NoError(t, json.Unmarshal(data, &plan))
	require.Len(t, plan.Actions, 1)
	assert.Equal(t, remediate.KindREST, plan.Actions[0].Kind)
}

func TestApplyCommandFromPlanFile(t *testing.T) {
	t.Parallel()

	requests := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.URL.Path
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	planPath := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, input.SavePlan(planPath, remediate.Plan{
		SchemaVersion: remediate.SchemaVersion,
		GeneratedAt:   time.Now(),
		RuleType:      "secret_scanning",
		Entity:        "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindREST,
			Summary: "PATCH " + server.URL + "/repos/acme/demo",
			REST: &remediate.RESTAction{
				Method: http.MethodPatch,
				URL:    server.URL + "/repos/acme/demo",
				Body:   `{"enabled":true}`,
			},
		}},
	}))

	out := &bytes.Buffer{}
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{
		"apply", "--yes",
		"--plan", planPath,
		"--api-base", server.URL,
		"--token", "test-token",
	})

	require.NoError(t, root.Execute())
	assert.Contains(t, out.String(), "[ok]")
	assert.Equal(t, "/repos/acme/demo", <-requests)
}

func TestApplyCommandRequiresConfirmation(t *testing.T) {
	t.Parallel()

	out := &bytes.Buffer{}
	root := cli.NewRootCommand()
	root.SetOut(out)
	root.SetErr(out)
	root.SetIn(bytes.NewBufferString("n\n"))
	root.SetArgs([]string{
		"apply",
		"--rule-type", filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"),
		"--profile", filepath.Join(examplesDir, "rest-secret-scanning", "profile.yaml"),
		"--entity", filepath.Join(examplesDir, "rest-secret-scanning", "entity.yaml"),
	})

	require.NoError(t, root.Execute())
	assert.Contains(t, out.String(), "Aborted.")
}
