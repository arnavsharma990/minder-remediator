// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package input_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/internal/input"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

func TestPlanRoundTrip(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "plan.json")
	plan := remediate.Plan{
		SchemaVersion: remediate.SchemaVersion,
		GeneratedAt:   time.Now().UTC().Truncate(time.Second),
		RuleType:      "secret_scanning",
		Entity:        "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindREST,
			Summary: "PATCH https://api.github.com/repos/acme/demo",
			REST: &remediate.RESTAction{
				Method: "PATCH",
				URL:    "https://api.github.com/repos/acme/demo",
				Body:   `{"enabled":true}`,
			},
		}},
	}
	require.NoError(t, input.SavePlan(path, plan))

	loaded, err := input.LoadPlan(path)
	require.NoError(t, err)
	assert.Equal(t, plan.RuleType, loaded.RuleType)
	require.Len(t, loaded.Actions, 1)
	assert.Equal(t, plan.Actions[0].REST.URL, loaded.Actions[0].REST.URL)
}

func TestLoadPlanRejectsTraversal(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
	  "actions": [{
	    "kind": "pull_request",
	    "summary": "bad",
	    "pull_request": {
	      "owner": "acme", "repo": "demo",
	      "base_branch": "main", "head_branch": "minder_bad",
	      "title": "Bad",
	      "changes": [{"path": "../etc/passwd", "content": "x"}]
	    }
	  }]
	}`), 0o600))

	_, err := input.LoadPlan(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a clean repository-relative path")
}

func TestLoadPlanRejectsInvalidJSON(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	_, err := input.LoadPlan(path)
	require.Error(t, err)
}
