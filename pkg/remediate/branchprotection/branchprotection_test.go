// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package branchprotection_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	gogithub "github.com/google/go-github/v63/github"
	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/branchprotection"
)

func TestRenderMergesBranchAndParams(t *testing.T) {
	t.Parallel()

	renderer, err := branchprotection.NewRenderer(
		&minderv1.RuleType_Definition_Remediate_GhBranchProtectionType{
			Patch: `{
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": {{ .Params.required_approvals }}
  }
}`,
		},
	)
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{
			Owner:         "acme",
			Name:          "demo",
			DefaultBranch: "main",
		},
		RuleParams: map[string]any{"required_approvals": float64(2)},
	})
	require.NoError(t, err)
	assert.Equal(t, remediate.KindBranchProtection, action.Kind)
	require.NotNil(t, action.BranchProtection)
	assert.Equal(t, "acme", action.BranchProtection.Owner)
	assert.Equal(t, "demo", action.BranchProtection.Repo)
	assert.Equal(t, "main", action.BranchProtection.Branch)
	assert.Contains(t, action.BranchProtection.Patch, `"required_approving_review_count": 2`)
}

func TestRenderUsesConfiguredBranch(t *testing.T) {
	t.Parallel()

	renderer, err := branchprotection.NewRenderer(
		&minderv1.RuleType_Definition_Remediate_GhBranchProtectionType{Patch: `{"enforce_admins":true}`},
	)
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity:     &remediate.Entity{Owner: "acme", Name: "demo", DefaultBranch: "main"},
		RuleParams: map[string]any{"branch": "release"},
	})
	require.NoError(t, err)
	assert.Equal(t, "release", action.BranchProtection.Branch)
}

func TestRenderWithoutBranchIsNoop(t *testing.T) {
	t.Parallel()

	renderer, err := branchprotection.NewRenderer(
		&minderv1.RuleType_Definition_Remediate_GhBranchProtectionType{Patch: `{"enforce_admins":true}`},
	)
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.NoError(t, err)
	assert.Equal(t, remediate.KindNoop, action.Kind)
}

func TestRenderRejectsInvalidPatch(t *testing.T) {
	t.Parallel()

	renderer, err := branchprotection.NewRenderer(
		&minderv1.RuleType_Definition_Remediate_GhBranchProtectionType{Patch: `{`},
	)
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo", DefaultBranch: "main"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not valid JSON")
}

type fakeProtectionClient struct {
	current    *gogithub.Protection
	updated    *gogithub.ProtectionRequest
	getErr     error
	updateErr  error
	updateCall int
}

func (f *fakeProtectionClient) GetBranchProtection(
	context.Context, string, string, string,
) (*gogithub.Protection, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.current, nil
}

func (f *fakeProtectionClient) UpdateBranchProtection(
	_ context.Context, _, _, _ string, request *gogithub.ProtectionRequest,
) error {
	f.updateCall++
	f.updated = request
	return f.updateErr
}

func TestApplyMergesCurrentProtection(t *testing.T) {
	t.Parallel()

	client := &fakeProtectionClient{
		current: &gogithub.Protection{
			EnforceAdmins: &gogithub.AdminEnforcement{Enabled: true},
			RequireLinearHistory: &gogithub.RequireLinearHistory{
				Enabled: true,
			},
		},
	}
	executor := branchprotection.NewExecutorWithClient(client)

	result, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindBranchProtection,
		BranchProtection: &remediate.BranchProtectionAction{
			Owner:  "acme",
			Repo:   "demo",
			Branch: "main",
			Patch:  `{"enforce_admins":false,"allow_force_pushes":false}`,
		},
	})
	require.NoError(t, err)
	assert.Contains(t, result.Summary, "acme/demo@main")
	assert.Equal(t, 1, client.updateCall)
	require.NotNil(t, client.updated)
	assert.False(t, client.updated.EnforceAdmins)
	assert.True(t, client.updated.GetRequireLinearHistory())
	require.NotNil(t, client.updated.AllowForcePushes)
	assert.False(t, *client.updated.AllowForcePushes)
}

func TestApplyCreatesProtectionWhenUnprotected(t *testing.T) {
	t.Parallel()

	client := &fakeProtectionClient{
		getErr: &gogithub.ErrorResponse{Response: &http.Response{StatusCode: http.StatusNotFound}},
	}
	executor := branchprotection.NewExecutorWithClient(client)

	_, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindBranchProtection,
		BranchProtection: &remediate.BranchProtectionAction{
			Owner: "acme", Repo: "demo", Branch: "main",
			Patch: `{"enforce_admins":true}`,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, client.updateCall)
	assert.True(t, client.updated.EnforceAdmins)
}

func TestApplyReturnsUpdateError(t *testing.T) {
	t.Parallel()

	client := &fakeProtectionClient{
		current:   &gogithub.Protection{},
		updateErr: errors.New("forbidden"),
	}
	executor := branchprotection.NewExecutorWithClient(client)

	_, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindBranchProtection,
		BranchProtection: &remediate.BranchProtectionAction{
			Owner: "acme", Repo: "demo", Branch: "main", Patch: `{"enforce_admins":true}`,
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "forbidden")
}

func TestActionRejectsInvalidCoordinates(t *testing.T) {
	t.Parallel()

	action := remediate.Action{
		Kind: remediate.KindBranchProtection,
		BranchProtection: &remediate.BranchProtectionAction{
			Owner: "acme/demo", Repo: "repo", Branch: "main", Patch: `{}`,
		},
	}
	require.Error(t, action.Validate())
}
