// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"context"
	"testing"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/internal/engine"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/rest"
)

func TestBuildREST(t *testing.T) {
	t.Parallel()

	rt := &minderv1.RuleType{
		Name: "secret_scanning",
		Def: &minderv1.RuleType_Definition{
			InEntity: "repository",
			Remediate: &minderv1.RuleType_Definition_Remediate{
				Type: rest.Type,
				Rest: &minderv1.RestType{
					Endpoint: "/repos/{{ .Entity.Owner }}/{{ .Entity.Name }}",
					Body:     strPtr(`{"enabled":true}`),
				},
			},
		},
	}

	eng, err := engine.Build(rt, engine.Options{APIBaseURL: "https://api.github.com"})
	require.NoError(t, err)
	assert.Equal(t, rest.Type, eng.Type())
}

func TestBuildPullRequestWithoutToken(t *testing.T) {
	t.Parallel()

	rt := &minderv1.RuleType{
		Name: "security_policy",
		Def: &minderv1.RuleType_Definition{
			InEntity: "repository",
			Remediate: &minderv1.RuleType_Definition_Remediate{
				Type: pullrequest.Type,
				PullRequest: &minderv1.RuleType_Definition_Remediate_PullRequestRemediation{
					Title:  "Add SECURITY.md",
					Body:   "body",
					Method: pullrequest.MethodContent,
					Contents: []*minderv1.RuleType_Definition_Remediate_PullRequestRemediation_Content{
						{Path: "SECURITY.md", Content: "# Security"},
					},
				},
			},
		},
	}

	eng, err := engine.Build(rt, engine.Options{})
	require.NoError(t, err)
	assert.Equal(t, pullrequest.Type, eng.Type())
}

func TestBuildPullRequestWithForge(t *testing.T) {
	t.Parallel()

	rt := &minderv1.RuleType{
		Name: "security_policy",
		Def: &minderv1.RuleType_Definition{
			Remediate: &minderv1.RuleType_Definition_Remediate{
				Type: pullrequest.Type,
				PullRequest: &minderv1.RuleType_Definition_Remediate_PullRequestRemediation{
					Title:  "Add SECURITY.md",
					Body:   "body",
					Method: pullrequest.MethodContent,
					Contents: []*minderv1.RuleType_Definition_Remediate_PullRequestRemediation_Content{
						{Path: "SECURITY.md", Content: "# Security"},
					},
				},
			},
		},
	}

	eng, err := engine.Build(rt, engine.Options{Forge: fakeForge{}})
	require.NoError(t, err)
	assert.Equal(t, pullrequest.Type, eng.Type())
}

func TestBuildBranchProtection(t *testing.T) {
	t.Parallel()

	rt := &minderv1.RuleType{
		Name: "branch_protection_hardened",
		Def: &minderv1.RuleType_Definition{
			InEntity: "repository",
			Remediate: &minderv1.RuleType_Definition_Remediate{
				Type: "gh_branch_protection",
				GhBranchProtection: &minderv1.RuleType_Definition_Remediate_GhBranchProtectionType{
					Patch: `{"enforce_admins":true}`,
				},
			},
		},
	}

	eng, err := engine.Build(rt, engine.Options{})
	require.NoError(t, err)
	assert.Equal(t, "gh_branch_protection", eng.Type())
}

func TestBuildErrors(t *testing.T) {
	t.Parallel()

	_, err := engine.Build(nil, engine.Options{})
	require.Error(t, err)

	_, err = engine.Build(&minderv1.RuleType{Name: "no-remediation", Def: &minderv1.RuleType_Definition{}}, engine.Options{})
	require.ErrorIs(t, err, engine.ErrNoRemediation)

	_, err = engine.Build(&minderv1.RuleType{
		Def: &minderv1.RuleType_Definition{
			Remediate: &minderv1.RuleType_Definition_Remediate{Type: "issue"},
		},
	}, engine.Options{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
}

type fakeForge struct{}

func (fakeForge) FindPullRequest(
	ctx context.Context, owner, repo, head string,
) (*pullrequest.PullRequest, error) {
	return nil, nil
}

func (fakeForge) CreatePullRequest(
	ctx context.Context, in pullrequest.CreatePullRequestInput,
) (*pullrequest.PullRequest, error) {
	return &pullrequest.PullRequest{Number: 1}, nil
}

func strPtr(s string) *string {
	return &s
}
