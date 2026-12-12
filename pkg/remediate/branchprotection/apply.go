// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package branchprotection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	jsonpatch "github.com/evanphx/json-patch/v5"
	gogithub "github.com/google/go-github/v63/github"

	forgegithub "github.com/arnavsharma990/minder-remediator/pkg/forge/github"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

// ProtectionClient is the subset of the GitHub API used by the executor.
// Keeping it small makes the merge and apply behavior easy to test.
type ProtectionClient interface {
	GetBranchProtection(ctx context.Context, owner, repo, branch string) (*gogithub.Protection, error)
	UpdateBranchProtection(ctx context.Context, owner, repo, branch string, request *gogithub.ProtectionRequest) error
}

// Executor applies a branch-protection merge patch with the caller's token.
type Executor struct {
	client ProtectionClient
}

// NewExecutor creates an executor backed by the GitHub API.
func NewExecutor(token, baseURL string) (*Executor, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("a GitHub token is required to update branch protection")
	}
	client, err := forgegithub.New(token, baseURL)
	if err != nil {
		return nil, err
	}
	return NewExecutorWithClient(client), nil
}

// NewExecutorWithClient creates an executor with a custom client.
func NewExecutorWithClient(client ProtectionClient) *Executor {
	return &Executor{client: client}
}

// Type implements remediate.Executor.
func (*Executor) Type() string {
	return Type
}

// Apply implements remediate.Executor.
func (e *Executor) Apply(ctx context.Context, action remediate.Action) (remediate.Result, error) {
	if action.Kind != remediate.KindBranchProtection || action.BranchProtection == nil {
		return remediate.Result{}, fmt.Errorf("expected a gh_branch_protection action")
	}
	if e.client == nil {
		return remediate.Result{}, fmt.Errorf("no GitHub client configured")
	}
	target := action.BranchProtection

	current, err := e.client.GetBranchProtection(ctx, target.Owner, target.Repo, target.Branch)
	if err != nil {
		if !isNotFound(err) {
			return remediate.Result{}, fmt.Errorf("cannot read branch protection: %w", err)
		}
		// The branch is not protected yet. Minder starts from an empty
		// protection object, which lets the patch create the first policy.
		current = &gogithub.Protection{}
	}

	request, err := mergeProtection(current, target.Patch)
	if err != nil {
		return remediate.Result{}, err
	}
	if err := e.client.UpdateBranchProtection(ctx, target.Owner, target.Repo, target.Branch, request); err != nil {
		return remediate.Result{}, fmt.Errorf("cannot update branch protection: %w", err)
	}

	return remediate.Result{
		Kind:    remediate.KindBranchProtection,
		Summary: fmt.Sprintf("Updated branch protection for %s/%s@%s", target.Owner, target.Repo, target.Branch),
		Details: "Applied the rendered merge patch to the branch's current protection settings.",
	}, nil
}

func mergeProtection(current *gogithub.Protection, patch string) (*gogithub.ProtectionRequest, error) {
	request := protectionToRequest(current)
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("cannot encode current branch protection: %w", err)
	}
	merged, err := jsonpatch.MergePatch(encoded, []byte(patch))
	if err != nil {
		return nil, fmt.Errorf("cannot merge branch protection patch: %w", err)
	}
	var result gogithub.ProtectionRequest
	if err := json.Unmarshal(merged, &result); err != nil {
		return nil, fmt.Errorf("merged branch protection is not a valid request: %w", err)
	}
	return &result, nil
}

// protectionToRequest converts GitHub's enriched protection response into the
// shape accepted by the update endpoint. This mirrors Minder's implementation.
func protectionToRequest(res *gogithub.Protection) *gogithub.ProtectionRequest {
	if res == nil {
		res = &gogithub.Protection{}
	}
	req := &gogithub.ProtectionRequest{
		Restrictions:               branchRestrictionResponseToRequest(res.Restrictions),
		RequiredPullRequestReviews: pullRequestReviewsResponseToRequest(res.RequiredPullRequestReviews),
		RequiredStatusChecks:       res.RequiredStatusChecks,
	}
	if req.RequiredStatusChecks != nil && req.RequiredStatusChecks.Checks != nil {
		// GitHub rejects requests that set both the deprecated Contexts field
		// and Checks, but the GET response includes both.
		req.RequiredStatusChecks.Contexts = nil
	}
	if res.EnforceAdmins != nil {
		req.EnforceAdmins = res.EnforceAdmins.Enabled
	}
	if res.AllowForkSyncing != nil {
		req.AllowForkSyncing = res.AllowForkSyncing.Enabled
	}
	if res.LockBranch != nil {
		req.LockBranch = res.LockBranch.Enabled
	}
	if res.BlockCreations != nil {
		req.BlockCreations = res.BlockCreations.Enabled
	}
	if res.RequiredConversationResolution != nil {
		req.RequiredConversationResolution = gogithub.Bool(res.RequiredConversationResolution.Enabled)
	}
	if res.AllowDeletions != nil {
		req.AllowDeletions = gogithub.Bool(res.AllowDeletions.Enabled)
	}
	if res.AllowForcePushes != nil {
		req.AllowForcePushes = gogithub.Bool(res.AllowForcePushes.Enabled)
	}
	if res.RequireLinearHistory != nil {
		req.RequireLinearHistory = gogithub.Bool(res.RequireLinearHistory.Enabled)
	}
	return req
}

func branchRestrictionResponseToRequest(res *gogithub.BranchRestrictions) *gogithub.BranchRestrictionsRequest {
	if res == nil {
		return nil
	}
	return &gogithub.BranchRestrictionsRequest{
		Users: userSliceToStringSlice(res.Users),
		Teams: sluggerSliceToStringSlice(res.Teams),
		Apps:  sluggerSliceToStringSlice(res.Apps),
	}
}

func pullRequestReviewsResponseToRequest(res *gogithub.PullRequestReviewsEnforcement) *gogithub.PullRequestReviewsEnforcementRequest {
	if res == nil {
		return nil
	}
	req := &gogithub.PullRequestReviewsEnforcementRequest{
		DismissStaleReviews:          res.DismissStaleReviews,
		RequireCodeOwnerReviews:      res.RequireCodeOwnerReviews,
		RequiredApprovingReviewCount: res.RequiredApprovingReviewCount,
		RequireLastPushApproval:      gogithub.Bool(res.RequireLastPushApproval),
	}
	if res.BypassPullRequestAllowances != nil {
		req.BypassPullRequestAllowancesRequest = &gogithub.BypassPullRequestAllowancesRequest{
			Users: userSliceToStringSlice(res.BypassPullRequestAllowances.Users),
			Teams: sluggerSliceToStringSlice(res.BypassPullRequestAllowances.Teams),
			Apps:  sluggerSliceToStringSlice(res.BypassPullRequestAllowances.Apps),
		}
	}
	if res.DismissalRestrictions != nil {
		users := userSliceToStringSlice(res.DismissalRestrictions.Users)
		teams := sluggerSliceToStringSlice(res.DismissalRestrictions.Teams)
		apps := sluggerSliceToStringSlice(res.DismissalRestrictions.Apps)
		req.DismissalRestrictionsRequest = &gogithub.DismissalRestrictionsRequest{
			Users: &users,
			Teams: &teams,
			Apps:  &apps,
		}
	}
	return req
}

func userSliceToStringSlice(users []*gogithub.User) []string {
	out := make([]string, 0, len(users))
	for _, user := range users {
		out = append(out, user.GetLogin())
	}
	return out
}

type slugger interface {
	GetSlug() string
}

func sluggerSliceToStringSlice[S slugger](items []S) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.GetSlug())
	}
	return out
}

func isNotFound(err error) bool {
	var response *gogithub.ErrorResponse
	return errors.As(err, &response) && response.Response != nil &&
		response.Response.StatusCode == http.StatusNotFound
}
