// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package github implements the pull-request forge with the user's GitHub token.
package github

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	gogithub "github.com/google/go-github/v63/github"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
)

// Client is a GitHub pull-request forge.
type Client struct {
	gh *gogithub.Client
}

// New creates a GitHub client. An empty baseURL uses api.github.com.
func New(token, baseURL string) (*Client, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("GitHub token is required")
	}
	httpClient := &http.Client{
		Transport: &tokenTransport{token: token, base: http.DefaultTransport},
	}
	client := gogithub.NewClient(httpClient)
	if baseURL != "" && baseURL != "https://api.github.com" {
		parsed, err := url.Parse(strings.TrimRight(baseURL, "/") + "/")
		if err != nil {
			return nil, fmt.Errorf("invalid GitHub API base URL %q: %w", baseURL, err)
		}
		client.BaseURL = parsed
		client.UploadURL = parsed
	}
	return &Client{gh: client}, nil
}

// FindPullRequest returns the open pull request for a head branch, if any.
func (c *Client) FindPullRequest(
	ctx context.Context,
	owner, repo, head string,
) (*pullrequest.PullRequest, error) {
	prs, _, err := c.gh.PullRequests.List(ctx, owner, repo, &gogithub.PullRequestListOptions{
		State: "open",
		Head:  owner + ":" + head,
	})
	if err != nil {
		return nil, fmt.Errorf("cannot list pull requests: %w", err)
	}
	if len(prs) == 0 {
		return nil, nil
	}
	pr := prs[0]
	return &pullrequest.PullRequest{
		Number: pr.GetNumber(),
		URL:    pr.GetHTMLURL(),
		State:  pr.GetState(),
	}, nil
}

// CreatePullRequest opens a pull request.
func (c *Client) CreatePullRequest(
	ctx context.Context,
	in pullrequest.CreatePullRequestInput,
) (*pullrequest.PullRequest, error) {
	pr, _, err := c.gh.PullRequests.Create(ctx, in.Owner, in.Repo, &gogithub.NewPullRequest{
		Title: gogithub.String(in.Title),
		Body:  gogithub.String(in.Body),
		Head:  gogithub.String(in.Head),
		Base:  gogithub.String(in.Base),
	})
	if err != nil {
		return nil, fmt.Errorf("GitHub API rejected the pull request: %w", err)
	}
	if pr == nil {
		return nil, fmt.Errorf("GitHub API returned an empty pull request")
	}
	return &pullrequest.PullRequest{
		Number: pr.GetNumber(),
		URL:    pr.GetHTMLURL(),
		State:  pr.GetState(),
	}, nil
}

// GetBranchProtection returns the current protection settings for a branch.
// A 404 means the branch is not protected (or does not exist); callers should
// distinguish with a follow-up update if needed.
func (c *Client) GetBranchProtection(
	ctx context.Context,
	owner, repo, branch string,
) (*gogithub.Protection, error) {
	protection, _, err := c.gh.Repositories.GetBranchProtection(ctx, owner, repo, branch)
	if err != nil {
		return nil, err
	}
	return protection, nil
}

// UpdateBranchProtection replaces a branch's protection settings.
func (c *Client) UpdateBranchProtection(
	ctx context.Context,
	owner, repo, branch string,
	request *gogithub.ProtectionRequest,
) error {
	_, _, err := c.gh.Repositories.UpdateBranchProtection(ctx, owner, repo, branch, request)
	return err
}

type tokenTransport struct {
	token string
	base  http.RoundTripper
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+t.token)
	clone.Header.Set("Accept", "application/vnd.github+json")
	clone.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", "minder-remediator")
	}
	return base.RoundTrip(clone)
}
