// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/forge/github"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
)

func TestFindPullRequest(t *testing.T) {
	t.Parallel()

	var gotAuth, gotPath, gotHead string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotHead = r.URL.Query().Get("head")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"number":7,"html_url":"https://example.com/pr/7","state":"open"}]`))
	}))
	defer server.Close()

	client, err := github.New("secret", server.URL)
	require.NoError(t, err)

	pr, err := client.FindPullRequest(context.Background(), "acme", "demo", "minder_rule_fix")
	require.NoError(t, err)
	require.NotNil(t, pr)
	assert.Equal(t, 7, pr.Number)
	assert.Equal(t, "https://example.com/pr/7", pr.URL)
	assert.Equal(t, "open", pr.State)

	assert.Equal(t, "Bearer secret", gotAuth)
	assert.Equal(t, "/repos/acme/demo/pulls", gotPath)
	assert.Equal(t, "acme:minder_rule_fix", gotHead)
}

func TestFindPullRequestNone(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	client, err := github.New("secret", server.URL)
	require.NoError(t, err)

	pr, err := client.FindPullRequest(context.Background(), "acme", "demo", "branch")
	require.NoError(t, err)
	assert.Nil(t, pr)
}

func TestCreatePullRequest(t *testing.T) {
	t.Parallel()

	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/repos/acme/demo/pulls", r.URL.Path)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		_, _ = w.Write([]byte(`{"number":9,"html_url":"https://example.com/pr/9","state":"open"}`))
	}))
	defer server.Close()

	client, err := github.New("secret", server.URL)
	require.NoError(t, err)

	pr, err := client.CreatePullRequest(context.Background(), pullrequest.CreatePullRequestInput{
		Owner: "acme",
		Repo:  "demo",
		Title: "Add SECURITY.md",
		Body:  "body",
		Head:  "minder_rule_add",
		Base:  "main",
	})
	require.NoError(t, err)
	assert.Equal(t, 9, pr.Number)
	assert.Equal(t, "Add SECURITY.md", body["title"])
	assert.Equal(t, "minder_rule_add", body["head"])
	assert.Equal(t, "main", body["base"])
}

func TestCreatePullRequestError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"Validation Failed"}`))
	}))
	defer server.Close()

	client, err := github.New("secret", server.URL)
	require.NoError(t, err)

	_, err = client.CreatePullRequest(context.Background(), pullrequest.CreatePullRequestInput{
		Owner: "acme", Repo: "demo", Title: "t", Body: "b", Head: "h", Base: "main",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Validation Failed")
}

func TestNewRequiresToken(t *testing.T) {
	t.Parallel()

	_, err := github.New("", "")
	require.Error(t, err)
}
