// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

type fakeExecutor struct {
	calls  atomic.Int32
	result remediate.Result
	err    error
}

func (f *fakeExecutor) Type() string { return string(remediate.KindREST) }

func (f *fakeExecutor) Apply(context.Context, remediate.Action) (remediate.Result, error) {
	f.calls.Add(1)
	return f.result, f.err
}

func restPlan() remediate.Plan {
	return remediate.Plan{
		SchemaVersion: remediate.SchemaVersion,
		RuleType:      "secret_scanning",
		Entity:        "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindREST,
			Summary: "PATCH https://api.github.com/repos/acme/demo",
			REST: &remediate.RESTAction{
				Method:  "PATCH",
				URL:     "https://api.github.com/repos/acme/demo",
				Headers: map[string]string{"Accept": "application/json"},
				Body:    `{"enabled":true}`,
			},
		}},
	}
}

func newTestServer(t *testing.T, plan remediate.Plan) (*Server, *fakeExecutor) {
	t.Helper()
	executor := &fakeExecutor{result: remediate.Result{
		Kind:    remediate.KindREST,
		Summary: "PATCH https://api.github.com/repos/acme/demo -> HTTP 200",
	}}
	engine, err := remediate.NewApplier(executor)
	require.NoError(t, err)

	server, err := New(Options{
		Plan:          plan,
		Engine:        engine,
		APIBase:       "https://api.github.com",
		Token:         "session-token",
		TokenProvided: true,
	})
	require.NoError(t, err)
	return server, executor
}

func TestNewRejectsInvalidPlan(t *testing.T) {
	t.Parallel()

	_, err := New(Options{Plan: remediate.Plan{}})
	require.Error(t, err)
}

func TestLoginAndPlan(t *testing.T) {
	t.Parallel()

	server, _ := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	client := &http.Client{Jar: mustJar(t)}
	response, err := client.Get(ts.URL + "/?token=" + server.Token())
	require.NoError(t, err)
	defer closeBody(t, response)
	require.Equal(t, http.StatusOK, response.StatusCode)

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	csrf := csrfFromHTML(t, string(body))
	assert.NotEmpty(t, csrf)
	assert.Contains(t, string(body), "Review the change before it exists.")

	response, err = client.Get(ts.URL + "/api/plan")
	require.NoError(t, err)
	defer closeBody(t, response)
	require.Equal(t, http.StatusOK, response.StatusCode)

	var plan planResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&plan))
	assert.True(t, plan.CanApply)
	assert.True(t, plan.TokenPresent)
	assert.Equal(t, "secret_scanning", plan.Plan.RuleType)
	require.Len(t, plan.Actions, 1)
	require.NotNil(t, plan.Actions[0].REST)
	assert.Equal(t, "PATCH", plan.Actions[0].REST.Method)
}

func TestUnauthorizedWithoutToken(t *testing.T) {
	t.Parallel()

	server, _ := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	response, err := http.Get(ts.URL + "/api/plan")
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)

	response, err = http.Get(ts.URL + "/")
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
}

func TestApplyRequiresCSRFAndConfirm(t *testing.T) {
	t.Parallel()

	server, executor := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	client := &http.Client{Jar: mustJar(t)}
	response, err := client.Get(ts.URL + "/?token=" + server.Token())
	require.NoError(t, err)
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	csrf := csrfFromHTML(t, string(body))

	response, err = client.Post(ts.URL+"/api/apply", "application/json", strings.NewReader(`{"confirm":true}`))
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusForbidden, response.StatusCode)
	assert.Equal(t, int32(0), executor.calls.Load())

	request, err := http.NewRequest(http.MethodPost, ts.URL+"/api/apply", strings.NewReader(`{}`))
	require.NoError(t, err)
	request.Header.Set("X-Minder-CSRF", csrf)
	response, err = client.Do(request)
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusBadRequest, response.StatusCode)
	assert.Equal(t, int32(0), executor.calls.Load())
}

func TestApplyOnce(t *testing.T) {
	t.Parallel()

	server, executor := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	client := &http.Client{Jar: mustJar(t)}
	response, err := client.Get(ts.URL + "/?token=" + server.Token())
	require.NoError(t, err)
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	csrf := csrfFromHTML(t, string(body))

	request, err := http.NewRequest(http.MethodPost, ts.URL+"/api/apply", strings.NewReader(`{"confirm":true}`))
	require.NoError(t, err)
	request.Header.Set("X-Minder-CSRF", csrf)
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	require.NoError(t, err)
	defer closeBody(t, response)
	require.Equal(t, http.StatusOK, response.StatusCode)

	var result applyResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&result))
	assert.True(t, result.OK)
	require.Len(t, result.Results, 1)
	assert.Equal(t, int32(1), executor.calls.Load())

	request, err = http.NewRequest(http.MethodPost, ts.URL+"/api/apply", strings.NewReader(`{"confirm":true}`))
	require.NoError(t, err)
	request.Header.Set("X-Minder-CSRF", csrf)
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusConflict, response.StatusCode)
	assert.Equal(t, int32(1), executor.calls.Load())
}

func TestPullRequestWithoutTokenCannotApply(t *testing.T) {
	t.Parallel()

	executor := &fakeExecutor{}
	engine, err := remediate.NewApplier(executor)
	require.NoError(t, err)
	plan := remediate.Plan{
		SchemaVersion: remediate.SchemaVersion,
		RuleType:      "security_policy",
		Entity:        "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindPullRequest,
			Summary: "Open pull request",
			PullRequest: &remediate.PRAction{
				Owner:      "acme",
				Repo:       "demo",
				BaseBranch: "main",
				HeadBranch: "minder_security_policy",
				Title:      "Add policy",
				Changes:    []remediate.FileChange{{Path: "SECURITY.md", Content: "# Security"}},
			},
		}},
	}
	server, err := New(Options{Plan: plan, Engine: engine})
	require.NoError(t, err)

	view := server.view
	assert.False(t, view.CanApply)
	assert.Contains(t, view.ApplyBlocker, "token is required")
}

func TestBranchProtectionWithoutTokenCannotApply(t *testing.T) {
	t.Parallel()

	executor := &fakeExecutor{}
	engine, err := remediate.NewApplier(executor)
	require.NoError(t, err)
	plan := remediate.Plan{
		SchemaVersion: remediate.SchemaVersion,
		RuleType:      "branch_protection_hardened",
		Entity:        "acme/demo",
		Actions: []remediate.Action{{
			Kind:    remediate.KindBranchProtection,
			Summary: "Update branch protection",
			BranchProtection: &remediate.BranchProtectionAction{
				Owner:  "acme",
				Repo:   "demo",
				Branch: "main",
				Patch:  `{"enforce_admins":true}`,
			},
		}},
	}
	server, err := New(Options{Plan: plan, Engine: engine})
	require.NoError(t, err)

	view := server.view
	assert.False(t, view.CanApply)
	assert.Contains(t, view.ApplyBlocker, "branch protection")
	require.Len(t, view.Actions, 1)
	require.NotNil(t, view.Actions[0].BranchProtection)
	assert.Equal(t, "PUT", view.Actions[0].BranchProtection.Method)
}

func TestSecurityHeadersAndAssets(t *testing.T) {
	t.Parallel()

	server, _ := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	response, err := http.Get(ts.URL + "/assets/app.css")
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Contains(t, response.Header.Get("Content-Security-Policy"), "default-src 'none'")
	assert.Equal(t, "nosniff", response.Header.Get("X-Content-Type-Options"))
}

func TestLoginTokenIsSingleUse(t *testing.T) {
	t.Parallel()

	server, _ := newTestServer(t, restPlan())
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	client := &http.Client{Jar: mustJar(t)}
	response, err := client.Get(ts.URL + "/?token=" + server.Token())
	require.NoError(t, err)
	defer closeBody(t, response)
	require.Equal(t, http.StatusOK, response.StatusCode)

	response, err = http.Get(ts.URL + "/?token=" + server.Token())
	require.NoError(t, err)
	defer closeBody(t, response)
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
}

func TestListenRefusesNonLoopback(t *testing.T) {
	t.Parallel()

	server, _ := newTestServer(t, restPlan())
	_, err := server.Listen("0.0.0.0:0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "loopback")

	_, err = server.Listen(":0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "loopback")

	ln, err := server.Listen("127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, ln.Close())
}

func mustJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return jar
}

func csrfFromHTML(t *testing.T, html string) string {
	t.Helper()
	matches := regexp.MustCompile(`name="minder-csrf" content="([^"]+)"`).FindStringSubmatch(html)
	require.Len(t, matches, 2, fmt.Sprintf("CSRF meta tag not found in %q", html))
	return matches[1]
}

func closeBody(t *testing.T, response *http.Response) {
	t.Helper()
	if err := response.Body.Close(); err != nil {
		t.Errorf("cannot close response body: %v", err)
	}
}
