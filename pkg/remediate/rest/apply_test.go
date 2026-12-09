// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package rest_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/rest"
)

type capturedRequest struct {
	method string
	path   string
	auth   string
	body   string
}

func TestExecutorSuccess(t *testing.T) {
	t.Parallel()

	requests := make(chan capturedRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- capturedRequest{
			method: r.Method,
			path:   r.URL.Path,
			auth:   r.Header.Get("Authorization"),
			body:   string(body),
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	executor := rest.NewExecutor(server.Client(), "secret-token")
	result, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindREST,
		REST: &remediate.RESTAction{
			Method: http.MethodPatch,
			URL:    server.URL + "/repos/acme/demo",
			Headers: map[string]string{
				"Content-Type": "application/json",
			},
			Body: `{"enabled":true}`,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, remediate.KindREST, result.Kind)
	assert.Contains(t, result.Summary, "HTTP 200")
	assert.JSONEq(t, `{"ok":true}`, result.Details)

	got := <-requests
	assert.Equal(t, http.MethodPatch, got.method)
	assert.Equal(t, "/repos/acme/demo", got.path)
	assert.Equal(t, "Bearer secret-token", got.auth)
	assert.JSONEq(t, `{"enabled":true}`, got.body)
}

func TestExecutorFailureIncludesResponse(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"bad request"}`))
	}))
	defer server.Close()

	executor := rest.NewExecutor(server.Client(), "")
	_, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindREST,
		REST: &remediate.RESTAction{
			Method: http.MethodPatch,
			URL:    server.URL + "/repos/acme/demo",
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 422")
	assert.Contains(t, err.Error(), "bad request")
}

func TestExecutorRejectsWrongKind(t *testing.T) {
	t.Parallel()

	executor := rest.NewExecutor(nil, "")
	_, err := executor.Apply(context.Background(), remediate.Action{Kind: remediate.KindPullRequest})
	require.Error(t, err)
}
