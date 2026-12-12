// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package rest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/rest"
)

func TestRendererEmptyMethodIsNoop(t *testing.T) {
	t.Parallel()

	cfg := &minderv1.RestType{
		Endpoint: "/repos/acme/demo",
		Method:   `{{ with index .EvalResultOutput "method" }}{{ . }}{{ end }}`,
	}
	renderer, err := rest.NewRenderer(cfg, "https://api.github.com")
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity:           &remediate.Entity{Owner: "acme", Name: "demo"},
		EvalResultOutput: map[string]any{},
	})
	require.NoError(t, err)
	assert.Equal(t, remediate.KindNoop, action.Kind)
	assert.Contains(t, action.Summary, "rendered empty")
}

func TestRendererWarnsOnExternalHost(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "https://example.com/hook",
	}, "https://api.github.com")
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.NoError(t, err)
	require.Len(t, action.Warnings, 1)
	assert.Contains(t, action.Warnings[0], "example.com")
}

func TestExecutorBlocksExternalHostUnlessAllowed(t *testing.T) {
	t.Parallel()

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	action := remediate.Action{
		Kind: remediate.KindREST,
		REST: &remediate.RESTAction{Method: http.MethodPatch, URL: server.URL + "/hook"},
	}

	blocked := rest.NewExecutorWithPolicy(nil, "token", "https://api.github.com", false)
	_, err := blocked.Apply(context.Background(), action)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to send credentials")
	assert.False(t, called)

	allowed := rest.NewExecutorWithPolicy(nil, "token", "https://api.github.com", true)
	result, err := allowed.Apply(context.Background(), action)
	require.NoError(t, err)
	assert.Contains(t, result.Summary, "HTTP 200")
	assert.True(t, called)
}

func TestExecutorPrettyPrintsJSON(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"count":2}`))
	}))
	defer server.Close()

	executor := rest.NewExecutorWithPolicy(nil, "token", server.URL, false)
	result, err := executor.Apply(context.Background(), remediate.Action{
		Kind: remediate.KindREST,
		REST: &remediate.RESTAction{Method: http.MethodGet, URL: server.URL + "/x"},
	})
	require.NoError(t, err)
	assert.Contains(t, result.Details, "\n  \"ok\": true")
}
