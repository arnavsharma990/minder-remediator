// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package rest_test

import (
	"context"
	"net/http"
	"testing"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/rest"
)

func TestRenderer(t *testing.T) {
	t.Parallel()

	cfg := &minderv1.RestType{
		Endpoint: "/repos/{{.Entity.Owner}}/{{.Entity.Name}}",
		Method:   "patch",
		Body:     ptr(`{"enabled": {{ .Profile.enabled }}}`),
		Headers:  []string{"X-Test: {{ .Params.value }}"},
	}
	renderer, err := rest.NewRenderer(cfg, "https://api.github.com")
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity:     &remediate.Entity{Owner: "acme", Name: "demo"},
		RuleDef:    map[string]any{"enabled": true},
		RuleParams: map[string]any{"value": "yes"},
	})
	require.NoError(t, err)
	require.NotNil(t, action.REST)
	assert.Equal(t, remediate.KindREST, action.Kind)
	assert.Equal(t, http.MethodPatch, action.REST.Method)
	assert.Equal(t, "https://api.github.com/repos/acme/demo", action.REST.URL)
	assert.JSONEq(t, `{"enabled":true}`, action.REST.Body)
	assert.Equal(t, "yes", action.REST.Headers["X-Test"])
	assert.Equal(t, "application/json", action.REST.Headers["Content-Type"])
	assert.Equal(t, "application/vnd.github+json", action.REST.Headers["Accept"])
}

func TestRendererDefaultsMethod(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "/repos/acme/demo",
	}, "https://api.github.com")
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPatch, action.REST.Method)
}

func TestRendererAbsoluteEndpoint(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "https://example.com/hook",
	}, "https://api.github.com")
	require.NoError(t, err)

	action, err := renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.NoError(t, err)
	assert.Equal(t, "https://example.com/hook", action.REST.URL)
	assert.NotContains(t, action.REST.Headers, "X-GitHub-Api-Version")
}

func TestRendererRejectsInvalidBody(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "/repos/acme/demo",
		Body:     ptr(`{"broken": }`),
	}, "https://api.github.com")
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not valid JSON")
}

func TestRendererRejectsBadHeader(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "/repos/acme/demo",
		Headers:  []string{"MissingColon"},
	}, "https://api.github.com")
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected 'Name: value'")
}

func TestRendererRejectsUnsupportedMethod(t *testing.T) {
	t.Parallel()

	renderer, err := rest.NewRenderer(&minderv1.RestType{
		Endpoint: "/repos/acme/demo",
		Method:   "FETCH",
	}, "https://api.github.com")
	require.NoError(t, err)

	_, err = renderer.Render(context.Background(), remediate.Input{
		Entity: &remediate.Entity{Owner: "acme", Name: "demo"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported HTTP method")
}

func TestNewRendererValidation(t *testing.T) {
	t.Parallel()

	_, err := rest.NewRenderer(nil, "https://api.github.com")
	require.Error(t, err)

	_, err = rest.NewRenderer(&minderv1.RestType{}, "https://api.github.com")
	require.Error(t, err)

	_, err = rest.NewRenderer(&minderv1.RestType{Endpoint: "/x"}, "://bad")
	require.Error(t, err)
}

func ptr(s string) *string {
	return &s
}
