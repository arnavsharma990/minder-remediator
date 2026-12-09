// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package templatex_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/templatex"
)

func TestRender(t *testing.T) {
	t.Parallel()

	data := remediate.NewTemplateData(remediate.Input{
		Entity:           &remediate.Entity{Owner: "acme", Name: "demo"},
		RuleDef:          map[string]any{"enabled": true},
		RuleParams:       map[string]any{"file": "SECURITY.md"},
		EvalResultOutput: map[string]any{"count": 3},
	})

	got, err := templatex.Render("test",
		`{{.Entity.Owner}}/{{.Entity.Name}} enabled={{.Profile.enabled}} file={{.Params.file}} count={{.EvalResultOutput.count}}`,
		data, 1024,
	)
	require.NoError(t, err)
	assert.Equal(t, "acme/demo enabled=true file=SECURITY.md count=3", got)
}

func TestRenderMissingKey(t *testing.T) {
	t.Parallel()

	data := map[string]any{
		"Entity": map[string]any{"Owner": "acme"},
	}
	_, err := templatex.Render("test", `{{.Entity.Name}}`, data, 1024)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "map has no entry for key")
}

func TestRenderLimit(t *testing.T) {
	t.Parallel()

	_, err := templatex.Render("test", "0123456789", nil, 5)
	require.ErrorIs(t, err, templatex.ErrExceededSizeLimit)
}

func TestRenderFuncs(t *testing.T) {
	t.Parallel()

	data := remediate.NewTemplateData(remediate.Input{
		RuleDef: map[string]any{"nested": map[string]any{"key": "value"}},
	})
	got, err := templatex.Render("test", `{{ mapGet .Profile "nested" | toJson }}`, data, 1024)
	require.NoError(t, err)
	assert.JSONEq(t, `{"key":"value"}`, got)
}

func TestRenderEmptyTemplate(t *testing.T) {
	t.Parallel()

	_, err := templatex.Render("test", "", nil, 1024)
	require.Error(t, err)
}
