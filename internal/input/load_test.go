// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package input_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arnavsharma990/minder-remediator/internal/input"
)

const examplesDir = "../../examples"

func TestLoadRuleTypeAndSelectRule(t *testing.T) {
	t.Parallel()

	rt, err := input.LoadRuleType(filepath.Join(examplesDir, "pull-request-security-policy", "rule-type.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "require_security_policy", rt.GetName())
	assert.Equal(t, "repository", rt.GetDef().GetInEntity())
	assert.Equal(t, "pull_request", rt.GetDef().GetRemediate().GetType())

	profile, err := input.LoadProfile(filepath.Join(examplesDir, "pull-request-security-policy", "profile.yaml"))
	require.NoError(t, err)

	rule, err := input.SelectRule(profile, rt, "")
	require.NoError(t, err)
	assert.Equal(t, "require_security_policy", rule.GetName())
	assert.Equal(t, "require_security_policy", rule.GetType())
}

func TestSelectRuleWithoutProfile(t *testing.T) {
	t.Parallel()

	rt, err := input.LoadRuleType(filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"))
	require.NoError(t, err)

	rule, err := input.SelectRule(nil, rt, "")
	require.NoError(t, err)
	assert.Equal(t, "secret_scanning", rule.GetType())
}

func TestSelectRuleErrors(t *testing.T) {
	t.Parallel()

	rt, err := input.LoadRuleType(filepath.Join(examplesDir, "pull-request-security-policy", "rule-type.yaml"))
	require.NoError(t, err)
	profile, err := input.LoadProfile(filepath.Join(examplesDir, "pull-request-security-policy", "profile.yaml"))
	require.NoError(t, err)

	_, err = input.SelectRule(profile, rt, "does-not-exist")
	require.Error(t, err)

	other, err := input.LoadRuleType(filepath.Join(examplesDir, "rest-secret-scanning", "rule-type.yaml"))
	require.NoError(t, err)
	_, err = input.SelectRule(profile, other, "")
	require.Error(t, err)
}

func TestLoadEntitySimple(t *testing.T) {
	t.Parallel()

	entity, err := input.LoadEntity(filepath.Join(examplesDir, "rest-secret-scanning", "entity.yaml"), "repository")
	require.NoError(t, err)
	assert.Equal(t, "stacklok", entity.Owner)
	assert.Equal(t, "demo-repo-go", entity.Name)
	assert.Equal(t, "main", entity.DefaultBranch)
	assert.Equal(t, "repository", entity.Type)
}

func TestLoadEntityMinderProperties(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "entity.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
github/repo_owner: stacklok
github/repo_name: demo-repo-go
github/default_branch: trunk
github/clone_url: https://github.com/stacklok/demo-repo-go.git
is_private: true
`), 0o644))

	entity, err := input.LoadEntity(path, "repository")
	require.NoError(t, err)
	assert.Equal(t, "stacklok", entity.Owner)
	assert.Equal(t, "demo-repo-go", entity.Name)
	assert.Equal(t, "trunk", entity.DefaultBranch)
	assert.Equal(t, "https://github.com/stacklok/demo-repo-go.git", entity.CloneURL)
	assert.True(t, entity.IsPrivate)
}

func TestLoadEntityFullName(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "entity.yaml")
	require.NoError(t, os.WriteFile(path, []byte("full_name: acme/demo\n"), 0o644))

	entity, err := input.LoadEntity(path, "repository")
	require.NoError(t, err)
	assert.Equal(t, "acme", entity.Owner)
	assert.Equal(t, "demo", entity.Name)
}

func TestLoadEntityNested(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "entity.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
repository:
  owner: acme
  name: demo
  default_branch: develop
`), 0o644))

	entity, err := input.LoadEntity(path, "repository")
	require.NoError(t, err)
	assert.Equal(t, "acme", entity.Owner)
	assert.Equal(t, "demo", entity.Name)
	assert.Equal(t, "develop", entity.DefaultBranch)
}

func TestLoadEvalResult(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	withOutput := filepath.Join(dir, "output.json")
	require.NoError(t, os.WriteFile(withOutput, []byte(`{"output":{"count":2}}`), 0o644))
	value, err := input.LoadEvalResult(withOutput)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"count": float64(2)}, value)

	raw := filepath.Join(dir, "raw.json")
	require.NoError(t, os.WriteFile(raw, []byte(`{"count":3}`), 0o644))
	value, err = input.LoadEvalResult(raw)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"count": float64(3)}, value)

	value, err = input.LoadEvalResult("")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{}, value)
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()

	_, err := input.LoadRuleType(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)

	_, err = input.LoadEntity(filepath.Join(t.TempDir(), "missing.yaml"), "repository")
	require.Error(t, err)

	_, err = input.LoadProfile(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
}
