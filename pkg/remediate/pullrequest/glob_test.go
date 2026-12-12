// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package pullrequest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchGlob(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"docs/*.md", "docs/a.md", true},
		{"docs/*.md", "docs/sub/a.md", false},
		{"docs/**/*.md", "docs/sub/a.md", true},
		{"docs/**/*.md", "docs/a.md", true},
		{"**/*.yaml", "config/rules/a.yaml", true},
		{"**/*.yaml", "a.yaml", true},
		{"docs/?.md", "docs/a.md", true},
		{"docs/?.md", "docs/ab.md", false},
		{"docs/[ab].md", "docs/b.md", true},
		{"docs/[!ab].md", "docs/c.md", true},
		{"other/*.md", "docs/a.md", false},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.pattern+" "+tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, matchGlob(tt.pattern, tt.path))
		})
	}
}

func TestExpandDeletePatternsRecursive(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "docs", "nested"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".git"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "a.md"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "nested", "b.md"), []byte("b"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "nested", "c.txt"), []byte("c"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("x"), 0o644))

	changes, err := expandDeletePatterns(dir, []string{"docs/**/*.md"})
	require.NoError(t, err)
	require.Len(t, changes, 2)
	assert.Equal(t, "docs/a.md", changes[0].Path)
	assert.Equal(t, "docs/nested/b.md", changes[1].Path)
}

func TestExpandDeletePatternsSkipsGitDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".git", "objects"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "objects", "pack"), []byte("x"), 0o644))

	changes, err := expandDeletePatterns(dir, []string{"**/*"})
	require.NoError(t, err)
	assert.Empty(t, changes)
}
