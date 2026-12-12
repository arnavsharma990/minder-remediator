// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package branchprotection renders and applies Minder gh_branch_protection
// remediations. The rendered plan contains a JSON merge patch; apply reads the
// current protection settings, merges the patch, and writes the result back,
// matching Minder's server-side behavior.
package branchprotection

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/templatex"
)

const (
	// Type is the Minder remediation type handled by this package.
	Type = "gh_branch_protection"

	// PatchLimit matches Minder's 2 KiB cap on the patch template.
	PatchLimit = 2048
)

// Renderer turns a Minder GhBranchProtectionType into a merge-patch action.
type Renderer struct {
	cfg *minderv1.RuleType_Definition_Remediate_GhBranchProtectionType
}

// NewRenderer creates a branch-protection renderer.
func NewRenderer(cfg *minderv1.RuleType_Definition_Remediate_GhBranchProtectionType) (*Renderer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("gh_branch_protection remediation config is nil")
	}
	return &Renderer{cfg: cfg}, nil
}

// Type implements remediate.Renderer.
func (*Renderer) Type() string {
	return Type
}

// Render implements remediate.Renderer. It is pure: it only expands templates.
func (r *Renderer) Render(ctx context.Context, in remediate.Input) (remediate.Action, error) {
	if in.Entity == nil || strings.TrimSpace(in.Entity.Owner) == "" || strings.TrimSpace(in.Entity.Name) == "" {
		return remediate.Action{}, fmt.Errorf("gh_branch_protection requires a repository entity with owner and name")
	}

	branch := branchFor(in)
	if branch == "" {
		return remediate.Action{
			Kind:    remediate.KindNoop,
			Summary: "Nothing to remediate: no branch was configured and the entity has no default branch",
			Warnings: []string{
				"set params.branch or populate default_branch on the entity",
			},
		}, nil
	}

	data := remediate.TemplateData{
		Entity:  in.Entity,
		Profile: nonNilMap(in.RuleDef),
		Params:  nonNilMap(in.RuleParams),
	}
	patch, err := templatex.Render("patch", r.cfg.GetPatch(), data, PatchLimit)
	if err != nil {
		return remediate.Action{}, err
	}
	patch = strings.TrimSpace(patch)
	if patch == "" {
		return remediate.Action{
			Kind:     remediate.KindNoop,
			Summary:  "Nothing to remediate: the branch protection patch rendered empty",
			Warnings: []string{"no branch protection change will be applied"},
		}, nil
	}
	if !json.Valid([]byte(patch)) {
		return remediate.Action{}, fmt.Errorf("rendered branch protection patch is not valid JSON")
	}
	var object map[string]any
	if err := json.Unmarshal([]byte(patch), &object); err != nil || object == nil {
		return remediate.Action{}, fmt.Errorf("rendered branch protection patch must be a JSON object")
	}

	return remediate.Action{
		Kind: remediate.KindBranchProtection,
		Summary: fmt.Sprintf(
			"Update branch protection for %s/%s@%s",
			in.Entity.Owner, in.Entity.Name, branch,
		),
		BranchProtection: &remediate.BranchProtectionAction{
			Owner:  in.Entity.Owner,
			Repo:   in.Entity.Name,
			Branch: branch,
			Patch:  patch,
		},
	}, nil
}

func branchFor(in remediate.Input) string {
	if value, ok := in.RuleParams["branch"]; ok {
		if branch := strings.TrimSpace(fmt.Sprint(value)); branch != "" {
			return branch
		}
	}
	if in.Entity != nil {
		return strings.TrimSpace(in.Entity.DefaultBranch)
	}
	return ""
}

func nonNilMap(value map[string]any) map[string]any {
	if value == nil {
		return map[string]any{}
	}
	return value
}
