// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package remediate

import "fmt"

// Entity is the subject of a remediation. It intentionally exposes the same
// field names that Minder's repository protobuf uses so existing rule-type
// templates such as {{.Entity.Owner}} keep working.
type Entity struct {
	Type          string         `json:"type,omitempty"`
	Owner         string         `json:"owner,omitempty"`
	Name          string         `json:"name,omitempty"`
	DefaultBranch string         `json:"default_branch,omitempty"`
	CloneURL      string         `json:"clone_url,omitempty"`
	IsPrivate     bool           `json:"is_private,omitempty"`
	IsFork        bool           `json:"is_fork,omitempty"`
	Properties    map[string]any `json:"properties,omitempty"`
}

// Identifier returns owner/name when available.
func (e *Entity) Identifier() string {
	if e == nil {
		return ""
	}
	if e.Owner != "" && e.Name != "" {
		return fmt.Sprintf("%s/%s", e.Owner, e.Name)
	}
	return e.Name
}

// Input is everything a renderer may read. It contains no credentials.
type Input struct {
	RuleTypeName string
	RuleName     string
	// Provider is the forge or API the remediation targets, for example
	// "github". It is informational and is shown in the plan and web UI.
	Provider string

	// RuleDef is the profile rule's `def` block. Minder exposes it to
	// templates as `.Profile`.
	RuleDef map[string]any
	// RuleParams is the profile rule's `params` block.
	RuleParams map[string]any

	Entity           *Entity
	EvalResultOutput any

	// RepoDir optionally points at a local checkout. It is used to expand
	// delete patterns while rendering so a plan can show the affected files.
	RepoDir string
}

// TemplateData mirrors Minder's remediation template context.
type TemplateData struct {
	Entity           any
	Profile          map[string]any
	Params           map[string]any
	EvalResultOutput any
}

// NewTemplateData builds the template context for an input.
func NewTemplateData(in Input) TemplateData {
	def := in.RuleDef
	if def == nil {
		def = map[string]any{}
	}
	params := in.RuleParams
	if params == nil {
		params = map[string]any{}
	}
	output := in.EvalResultOutput
	if output == nil {
		output = map[string]any{}
	}
	entity := in.Entity
	if entity == nil {
		entity = &Entity{}
	}
	return TemplateData{
		Entity:           entity,
		Profile:          def,
		Params:           params,
		EvalResultOutput: output,
	}
}
