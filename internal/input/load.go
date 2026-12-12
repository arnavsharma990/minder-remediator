// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package input loads Minder rule types, profiles, entities, and evaluation
// results from disk.
package input

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"gopkg.in/yaml.v3"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

// LoadRuleType reads a Minder rule-type YAML file.
func LoadRuleType(path string) (*minderv1.RuleType, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot open rule type %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	rt := &minderv1.RuleType{}
	if err := minderv1.ParseResource(f, rt); err != nil {
		return nil, fmt.Errorf("cannot parse rule type %q: %w", path, err)
	}
	if rt.GetDef() == nil {
		return nil, fmt.Errorf("rule type %q has no def", path)
	}
	return rt, nil
}

// LoadProfile reads a Minder profile YAML file.
func LoadProfile(path string) (*minderv1.Profile, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot open profile %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	profile := &minderv1.Profile{}
	if err := minderv1.ParseResource(f, profile); err != nil {
		return nil, fmt.Errorf("cannot parse profile %q: %w", path, err)
	}
	return profile, nil
}

// SelectRule returns the profile rule for a rule type. An empty name selects
// the first rule whose type matches the rule type name.
func SelectRule(
	profile *minderv1.Profile,
	rt *minderv1.RuleType,
	name string,
) (*minderv1.Profile_Rule, error) {
	if rt == nil {
		return nil, fmt.Errorf("rule type is required")
	}
	if profile == nil {
		return &minderv1.Profile_Rule{Type: rt.GetName()}, nil
	}

	entity := minderv1.EntityFromString(rt.GetDef().GetInEntity())
	rules, err := rulesForEntity(profile, entity)
	if err != nil {
		return nil, err
	}

	var matches []*minderv1.Profile_Rule
	for _, rule := range rules {
		if name != "" {
			if rule.GetName() == name || rule.GetType() == name {
				matches = append(matches, rule)
			}
			continue
		}
		if rule.GetType() == rt.GetName() {
			matches = append(matches, rule)
		}
	}

	switch len(matches) {
	case 0:
		if name != "" {
			return nil, fmt.Errorf("profile has no rule named %q for rule type %q", name, rt.GetName())
		}
		return nil, fmt.Errorf("profile has no rule of type %q", rt.GetName())
	case 1:
		return matches[0], nil
	default:
		names := make([]string, 0, len(matches))
		for _, rule := range matches {
			label := rule.GetName()
			if label == "" {
				label = rule.GetType()
			}
			names = append(names, label)
		}
		return nil, fmt.Errorf(
			"profile has %d rules of type %q; select one with --rule (%s)",
			len(matches), rt.GetName(), strings.Join(names, ", "),
		)
	}
}

func rulesForEntity(profile *minderv1.Profile, entity minderv1.Entity) ([]*minderv1.Profile_Rule, error) {
	switch entity {
	case minderv1.Entity_ENTITY_REPOSITORIES:
		return profile.GetRepository(), nil
	case minderv1.Entity_ENTITY_ARTIFACTS:
		return profile.GetArtifact(), nil
	case minderv1.Entity_ENTITY_PULL_REQUESTS:
		return profile.GetPullRequest(), nil
	case minderv1.Entity_ENTITY_BUILD_ENVIRONMENTS:
		return profile.GetBuildEnvironment(), nil
	case minderv1.Entity_ENTITY_RELEASE:
		return profile.GetRelease(), nil
	case minderv1.Entity_ENTITY_PIPELINE_RUN:
		return profile.GetPipelineRun(), nil
	case minderv1.Entity_ENTITY_TASK_RUN:
		return profile.GetTaskRun(), nil
	case minderv1.Entity_ENTITY_BUILD:
		return profile.GetBuild(), nil
	default:
		return nil, fmt.Errorf("unsupported rule entity type %q", entity.String())
	}
}

// LoadEntity reads a repository or artifact description from YAML. Both the
// simple form (owner/name/default_branch) and Minder's property form
// (github/repo_owner, github/repo_name, ...) are accepted.
func LoadEntity(path string, entityType string) (*remediate.Entity, error) {
	rawBytes, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read entity %q: %w", path, err)
	}

	var raw map[string]any
	if err := yaml.Unmarshal(rawBytes, &raw); err != nil {
		return nil, fmt.Errorf("cannot parse entity %q: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("entity %q is empty", path)
	}

	flat := map[string]any{}
	flatten("", raw, flat)

	owner := firstString(flat,
		"owner", "repo_owner", "github/repo_owner", "repository.owner", "repo.owner",
		"entity.owner", "properties.owner",
	)
	name := firstString(flat,
		"name", "repo_name", "github/repo_name", "repository.name", "repo.name",
		"entity.name", "properties.name",
	)
	if owner == "" || name == "" {
		if full := firstString(flat, "full_name", "github/full_name", "repository.full_name"); full != "" {
			parts := strings.SplitN(full, "/", 2)
			if len(parts) == 2 {
				owner, name = parts[0], parts[1]
			}
		}
	}
	if name == "" {
		return nil, fmt.Errorf("entity %q has no name", path)
	}

	if entityType == "" {
		entityType = firstString(flat, "type", "entity.type")
	}
	if entityType == "" {
		entityType = "repository"
	}

	return &remediate.Entity{
		Type:  entityType,
		Owner: owner,
		Name:  name,
		DefaultBranch: firstString(flat,
			"default_branch", "github/default_branch", "repository.default_branch", "repo.default_branch",
		),
		CloneURL: firstString(flat,
			"clone_url", "github/clone_url", "repository.clone_url", "repo.clone_url",
		),
		IsPrivate:  firstBool(flat, "is_private", "github/is_private", "repository.is_private"),
		IsFork:     firstBool(flat, "is_fork", "github/is_fork", "repository.is_fork"),
		Properties: raw,
	}, nil
}

// LoadEvalResult reads a JSON or YAML evaluation result. If the document has a
// top-level "output" field, that value is used as EvalResultOutput.
func LoadEvalResult(path string) (any, error) {
	if path == "" {
		return map[string]any{}, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read evaluation result %q: %w", path, err)
	}

	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		if yamlErr := yaml.Unmarshal(raw, &value); yamlErr != nil {
			return nil, fmt.Errorf("cannot parse evaluation result %q as JSON or YAML: %w", path, err)
		}
	}

	if m, ok := value.(map[string]any); ok {
		for _, key := range []string{"output", "eval_result_output", "eval_result", "evaluation_result"} {
			if output, ok := m[key]; ok {
				return output, nil
			}
		}
		// Minder's evaluation history API nests the output under result.
		if result, ok := m["result"].(map[string]any); ok {
			if output, ok := result["output"]; ok {
				return output, nil
			}
		}
	}
	return value, nil
}

func flatten(prefix string, in map[string]any, out map[string]any) {
	for key, value := range in {
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		out[full] = value
		if child, ok := value.(map[string]any); ok {
			flatten(full, child, out)
		}
	}
}

func firstString(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			if s, ok := value.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstBool(values map[string]any, keys ...string) bool {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			if b, ok := value.(bool); ok {
				return b
			}
		}
	}
	return false
}
