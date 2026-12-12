// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
	"strings"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	"github.com/spf13/cobra"

	"github.com/arnavsharma990/minder-remediator/internal/engine"
	"github.com/arnavsharma990/minder-remediator/internal/input"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

type options struct {
	ruleTypePath string
	profilePath  string
	entityPath   string
	evalPath     string
	ruleName     string
	repoDir      string
	apiBase      string
	token        string
	format       string
	planPath     string
	outPath      string

	gitUsername   string
	gitPassword   string
	authorName    string
	authorEmail   string
	allowAbsolute bool

	yes bool
}

func (o *options) bind(cmd *cobra.Command, forApply bool) {
	flags := cmd.Flags()
	flags.StringVar(&o.ruleTypePath, "rule-type", "", "Minder rule-type YAML file (required unless --plan is set)")
	flags.StringVar(&o.entityPath, "entity", "", "Entity YAML file (required unless --plan is set)")
	flags.StringVar(&o.profilePath, "profile", "", "Minder profile YAML file used to select the rule and template data")
	flags.StringVar(&o.ruleName, "rule", "", "Profile rule name or type when the profile has multiple matches")
	flags.StringVar(&o.evalPath, "eval-result", "", "Evaluation result JSON or YAML file (defaults to {})")
	flags.StringVar(&o.repoDir, "repo-dir", "", "Local checkout used to expand delete patterns and render diffs")
	flags.StringVar(&o.apiBase, "api-base", "https://api.github.com", "API base URL for REST calls and pull requests")
	flags.StringVar(&o.token, "token", "", "API token (defaults to $GITHUB_TOKEN or $GH_TOKEN)")
	flags.StringVar(&o.format, "format", "text", "Output format: text or json")
	flags.BoolVar(&o.allowAbsolute, "allow-absolute", false, "Allow REST remediations to send credentials to hosts other than --api-base")

	flags.StringVar(&o.gitUsername, "git-username", "", "Git username for HTTPS pushes when --token is not set")
	flags.StringVar(&o.gitPassword, "git-password", "", "Git password for HTTPS pushes when --token is not set")
	flags.StringVar(&o.authorName, "author-name", "", "Commit author name")
	flags.StringVar(&o.authorEmail, "author-email", "", "Commit author email")

	flags.StringVar(&o.outPath, "out", "", "Write the plan to a file (JSON) in addition to printing it")

	if forApply {
		flags.BoolVarP(&o.yes, "yes", "y", false, "Apply without an interactive confirmation")
		flags.StringVar(&o.planPath, "plan", "", "Apply a previously rendered plan JSON file instead of re-rendering")
	}
}

type loadedInput struct {
	ruleType *minderv1.RuleType
	rule     *minderv1.Profile_Rule
	entity   *remediate.Entity
	eval     any
	input    remediate.Input
}

func (o *options) load() (*loadedInput, error) {
	if o.format != "text" && o.format != "json" {
		return nil, fmt.Errorf("unsupported --format %q (use text or json)", o.format)
	}
	if o.ruleTypePath == "" {
		return nil, fmt.Errorf("required flag \"rule-type\" not set")
	}
	if o.entityPath == "" {
		return nil, fmt.Errorf("required flag \"entity\" not set")
	}

	rt, err := input.LoadRuleType(o.ruleTypePath)
	if err != nil {
		return nil, err
	}

	var profile *minderv1.Profile
	if o.profilePath != "" {
		profile, err = input.LoadProfile(o.profilePath)
		if err != nil {
			return nil, err
		}
	}

	rule, err := input.SelectRule(profile, rt, o.ruleName)
	if err != nil {
		return nil, err
	}

	entity, err := input.LoadEntity(o.entityPath, rt.GetDef().GetInEntity())
	if err != nil {
		return nil, err
	}

	evalResult, err := input.LoadEvalResult(o.evalPath)
	if err != nil {
		return nil, err
	}

	def := map[string]any{}
	if rule.GetDef() != nil {
		def = rule.GetDef().AsMap()
	}
	params := map[string]any{}
	if rule.GetParams() != nil {
		params = rule.GetParams().AsMap()
	}

	return &loadedInput{
		ruleType: rt,
		rule:     rule,
		entity:   entity,
		eval:     evalResult,
		input: remediate.Input{
			RuleTypeName:     rt.GetName(),
			RuleName:         rule.GetName(),
			Provider:         providerForAPI(o.apiBase),
			RuleDef:          def,
			RuleParams:       params,
			Entity:           entity,
			EvalResultOutput: evalResult,
			RepoDir:          o.repoDir,
		},
	}, nil
}

func (o *options) buildEngine(loaded *loadedInput, forApply bool) (*remediate.Engine, error) {
	token := resolveToken(o.token)
	remediationType := loaded.ruleType.GetDef().GetRemediate().GetType()
	if forApply && token == "" &&
		(remediationType == "pull_request" || remediationType == "gh_branch_protection") {
		return nil, fmt.Errorf(
			"a GitHub token is required for %s remediation (use --token or GITHUB_TOKEN)",
			remediationType,
		)
	}

	eng, err := engine.Build(loaded.ruleType, engine.Options{
		APIBaseURL:        o.apiBase,
		Token:             token,
		AllowAbsoluteREST: o.allowAbsolute,
		GitUsername:       o.gitUsername,
		GitPassword:       o.gitPassword,
		AuthorName:        o.authorName,
		AuthorEmail:       o.authorEmail,
	})
	if err != nil {
		return nil, err
	}
	return eng, nil
}

func (o *options) applyOptions() engine.Options {
	return engine.Options{
		APIBaseURL:        o.apiBase,
		Token:             resolveToken(o.token),
		AllowAbsoluteREST: o.allowAbsolute,
		GitUsername:       o.gitUsername,
		GitPassword:       o.gitPassword,
		AuthorName:        o.authorName,
		AuthorEmail:       o.authorEmail,
	}
}

func resolveToken(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	for _, env := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if value := os.Getenv(env); value != "" {
			return value
		}
	}
	return ""
}

func providerForAPI(apiBase string) string {
	switch {
	case strings.Contains(apiBase, "api.github.com"):
		return "github"
	case strings.Contains(apiBase, "gitlab"):
		return "gitlab"
	default:
		return ""
	}
}
