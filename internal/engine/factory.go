// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package engine builds a remediate engine from a Minder rule type.
package engine

import (
	"context"
	"fmt"
	"net/http"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/arnavsharma990/minder-remediator/pkg/forge/github"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/branchprotection"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/pullrequest"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate/rest"
)

// ErrNoRemediation means the rule type has no remediation block.
var ErrNoRemediation = fmt.Errorf("rule type has no remediation configured")

// Options configures the executor built for a rule type.
type Options struct {
	APIBaseURL string
	Token      string
	HTTPClient *http.Client

	GitUsername string
	GitPassword string
	AuthorName  string
	AuthorEmail string

	// Forge overrides the GitHub forge. It is primarily useful in tests.
	Forge pullrequest.Forge

	// AllowAbsoluteREST permits REST remediations to send the user's token to
	// a host other than APIBaseURL. The default is false for apply.
	AllowAbsoluteREST bool
}

// Build creates an engine for the rule type's remediation.
func Build(rt *minderv1.RuleType, opts Options) (*remediate.Engine, error) {
	if rt == nil || rt.GetDef() == nil {
		return nil, fmt.Errorf("rule type has no definition")
	}
	rem := rt.GetDef().GetRemediate()
	if rem == nil || rem.GetType() == "" {
		return nil, ErrNoRemediation
	}

	switch rem.GetType() {
	case rest.Type:
		renderer, err := rest.NewRenderer(rem.GetRest(), opts.APIBaseURL)
		if err != nil {
			return nil, err
		}
		executor := rest.NewExecutorWithPolicy(opts.HTTPClient, opts.Token, opts.APIBaseURL, opts.AllowAbsoluteREST)
		return remediate.NewEngine(renderer, executor)

	case pullrequest.Type:
		renderer, err := pullrequest.NewRenderer(rem.GetPullRequest())
		if err != nil {
			return nil, err
		}

		forge := opts.Forge
		if forge == nil && opts.Token != "" {
			forge, err = github.New(opts.Token, opts.APIBaseURL)
			if err != nil {
				return nil, err
			}
		}

		executor := &pullrequest.Executor{
			Forge:       forge,
			Token:       opts.Token,
			GitUsername: opts.GitUsername,
			GitPassword: opts.GitPassword,
			AuthorName:  opts.AuthorName,
			AuthorEmail: opts.AuthorEmail,
		}
		return remediate.NewEngine(renderer, executor)

	case branchprotection.Type:
		renderer, err := branchprotection.NewRenderer(rem.GetGhBranchProtection())
		if err != nil {
			return nil, err
		}
		var executor remediate.Executor
		if opts.Token != "" {
			executor, err = branchprotection.NewExecutor(opts.Token, opts.APIBaseURL)
			if err != nil {
				return nil, err
			}
		}
		return remediate.NewEngine(renderer, executor)

	default:
		return nil, fmt.Errorf(
			"remediation type %q is not supported by this prototype (supported: %s, %s, %s)",
			rem.GetType(), rest.Type, pullrequest.Type, branchprotection.Type,
		)
	}
}

// BuildApplier creates an engine that can apply an already-rendered plan. It
// is used by `apply --plan`, where the rule type may not be available, and by
// the local web UI. The plan determines which executor is needed.
func BuildApplier(plan remediate.Plan, opts Options) (*remediate.Engine, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}

	var kind remediate.Kind
	for _, action := range plan.Actions {
		if action.Kind == remediate.KindNoop {
			continue
		}
		if kind == "" {
			kind = action.Kind
			continue
		}
		if action.Kind != kind {
			return nil, fmt.Errorf("plan mixes action kinds %q and %q; apply them separately", kind, action.Kind)
		}
	}

	switch kind {
	case "":
		return remediate.NewApplier(noopExecutor{})
	case remediate.KindREST:
		executor := rest.NewExecutorWithPolicy(opts.HTTPClient, opts.Token, opts.APIBaseURL, opts.AllowAbsoluteREST)
		return remediate.NewApplier(executor)
	case remediate.KindPullRequest:
		forge := opts.Forge
		if forge == nil && opts.Token != "" {
			var err error
			forge, err = github.New(opts.Token, opts.APIBaseURL)
			if err != nil {
				return nil, err
			}
		}
		executor := &pullrequest.Executor{
			Forge:       forge,
			Token:       opts.Token,
			GitUsername: opts.GitUsername,
			GitPassword: opts.GitPassword,
			AuthorName:  opts.AuthorName,
			AuthorEmail: opts.AuthorEmail,
		}
		return remediate.NewApplier(executor)
	case remediate.KindBranchProtection:
		if opts.Token == "" {
			return nil, fmt.Errorf("a GitHub token is required to update branch protection (use --token or GITHUB_TOKEN)")
		}
		executor, err := branchprotection.NewExecutor(opts.Token, opts.APIBaseURL)
		if err != nil {
			return nil, err
		}
		return remediate.NewApplier(executor)
	default:
		return nil, fmt.Errorf("cannot apply plan with action kind %q", kind)
	}
}

// RequiresToken reports whether applying the plan needs a GitHub token. The
// review UI uses it to preview a saved plan without credentials and disable
// apply until a token is available.
func RequiresToken(plan remediate.Plan) bool {
	for _, action := range plan.Actions {
		switch action.Kind {
		case remediate.KindPullRequest, remediate.KindBranchProtection:
			return true
		}
	}
	return false
}

type noopExecutor struct{}

func (noopExecutor) Type() string { return string(remediate.KindNoop) }

func (noopExecutor) Apply(context.Context, remediate.Action) (remediate.Result, error) {
	return remediate.Result{Kind: remediate.KindNoop, Summary: "Nothing to apply", Skipped: true}, nil
}
