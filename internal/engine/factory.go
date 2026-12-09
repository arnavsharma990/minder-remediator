// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package engine builds a remediate engine from a Minder rule type.
package engine

import (
	"fmt"
	"net/http"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/arnavsharma990/minder-remediator/pkg/forge/github"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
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
		executor := rest.NewExecutor(opts.HTTPClient, opts.Token)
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

	default:
		return nil, fmt.Errorf(
			"remediation type %q is not supported by this prototype (supported: %s, %s)",
			rem.GetType(), rest.Type, pullrequest.Type,
		)
	}
}
