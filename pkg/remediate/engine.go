// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package remediate

import (
	"context"
	"fmt"
	"time"
)

// Renderer turns a rule and an evaluation result into a plan. It must not
// perform writes, network calls, or Git operations.
type Renderer interface {
	Type() string
	Render(ctx context.Context, in Input) (Action, error)
}

// Executor applies a rendered action using credentials supplied by the caller.
type Executor interface {
	Type() string
	Apply(ctx context.Context, action Action) (Result, error)
}

// Engine joins one renderer with one executor for a single rule type.
type Engine struct {
	renderer Renderer
	executor Executor
}

// NewEngine creates an engine.
func NewEngine(renderer Renderer, executor Executor) (*Engine, error) {
	if renderer == nil {
		return nil, fmt.Errorf("renderer is required")
	}
	return &Engine{renderer: renderer, executor: executor}, nil
}

// NewApplier creates an engine that can apply an already-rendered plan. It is
// used by `apply --plan` and by the local web UI, where rendering already
// happened in another process.
func NewApplier(executor Executor) (*Engine, error) {
	if executor == nil {
		return nil, fmt.Errorf("executor is required")
	}
	return &Engine{executor: executor}, nil
}

// Type returns the remediation type handled by the engine.
func (e *Engine) Type() string {
	if e.renderer != nil {
		return e.renderer.Type()
	}
	if e.executor != nil {
		return e.executor.Type()
	}
	return ""
}

// Plan renders the remediation without side effects.
func (e *Engine) Plan(ctx context.Context, in Input) (Plan, error) {
	if e.renderer == nil {
		return Plan{}, fmt.Errorf("engine has no renderer; load a saved plan instead")
	}
	action, err := e.renderer.Render(ctx, in)
	if err != nil {
		return Plan{}, err
	}
	if err := action.Validate(); err != nil {
		return Plan{}, err
	}

	entity := ""
	if in.Entity != nil {
		entity = in.Entity.Identifier()
	}
	return Plan{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		RuleType:      in.RuleTypeName,
		Rule:          in.RuleName,
		Entity:        entity,
		Provider:      in.Provider,
		Actions:       []Action{action},
	}, nil
}

// Apply executes every action in a plan. Every action is validated before the
// first side effect, so a hand-edited plan cannot execute a partially valid
// instruction sequence.
func (e *Engine) Apply(ctx context.Context, plan Plan) ([]Result, error) {
	if e.executor == nil {
		return nil, fmt.Errorf("no executor configured")
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(plan.Actions))
	for i, action := range plan.Actions {
		if action.Kind == KindNoop {
			results = append(results, Result{
				Kind:    KindNoop,
				Summary: "Nothing to apply",
				Skipped: true,
			})
			continue
		}
		if action.Kind != Kind(e.executor.Type()) {
			return results, fmt.Errorf("action %d has kind %q, executor handles %q", i, action.Kind, e.executor.Type())
		}
		result, err := e.executor.Apply(ctx, action)
		if err != nil {
			return results, fmt.Errorf("action %d (%s): %w", i+1, action.Summary, err)
		}
		results = append(results, result)
	}
	return results, nil
}
