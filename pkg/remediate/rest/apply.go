// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package rest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

const maxResponseBytes = 64 << 10

// Executor applies a rendered REST action with the caller's credentials.
type Executor struct {
	client *http.Client
	token  string
}

// NewExecutor creates a REST executor. A nil client uses http.DefaultClient.
func NewExecutor(client *http.Client, token string) *Executor {
	if client == nil {
		client = http.DefaultClient
	}
	return &Executor{client: client, token: token}
}

// Type implements remediate.Executor.
func (*Executor) Type() string {
	return Type
}

// Apply implements remediate.Executor.
func (e *Executor) Apply(ctx context.Context, action remediate.Action) (remediate.Result, error) {
	if action.Kind != remediate.KindREST || action.REST == nil {
		return remediate.Result{}, fmt.Errorf("expected a rest action")
	}

	var body io.Reader
	if action.REST.Body != "" {
		body = strings.NewReader(action.REST.Body)
	}

	req, err := http.NewRequestWithContext(ctx, action.REST.Method, action.REST.URL, body)
	if err != nil {
		return remediate.Result{}, fmt.Errorf("cannot create request: %w", err)
	}
	for name, value := range action.REST.Headers {
		req.Header.Set(name, value)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "minder-remediator")
	}
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return remediate.Result{}, fmt.Errorf("request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if readErr != nil {
		return remediate.Result{}, fmt.Errorf("cannot read response: %w", readErr)
	}
	details := strings.TrimSpace(string(responseBody))

	summary := fmt.Sprintf("%s %s -> HTTP %d", action.REST.Method, action.REST.URL, resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if details == "" {
			return remediate.Result{}, fmt.Errorf("%s", summary)
		}
		return remediate.Result{}, fmt.Errorf("%s: %s", summary, details)
	}

	return remediate.Result{
		Kind:    remediate.KindREST,
		Summary: summary,
		Details: details,
	}, nil
}
