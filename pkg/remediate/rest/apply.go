// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package rest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

const maxResponseBytes = 64 << 10

// Executor applies a rendered REST action with the caller's credentials.
type Executor struct {
	client *http.Client
	token  string

	baseURL       string
	allowAbsolute bool
}

// NewExecutor creates a REST executor. A nil client uses a client with a
// 30-second timeout. Absolute endpoints are allowed for backwards
// compatibility; new callers should use NewExecutorWithPolicy.
func NewExecutor(client *http.Client, token string) *Executor {
	return NewExecutorWithPolicy(client, token, "", true)
}

// NewExecutorWithPolicy creates a REST executor that refuses absolute
// endpoints outside baseURL unless allowAbsolute is true. This is the safety
// gate used by `apply` and the local web UI so a rule cannot silently send the
// user's token to an unrelated host.
func NewExecutorWithPolicy(client *http.Client, token, baseURL string, allowAbsolute bool) *Executor {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Executor{
		client:        client,
		token:         token,
		baseURL:       baseURL,
		allowAbsolute: allowAbsolute,
	}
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
	if err := e.checkDestination(action.REST.URL); err != nil {
		return remediate.Result{}, err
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
		Details: prettyBody(details),
	}, nil
}

func (e *Executor) checkDestination(rawURL string) error {
	if e.allowAbsolute || e.baseURL == "" {
		return nil
	}
	target, err := url.Parse(rawURL)
	if err != nil || target.Host == "" {
		return fmt.Errorf("invalid REST endpoint %q", rawURL)
	}
	base, err := url.Parse(e.baseURL)
	if err != nil || base.Host == "" {
		return fmt.Errorf("invalid API base URL %q", e.baseURL)
	}
	if !strings.EqualFold(target.Host, base.Host) {
		return fmt.Errorf(
			"refusing to send credentials to %s: it is not the configured API host %s (use --allow-absolute to override)",
			target.Host, base.Host,
		)
	}
	return nil
}

func prettyBody(body string) string {
	if body == "" || !json.Valid([]byte(body)) {
		return body
	}
	var value any
	if err := json.Unmarshal([]byte(body), &value); err != nil {
		return body
	}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return body
	}
	return string(encoded)
}
