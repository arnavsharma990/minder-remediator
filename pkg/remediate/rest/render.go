// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package rest renders and applies Minder REST remediations.
package rest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
	"github.com/arnavsharma990/minder-remediator/pkg/templatex"
)

const (
	// Type is the Minder remediation type handled by this package.
	Type = "rest"

	methodLimit   = 10
	endpointLimit = 1024
	bodyLimit     = 5120
)

// Renderer turns a Minder RestType into an HTTP request description.
type Renderer struct {
	cfg     *minderv1.RestType
	baseURL string
}

// NewRenderer creates a REST renderer.
func NewRenderer(cfg *minderv1.RestType, baseURL string) (*Renderer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("rest remediation config is nil")
	}
	if strings.TrimSpace(cfg.GetEndpoint()) == "" {
		return nil, fmt.Errorf("rest remediation endpoint is empty")
	}
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid API base URL %q", baseURL)
	}
	return &Renderer{cfg: cfg, baseURL: strings.TrimRight(baseURL, "/")}, nil
}

// Type implements remediate.Renderer.
func (*Renderer) Type() string {
	return Type
}

// Render implements remediate.Renderer.
func (r *Renderer) Render(ctx context.Context, in remediate.Input) (remediate.Action, error) {
	data := remediate.NewTemplateData(in)

	method := r.cfg.GetMethod()
	if method == "" {
		method = http.MethodPatch
	}
	method, err := templatex.Render("method", method, data, methodLimit)
	if err != nil {
		return remediate.Action{}, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		// Minder treats an empty method as "this evaluation output has
		// nothing to remediate", rather than sending an unintended GET.
		return remediate.Action{
			Kind:     remediate.KindNoop,
			Summary:  "Nothing to remediate: the REST method template rendered empty",
			Warnings: []string{"no HTTP request will be sent"},
		}, nil
	}
	if !validMethod(method) {
		return remediate.Action{}, fmt.Errorf("unsupported HTTP method %q", method)
	}

	endpoint, err := templatex.Render("endpoint", r.cfg.GetEndpoint(), data, endpointLimit)
	if err != nil {
		return remediate.Action{}, err
	}
	target, err := resolveURL(r.baseURL, endpoint)
	if err != nil {
		return remediate.Action{}, err
	}

	body := ""
	if r.cfg.Body != nil {
		body, err = templatex.Render("body", r.cfg.GetBody(), data, bodyLimit)
		if err != nil {
			return remediate.Action{}, err
		}
		body = strings.TrimSpace(body)
		if body != "" && !json.Valid([]byte(body)) {
			return remediate.Action{}, fmt.Errorf("rendered REST body is not valid JSON")
		}
	}

	headers, err := r.renderHeaders(data)
	if err != nil {
		return remediate.Action{}, err
	}
	if body != "" {
		headers["Content-Type"] = "application/json"
	}
	addGitHubDefaults(target, headers)

	warnings := absoluteHostWarning(target, r.baseURL)
	return remediate.Action{
		Kind:    remediate.KindREST,
		Summary: fmt.Sprintf("%s %s", method, target),
		REST: &remediate.RESTAction{
			Method:  method,
			URL:     target,
			Headers: headers,
			Body:    body,
		},
		Warnings: warnings,
	}, nil
}

func (r *Renderer) renderHeaders(data remediate.TemplateData) (map[string]string, error) {
	headers := map[string]string{}
	for _, raw := range r.cfg.GetHeaders() {
		name, value, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("invalid header %q: expected 'Name: value'", raw)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" {
			return nil, fmt.Errorf("invalid header %q: empty name", raw)
		}
		if strings.ContainsAny(name, "\r\n") || strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("invalid header %q: contains a newline", raw)
		}
		rendered, err := templatex.Render("header "+name, value, data, 4096)
		if err != nil {
			return nil, err
		}
		headers[name] = rendered
	}
	return headers, nil
}

func validMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

func resolveURL(baseURL, endpoint string) (string, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", fmt.Errorf("rendered REST endpoint is empty")
	}

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("invalid REST endpoint %q: %w", endpoint, err)
	}
	if parsed.IsAbs() {
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return "", fmt.Errorf("unsupported endpoint scheme %q", parsed.Scheme)
		}
		return parsed.String(), nil
	}

	base, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid API base URL %q: %w", baseURL, err)
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(endpoint, "/")
	return base.String(), nil
}

func addGitHubDefaults(target string, headers map[string]string) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host != "api.github.com" {
		return
	}
	if _, ok := headers["Accept"]; !ok {
		headers["Accept"] = "application/vnd.github+json"
	}
	if _, ok := headers["X-GitHub-Api-Version"]; !ok {
		headers["X-GitHub-Api-Version"] = "2022-11-28"
	}
	if _, ok := headers["User-Agent"]; !ok {
		headers["User-Agent"] = "minder-remediator"
	}
}

// absoluteHostWarning explains when a rule sends the user's token to a host
// other than the configured API base. The executor enforces the actual gate;
// the warning makes the plan honest before the user clicks Apply.
func absoluteHostWarning(target, baseURL string) []string {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return nil
	}
	if strings.EqualFold(parsed.Host, base.Host) {
		return nil
	}
	return []string{
		fmt.Sprintf("this request targets %s, not the configured API host %s", parsed.Host, base.Host),
	}
}
