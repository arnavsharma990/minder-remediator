// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package templatex provides bounded Go template rendering compatible with
// Minder's remediation templates.
package templatex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"text/template"

	"google.golang.org/protobuf/types/known/structpb"
)

// ErrExceededSizeLimit is returned when a rendered template exceeds its limit.
var ErrExceededSizeLimit = errors.New("exceeded size limit")

// Funcs are the helpers exposed to remediation templates.
var Funcs = template.FuncMap{
	"asMap":  asMap,
	"mapGet": mapGet,
	"toJson": toJSON,
}

type asMapper interface {
	AsMap() map[string]any
}

// Render renders a bounded text template. Templates use missingkey=error so a
// typo fails loudly instead of silently producing an empty request.
func Render(name, text string, data any, limit int) (string, error) {
	if text == "" {
		return "", fmt.Errorf("missing template %q", name)
	}
	if limit <= 0 {
		return "", fmt.Errorf("template limit must be greater than zero")
	}

	t, err := template.New(name).Option("missingkey=error").Funcs(Funcs).Parse(text)
	if err != nil {
		return "", fmt.Errorf("cannot parse template %q: %w", name, err)
	}

	buf := new(bytes.Buffer)
	if err := t.Execute(newLimitedWriter(buf, limit), data); err != nil {
		return "", fmt.Errorf("cannot render template %q: %w", name, err)
	}
	return buf.String(), nil
}

func asMap(value any) (reflect.Value, error) {
	if value == nil {
		return reflect.Value{}, fmt.Errorf("asMap called with nil")
	}
	if m, ok := value.(map[string]any); ok {
		return reflect.ValueOf(m), nil
	}
	if s, ok := value.(*structpb.Struct); ok {
		return reflect.ValueOf(s.AsMap()), nil
	}
	if m, ok := value.(asMapper); ok {
		return reflect.ValueOf(m.AsMap()), nil
	}
	return reflect.Value{}, fmt.Errorf("asMap: unsupported type %T", value)
}

func mapGet(value any, key string) (reflect.Value, error) {
	var m map[string]any
	switch typed := value.(type) {
	case nil:
		return reflect.Value{}, fmt.Errorf("mapGet called with nil")
	case map[string]any:
		m = typed
	case *structpb.Struct:
		m = typed.AsMap()
	case asMapper:
		m = typed.AsMap()
	default:
		return reflect.Value{}, fmt.Errorf("mapGet: unsupported type %T", value)
	}
	v, ok := m[key]
	if !ok {
		return reflect.Value{}, fmt.Errorf("key not found: %s", key)
	}
	return reflect.ValueOf(v), nil
}

func toJSON(value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("cannot marshal value to JSON: %w", err)
	}
	return string(b), nil
}

type limitedWriter struct {
	w     *bytes.Buffer
	limit int
}

func newLimitedWriter(w *bytes.Buffer, limit int) *limitedWriter {
	return &limitedWriter{w: w, limit: limit}
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	if lw.w.Len()+len(p) > lw.limit {
		return 0, ErrExceededSizeLimit
	}
	return lw.w.Write(p)
}
