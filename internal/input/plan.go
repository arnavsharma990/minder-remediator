// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package input

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

// LoadPlan reads a JSON plan produced by `plan --format json` or the web UI.
// The plan is validated before it is returned so a hand-edited plan cannot
// reach an executor with malformed instructions.
func LoadPlan(path string) (remediate.Plan, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return remediate.Plan{}, fmt.Errorf("cannot read plan %q: %w", path, err)
	}
	var plan remediate.Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return remediate.Plan{}, fmt.Errorf("cannot parse plan %q: %w", path, err)
	}
	if err := plan.Validate(); err != nil {
		return remediate.Plan{}, fmt.Errorf("plan %q is invalid: %w", path, err)
	}
	return plan, nil
}

// SavePlan writes a plan as indented JSON. Plans contain no credentials, so a
// regular file mode is safe; the file is still written as 0600 by default.
func SavePlan(path string, plan remediate.Plan) error {
	file, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("cannot write plan %q: %w", path, err)
	}
	encoder := json.NewEncoder(file)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(plan)
	closeErr := file.Close()
	if encodeErr != nil {
		return fmt.Errorf("cannot encode plan: %w", encodeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("cannot close plan %q: %w", path, closeErr)
	}
	return nil
}
