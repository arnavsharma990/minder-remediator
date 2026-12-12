// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

func printPlan(w io.Writer, plan remediate.Plan, format string) error {
	if format == "json" {
		return writeJSON(w, plan)
	}

	_, _ = fmt.Fprintf(w, "Rule type: %s\n", plan.RuleType)
	if plan.Rule != "" {
		_, _ = fmt.Fprintf(w, "Rule:      %s\n", plan.Rule)
	}
	_, _ = fmt.Fprintf(w, "Entity:    %s\n\n", plan.Entity)

	if plan.Empty() {
		_, _ = fmt.Fprintln(w, "No remediation actions.")
		return nil
	}

	for i, action := range plan.Actions {
		_, _ = fmt.Fprintf(w, "%d. %s\n", i+1, action.Summary)
		switch action.Kind {
		case remediate.KindREST:
			writeRESTAction(w, action.REST)
		case remediate.KindPullRequest:
			writePRAction(w, action.PullRequest)
		case remediate.KindBranchProtection:
			writeBranchProtectionAction(w, action.BranchProtection)
		case remediate.KindNoop:
			_, _ = fmt.Fprintln(w, "   do nothing")
		}
		for _, warning := range action.Warnings {
			_, _ = fmt.Fprintf(w, "   warning: %s\n", warning)
		}
		_, _ = fmt.Fprintln(w)
	}
	return nil
}

func writeRESTAction(w io.Writer, action *remediate.RESTAction) {
	if action == nil {
		return
	}
	headers := remediate.RedactedHeaders(action.Headers)
	if len(headers) > 0 {
		_, _ = fmt.Fprintln(w, "   Headers:")
		keys := make([]string, 0, len(headers))
		for key := range headers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			_, _ = fmt.Fprintf(w, "     %s: %s\n", key, headers[key])
		}
	}
	if action.Body != "" {
		_, _ = fmt.Fprintln(w, "   Body:")
		_, _ = fmt.Fprintln(w, indent(action.Body, "     "))
	}
}

func writePRAction(w io.Writer, action *remediate.PRAction) {
	if action == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "   Repository: %s/%s\n", action.Owner, action.Repo)
	_, _ = fmt.Fprintf(w, "   Branches:   %s -> %s\n", action.BaseBranch, action.HeadBranch)
	_, _ = fmt.Fprintf(w, "   Title:      %s\n", action.Title)
	if action.Body != "" {
		_, _ = fmt.Fprintln(w, "   Body:")
		_, _ = fmt.Fprintln(w, indent(action.Body, "     "))
	}
	if len(action.Changes) > 0 {
		_, _ = fmt.Fprintln(w, "   Changes:")
		for _, change := range action.Changes {
			marker := "M"
			if change.Delete {
				marker = "D"
			}
			_, _ = fmt.Fprintf(w, "     %s %s\n", marker, change.Path)
		}
	}
	if len(action.DeletePatterns) > 0 {
		_, _ = fmt.Fprintln(w, "   Delete patterns (resolved on apply):")
		for _, pattern := range action.DeletePatterns {
			_, _ = fmt.Fprintf(w, "     - %s\n", pattern)
		}
	}
}

func writeBranchProtectionAction(w io.Writer, action *remediate.BranchProtectionAction) {
	if action == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "   Repository: %s/%s\n", action.Owner, action.Repo)
	_, _ = fmt.Fprintf(w, "   Branch:     %s\n", action.Branch)
	_, _ = fmt.Fprintln(w, "   Merge patch (applied to current protection):")
	_, _ = fmt.Fprintln(w, indent(action.Patch, "     "))
}

func printResults(w io.Writer, results []remediate.Result, format string) error {
	if format == "json" {
		return writeJSON(w, results)
	}
	_, _ = fmt.Fprintln(w, "Results:")
	for i, result := range results {
		status := "ok"
		if result.Skipped {
			status = "skipped"
		}
		_, _ = fmt.Fprintf(w, "%d. [%s] %s\n", i+1, status, result.Summary)
		if result.Details != "" {
			_, _ = fmt.Fprintln(w, indent(result.Details, "   "))
		}
	}
	return nil
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("cannot encode output: %w", err)
	}
	return nil
}

func indent(text, prefix string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}
