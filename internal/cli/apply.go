// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/arnavsharma990/minder-remediator/internal/engine"
	"github.com/arnavsharma990/minder-remediator/internal/input"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

func newApplyCommand() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Render a remediation plan and apply it with your credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				plan remediate.Plan
				eng  *remediate.Engine
				err  error
			)

			if opts.planPath != "" {
				plan, err = input.LoadPlan(opts.planPath)
				if err != nil {
					return err
				}
				if opts.format != "text" && opts.format != "json" {
					return fmt.Errorf("unsupported --format %q (use text or json)", opts.format)
				}
				eng, err = engine.BuildApplier(plan, opts.applyOptions())
				if err != nil {
					return err
				}
			} else {
				loaded, loadErr := opts.load()
				if loadErr != nil {
					return loadErr
				}
				eng, err = opts.buildEngine(loaded, true)
				if err != nil {
					return err
				}
				plan, err = eng.Plan(cmd.Context(), loaded.input)
				if err != nil {
					return err
				}
			}

			if plan.Empty() {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No remediation actions to apply.")
				return nil
			}

			if err := printPlan(cmd.OutOrStdout(), plan, opts.format); err != nil {
				return err
			}
			ok, err := confirm(cmd, opts.yes, len(plan.Actions))
			if err != nil {
				return err
			}
			if !ok {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Aborted.")
				return nil
			}

			results, applyErr := eng.Apply(cmd.Context(), plan)
			if len(results) > 0 {
				if err := printResults(cmd.OutOrStdout(), results, opts.format); err != nil {
					return err
				}
			}
			return applyErr
		},
	}
	opts.bind(cmd, true)
	return cmd
}

func confirm(cmd *cobra.Command, skip bool, count int) (bool, error) {
	if skip {
		return true, nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Apply %d remediation action(s)? [y/N] ", count)
	reader := bufio.NewReader(cmd.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return false, fmt.Errorf("cannot read confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}
