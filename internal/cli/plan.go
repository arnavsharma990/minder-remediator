// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/arnavsharma990/minder-remediator/internal/input"
)

func newPlanCommand() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Render a remediation plan without changing anything",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			loaded, err := opts.load()
			if err != nil {
				return err
			}
			eng, err := opts.buildEngine(loaded, false)
			if err != nil {
				return err
			}

			plan, err := eng.Plan(cmd.Context(), loaded.input)
			if err != nil {
				return err
			}
			if opts.outPath != "" {
				if err := input.SavePlan(opts.outPath, plan); err != nil {
					return err
				}
			}
			if err := printPlan(cmd.OutOrStdout(), plan, opts.format); err != nil {
				return err
			}
			if opts.outPath != "" && opts.format != "json" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Plan written to %s\n", opts.outPath)
			}
			return nil
		},
	}
	opts.bind(cmd, false)
	return cmd
}
