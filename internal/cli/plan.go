// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/spf13/cobra"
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
			return printPlan(cmd.OutOrStdout(), plan, opts.format)
		},
	}
	opts.bind(cmd, false)
	return cmd
}
