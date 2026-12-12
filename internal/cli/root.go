// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package cli implements the minder-remediator command line.
package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Version is the prototype version.
const Version = "0.1.0"

// NewRootCommand builds the command tree.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "minder-remediator",
		Short:         "Preview and apply Minder remediations locally",
		Long:          "minder-remediator renders Minder remediation plans without side effects, then applies them with your own credentials.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newPlanCommand(), newApplyCommand(), newServeCommand(), newVersionCommand())
	return root
}

// Execute runs the root command.
func Execute() error {
	return NewRootCommand().Execute()
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), Version)
		},
	}
}
