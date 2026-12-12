// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/arnavsharma990/minder-remediator/internal/engine"
	"github.com/arnavsharma990/minder-remediator/internal/input"
	"github.com/arnavsharma990/minder-remediator/internal/web"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

func newServeCommand() *cobra.Command {
	opts := &options{}
	var (
		addr     string
		open     bool
		planPath string
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Review and apply a plan in a local web UI",
		Long: "Render a plan, then serve a local review page on loopback. The page can apply the plan\n" +
			"with your credentials after an explicit confirmation. The one-time login token is printed\n" +
			"to the terminal and never written to disk. Use --plan to review a saved plan instead of\n" +
			"re-rendering from a rule type.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				plan remediate.Plan
				eng  *remediate.Engine
				err  error
			)

			if planPath != "" {
				plan, err = input.LoadPlan(planPath)
				if err != nil {
					return err
				}
				// A saved plan can be reviewed without credentials. Build an
				// applier only when apply is actually possible; otherwise the
				// UI stays in preview mode with a clear blocker.
				if !engine.RequiresToken(plan) || resolveToken(opts.token) != "" {
					eng, err = engine.BuildApplier(plan, opts.applyOptions())
					if err != nil {
						return err
					}
				}
			} else {
				loaded, loadErr := opts.load()
				if loadErr != nil {
					return loadErr
				}
				eng, err = opts.buildEngine(loaded, false)
				if err != nil {
					return err
				}
				plan, err = eng.Plan(cmd.Context(), loaded.input)
				if err != nil {
					return err
				}
			}

			server, err := web.New(web.Options{
				Plan:          plan,
				Engine:        eng,
				RepoDir:       opts.repoDir,
				APIBase:       opts.apiBase,
				TokenProvided: resolveToken(opts.token) != "",
			})
			if err != nil {
				return err
			}
			listener, err := server.Listen(addr)
			if err != nil {
				return err
			}

			loginURL := server.LoginURL(listener)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n  Review ready: %s\n\n", loginURL)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "  The link is single-use for this process. Press Ctrl+C to stop.")
			if engine.RequiresToken(plan) && resolveToken(opts.token) == "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "  No API token detected: the page can preview, but applying needs --token or GITHUB_TOKEN.")
			}
			if open {
				if err := openBrowser(loginURL); err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "  Could not open a browser automatically: %v\n", err)
				}
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			return server.Serve(ctx, listener)
		},
	}
	opts.bind(cmd, false)
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:0", "Loopback address for the review server")
	cmd.Flags().BoolVar(&open, "open", true, "Open the review page in the default browser")
	cmd.Flags().StringVar(&planPath, "plan", "", "Serve a previously rendered plan JSON file instead of re-rendering")
	return cmd
}

func openBrowser(url string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		command, args = "open", []string{url}
	case "windows":
		command, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		command, args = "xdg-open", []string{url}
	}
	return exec.CommandContext(context.Background(), command, args...).Start()
}
