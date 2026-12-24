package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/update"
	"github.com/spf13/cobra"
)

const (
	upgradeCheckTimeout    = 30 * time.Second
	upgradeDownloadTimeout = 5 * time.Minute
)

type upgradeDeps struct {
	check       func(ctx context.Context, currentVersion string) (*update.CheckResult, error)
	executable  func() (string, error)
	hasFileCaps func(path string) bool
	selfUpdate  func(ctx context.Context, result *update.CheckResult, binaryPath string) error
}

func defaultUpgradeDeps() upgradeDeps {
	return upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			return update.NewChecker().Check(ctx, currentVersion)
		},
		executable:  os.Executable,
		hasFileCaps: update.HasFileCaps,
		selfUpdate:  update.SelfUpdate,
	}
}

// NewUpgradeCmd creates the `gtrace upgrade` subcommand.
func NewUpgradeCmd(currentVersion string) *cobra.Command {
	return newUpgradeCmd(currentVersion, defaultUpgradeDeps())
}

func newUpgradeCmd(currentVersion string, deps upgradeDeps) *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade gtrace to the latest version",
		RunE: func(cmd *cobra.Command, args []string) error {
			checkCtx, checkCancel := context.WithTimeout(context.Background(), upgradeCheckTimeout)
			fmt.Fprintln(cmd.OutOrStdout(), "Checking for updates...")
			result, err := deps.check(checkCtx, currentVersion)
			checkCancel()
			if err != nil {
				return fmt.Errorf("update check failed: %w", err)
			}
			if result == nil {
				fmt.Fprintf(cmd.OutOrStdout(), "gtrace %s is already the latest version.\n", currentVersion)
				return nil
			}

			fmt.Fprintf(cmd.OutOrStdout(), "New version available: %s → %s\n", result.CurrentVersion, result.LatestVersion)

			if result.AssetURL == "" {
				fmt.Fprintf(cmd.OutOrStdout(), "No pre-built binary available for your platform.\nVisit %s to download manually.\n", result.ReleaseURL)
				return nil
			}

			if !force {
				fmt.Fprint(cmd.OutOrStdout(), "Upgrade? [y/N] ")
				reader := bufio.NewReader(cmd.InOrStdin())
				answer, _ := reader.ReadString('\n')
				answer = strings.TrimSpace(strings.ToLower(answer))
				if answer != "y" && answer != "yes" {
					fmt.Fprintln(cmd.OutOrStdout(), "Upgrade cancelled.")
					return nil
				}
			}

			binaryPath, err := deps.executable()
			if err != nil {
				return fmt.Errorf("cannot determine binary path: %w", err)
			}
			if resolved, err := filepath.EvalSymlinks(binaryPath); err == nil {
				binaryPath = resolved
			}

			hadCaps := deps.hasFileCaps(binaryPath)

			dlCtx, dlCancel := context.WithTimeout(context.Background(), upgradeDownloadTimeout)
			defer dlCancel()

			fmt.Fprintf(cmd.OutOrStdout(), "Downloading %s...\n", result.AssetName)

			if err := deps.selfUpdate(dlCtx, result, binaryPath); err != nil {
				return fmt.Errorf("upgrade failed: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Successfully upgraded to gtrace %s\n", result.LatestVersion)
			if hadCaps {
				fmt.Fprintf(cmd.OutOrStdout(), "Capabilities were reset. Run: sudo setcap cap_net_raw+ep %s\n", binaryPath)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Skip confirmation prompt")

	return cmd
}
