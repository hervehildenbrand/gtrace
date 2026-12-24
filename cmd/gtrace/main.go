package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/hervehildenbrand/gtrace/internal/update"
	"github.com/spf13/cobra"
)

// Version is set at build time.
var Version = "dev"

// resolveVersion returns the build-injected version when set to a non-dev value,
// otherwise a clean semver module version (e.g. from `go install ...@vX.Y.Z`),
// or "dev" if neither is usable.
func resolveVersion(injected, module string) string {
	if injected != "" && injected != "dev" {
		return injected
	}
	if strings.HasPrefix(module, "v") {
		if v, err := update.ParseVersion(module); err == nil && v.Major >= 0 && v.Minor >= 0 && v.Patch >= 0 {
			return v.String()
		}
	}
	return "dev"
}

func moduleVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return info.Main.Version
}

// SetupCmd creates the root command with all subcommands registered.
func SetupCmd(version string) *cobra.Command {
	cmd := NewRootCmd(version)
	cmd.Version = version
	cmd.AddCommand(NewUpgradeCmd(version))
	cmd.AddCommand(NewInfoCmd())
	cmd.AddCommand(NewMCPCmd())
	cmd.AddCommand(NewProbesCmd())
	cmd.AddCommand(NewMTUCmd())
	cmd.AddCommand(NewPingCmd())
	cmd.AddCommand(NewDNSCmd())
	return cmd
}

func main() {
	Version = resolveVersion(Version, moduleVersion())
	cmd := SetupCmd(Version)

	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
