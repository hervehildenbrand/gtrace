package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var rootFlagGroups = []struct {
	Title string
	Names []string
}{
	{
		Title: "Probing",
		Names: []string{"protocol", "port", "max-hops", "packets", "timeout", "ipv4", "ipv6", "probe-size"},
	},
	{
		Title: "Live MTR & Display",
		Names: []string{"interval", "cycles", "simple", "graph", "no-color"},
	},
	{
		Title: "Diagnostics",
		Names: []string{"mtu", "detect-nat", "ecmp-flows", "decode"},
	},
	{
		Title: "Remote (GlobalPing)",
		Names: []string{"from", "compare", "no-local", "api-key"},
	},
	{
		Title: "Monitoring",
		Names: []string{"monitor", "alert-latency", "alert-loss"},
	},
	{
		Title: "Export & Other",
		Names: []string{"output", "format", "offline", "dry-run", "help", "version"},
	},
}

func buildHelpDoc(cmd *cobra.Command) display.HelpDoc {
	cmd.InitDefaultHelpFlag()
	cmd.InitDefaultVersionFlag()

	isRoot := !cmd.HasParent()
	var cmdPath string
	var version string
	if isRoot {
		if v := strings.TrimSpace(cmd.Version); v != "" {
			if v == "dev" {
				version = "dev"
			} else {
				version = "v" + strings.TrimPrefix(v, "v")
			}
		}
	} else {
		cmdPath = strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
	}

	var usage []string
	if cmd.Runnable() || !cmd.HasAvailableSubCommands() {
		usage = append(usage, cmd.UseLine())
	}
	if cmd.HasAvailableSubCommands() {
		usage = append(usage, cmd.CommandPath()+" <command> [flags]")
	}

	var commands []display.HelpCommand
	for _, sub := range cmd.Commands() {
		if sub.IsAvailableCommand() {
			commands = append(commands, display.HelpCommand{
				Name:  sub.Name(),
				Short: sub.Short,
			})
		}
	}

	groups := collectHelpGroups(cmd, isRoot)
	examples := parseHelpExamples(cmd.Example)

	var footer string
	if cmd.HasAvailableSubCommands() {
		footer = fmt.Sprintf("Run '%s <command> --help' for details on a subcommand.", cmd.CommandPath())
	}

	return display.HelpDoc{
		CommandPath: cmdPath,
		Version:     version,
		Summary:     cmd.Short,
		Description: strings.TrimSpace(cmd.Long),
		Usage:       usage,
		Commands:    commands,
		Groups:      groups,
		Examples:    examples,
		Footer:      footer,
	}
}

func collectHelpGroups(cmd *cobra.Command, isRoot bool) []display.HelpGroup {
	visible := make(map[string]display.HelpFlag)
	var order []string

	addFlag := func(f *pflag.Flag) {
		if f.Hidden || f.Deprecated != "" {
			return
		}
		if _, exists := visible[f.Name]; exists {
			return
		}
		visible[f.Name] = flagToHelpFlag(f)
		order = append(order, f.Name)
	}

	cmd.NonInheritedFlags().VisitAll(addFlag)
	cmd.InheritedFlags().VisitAll(addFlag)

	if len(order) == 0 {
		return nil
	}

	if !isRoot {
		flags := make([]display.HelpFlag, 0, len(order))
		for _, name := range order {
			flags = append(flags, visible[name])
		}
		return []display.HelpGroup{{Title: "Flags", Flags: flags}}
	}

	assigned := make(map[string]bool, len(order))
	groups := make([]display.HelpGroup, 0, len(rootFlagGroups))
	for _, spec := range rootFlagGroups {
		var flags []display.HelpFlag
		for _, name := range spec.Names {
			if hf, ok := visible[name]; ok {
				flags = append(flags, hf)
				assigned[name] = true
			}
		}
		groups = append(groups, display.HelpGroup{Title: spec.Title, Flags: flags})
	}

	// Automatically route any unrecognized future flag into "Export & Other".
	var extras []display.HelpFlag
	for _, name := range order {
		if !assigned[name] {
			extras = append(extras, visible[name])
		}
	}
	if len(extras) > 0 && len(groups) > 0 {
		groups[len(groups)-1].Flags = append(groups[len(groups)-1].Flags, extras...)
	}

	nonEmpty := make([]display.HelpGroup, 0, len(groups))
	for _, g := range groups {
		if len(g.Flags) > 0 {
			nonEmpty = append(nonEmpty, g)
		}
	}
	return nonEmpty
}

func flagToHelpFlag(f *pflag.Flag) display.HelpFlag {
	argType, usage := pflag.UnquoteUsage(f)
	isBool := f.Value.Type() == "bool"
	if isBool {
		argType = ""
	}
	def := f.DefValue
	if isBool || def == "" || def == "0" || def == "[]" {
		def = ""
	}
	return display.HelpFlag{
		Short:   f.Shorthand,
		Long:    f.Name,
		ArgType: argType,
		Usage:   usage,
		Default: def,
	}
}

func parseHelpExamples(example string) []display.HelpExample {
	if strings.TrimSpace(example) == "" {
		return nil
	}
	var out []display.HelpExample
	for _, raw := range strings.Split(example, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			cmdPart := strings.TrimSpace(line[:idx])
			commentPart := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[idx:]), "#"))
			out = append(out, display.HelpExample{Command: cmdPart, Comment: commentPart})
			continue
		}
		out = append(out, display.HelpExample{Command: line})
	}
	return out
}

func flagBoolValue(cmd *cobra.Command, name string) bool {
	if cmd == nil {
		return false
	}
	if f := cmd.Flags().Lookup(name); f != nil {
		return f.Value.String() == "true"
	}
	if root := cmd.Root(); root != nil && root != cmd {
		if f := root.Flags().Lookup(name); f != nil {
			return f.Value.String() == "true"
		}
	}
	return false
}

func renderCommandHelp(cmd *cobra.Command, _ []string) {
	noColor := flagBoolValue(cmd, "no-color")
	display.RenderHelp(cmd.OutOrStdout(), buildHelpDoc(cmd), noColor)
}

func silenceCommandTree(cmd *cobra.Command) {
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	for _, sub := range cmd.Commands() {
		silenceCommandTree(sub)
	}
}

func formatCLIError(w io.Writer, cmd *cobra.Command, err error) {
	noColor := flagBoolValue(cmd, "no-color")
	p := display.NewPalette(display.ShouldColor(w, noColor))
	cmdPath := "gtrace"
	if cmd != nil && cmd.CommandPath() != "" {
		cmdPath = cmd.CommandPath()
	}
	fmt.Fprintf(w, "%s %s\n", p.RedBold("Error:"), err.Error())
	fmt.Fprintf(w, "%s\n", p.Dim(fmt.Sprintf("Run '%s --help' for usage.", cmdPath)))
}
