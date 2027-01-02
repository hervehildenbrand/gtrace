package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIHelp_RootGroupsAllVisibleFlagsAndSkipsDeprecated(t *testing.T) {
	cmd := SetupCmd("0.19.0")
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--help"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("gtrace --help failed: %v", err)
	}
	if errBuf.Len() != 0 {
		t.Errorf("gtrace --help wrote to stderr: %q", errBuf.String())
	}

	out := outBuf.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("gtrace --help emitted ANSI escapes on non-TTY buffer:\n%q", out)
	}

	for _, want := range []string{
		"gtrace",
		"v0.19.0",
		"────",
		"Usage",
		"Commands",
		"Probing",
		"Live MTR & Display",
		"Diagnostics",
		"Remote (GlobalPing)",
		"Monitoring",
		"Export & Other",
		"Examples",
		"-h, --help",
		"--version",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("root --help missing %q:\n%s", want, out)
		}
	}

	for _, forbidden := range []string{
		"--view",
		"--verbose",
		"--download-db",
		"--db-status",
		"--discover-mtu",
		"no TUI",
		"MTR-style TUI",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("root --help should not contain %q:\n%s", forbidden, out)
		}
	}

	// Dynamic fallback: unrecognized future flags land under "Export & Other".
	cmd2 := SetupCmd("0.19.0")
	cmd2.Flags().Bool("future-flag", false, "Hypothetical future option")
	var out2 bytes.Buffer
	cmd2.SetOut(&out2)
	cmd2.SetErr(&out2)
	cmd2.SetArgs([]string{"--help"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("gtrace --help with future flag failed: %v", err)
	}
	help2 := out2.String()
	exportIdx := strings.Index(help2, "Export & Other")
	futureIdx := strings.Index(help2, "--future-flag")
	if exportIdx < 0 || futureIdx < 0 || futureIdx < exportIdx {
		t.Errorf("expected --future-flag under 'Export & Other' (exportIdx=%d, futureIdx=%d):\n%s", exportIdx, futureIdx, help2)
	}
}

func TestCLIHelp_AllSubcommandsRenderUnifiedHeader(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantHeader string
	}{
		{"info", []string{"info", "--help"}, "gtrace info"},
		{"ping", []string{"ping", "--help"}, "gtrace ping"},
		{"dns", []string{"dns", "--help"}, "gtrace dns"},
		{"probes", []string{"probes", "--help"}, "gtrace probes"},
		{"mtu", []string{"mtu", "--help"}, "gtrace mtu"},
		{"mcp", []string{"mcp", "--help"}, "gtrace mcp"},
		{"upgrade", []string{"upgrade", "--help"}, "gtrace upgrade"},
		{"completion", []string{"completion", "--help"}, "gtrace completion"},
		{"help dns", []string{"help", "dns"}, "gtrace dns"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := SetupCmd("0.19.0")
			var outBuf, errBuf bytes.Buffer
			cmd.SetOut(&outBuf)
			cmd.SetErr(&errBuf)
			cmd.SetArgs(tc.args)

			if err := cmd.Execute(); err != nil {
				t.Fatalf("%v failed: %v", tc.args, err)
			}
			if errBuf.Len() != 0 {
				t.Errorf("%v wrote to stderr: %q", tc.args, errBuf.String())
			}

			out := outBuf.String()
			if strings.Contains(out, "\x1b[") {
				t.Errorf("%v emitted ANSI escapes on buffer:\n%q", tc.args, out)
			}
			for _, want := range []string{tc.wantHeader, "────", "Usage"} {
				if !strings.Contains(out, want) {
					t.Errorf("%v missing %q:\n%s", tc.args, want, out)
				}
			}
			if tc.name == "completion" {
				if !strings.Contains(out, "gtrace completion <command> [flags]") {
					t.Errorf("completion --help Usage should include '<command>':\n%s", out)
				}
			}
			if tc.name == "dns" || tc.name == "help dns" {
				if !strings.Contains(out, "8.8.8.8") {
					t.Errorf("%v should cite 8.8.8.8:\n%s", tc.args, out)
				}
				if strings.Contains(out, "1.1.1.1") {
					t.Errorf("%v must not cite blacklisted 1.1.1.1:\n%s", tc.args, out)
				}
			}
		})
	}
}

func TestCLIHelp_NoColorFlagAndEnvSuppressColor(t *testing.T) {
	t.Run("--no-color flag wiring across help and error paths", func(t *testing.T) {
		cases := []struct {
			name        string
			args        []string
			wantErr     bool
			wantNoColor bool
		}{
			{"root default", []string{"--help"}, false, false},
			{"root before help", []string{"--no-color", "--help"}, false, true},
			{"root after help", []string{"--help", "--no-color"}, false, true},
			{"subcmd before help", []string{"dns", "--no-color", "--help"}, false, true},
			{"root error with flag", []string{"--no-color", "--simple"}, true, true},
			{"subcmd error with flag", []string{"info", "--no-color"}, true, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmd := SetupCmd("0.19.0")
				var outBuf, errBuf bytes.Buffer
				cmd.SetOut(&outBuf)
				cmd.SetErr(&errBuf)
				cmd.SetArgs(tc.args)

				executedCmd, err := cmd.ExecuteC()
				if tc.wantErr && err == nil {
					t.Fatalf("%v expected error, got nil", tc.args)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("%v unexpected error: %v", tc.args, err)
				}
				if got := flagBoolValue(executedCmd, "no-color"); got != tc.wantNoColor {
					t.Errorf("%v flagBoolValue(executedCmd, \"no-color\") = %v, want %v", tc.args, got, tc.wantNoColor)
				}
				if strings.Contains(outBuf.String(), "\x1b[") {
					t.Errorf("%v emitted ANSI escapes:\n%q", tc.args, outBuf.String())
				}
			})
		}
	})

	t.Run("NO_COLOR=1 env", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		cmd := SetupCmd("0.19.0")
		var outBuf bytes.Buffer
		cmd.SetOut(&outBuf)
		cmd.SetErr(&outBuf)
		cmd.SetArgs([]string{"--help"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("NO_COLOR=1 --help failed: %v", err)
		}
		if strings.Contains(outBuf.String(), "\x1b[") {
			t.Errorf("NO_COLOR=1 --help emitted ANSI escapes:\n%q", outBuf.String())
		}
	})

	t.Run("TERM=dumb env", func(t *testing.T) {
		t.Setenv("TERM", "dumb")
		cmd := SetupCmd("0.19.0")
		var outBuf bytes.Buffer
		cmd.SetOut(&outBuf)
		cmd.SetErr(&outBuf)
		cmd.SetArgs([]string{"--help"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("TERM=dumb --help failed: %v", err)
		}
		if strings.Contains(outBuf.String(), "\x1b[") {
			t.Errorf("TERM=dumb --help emitted ANSI escapes:\n%q", outBuf.String())
		}
	})
}

func TestCLIError_SilencesCobraDuplicateOutputAndFormatsOnce(t *testing.T) {
	cases := []struct {
		args        []string
		wantCmdPath string
	}{
		{[]string{"--simple"}, "gtrace"},
		{[]string{"--bogus-flag"}, "gtrace"},
		{[]string{"info"}, "gtrace info"},
		{[]string{"dns", "--bogus-flag"}, "gtrace dns"},
		{[]string{"mtu"}, "gtrace mtu"},
	}

	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			cmd := SetupCmd("0.19.0")
			var outBuf, errBuf bytes.Buffer
			cmd.SetOut(&outBuf)
			cmd.SetErr(&errBuf)
			cmd.SetArgs(tc.args)

			executedCmd, err := cmd.ExecuteC()
			if err == nil {
				t.Fatalf("%v expected error, got nil", tc.args)
			}
			if outBuf.Len() != 0 {
				t.Errorf("%v Cobra wrote to stdout on error: %q", tc.args, outBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Errorf("%v Cobra wrote to stderr on error (duplicate output): %q", tc.args, errBuf.String())
			}

			var formatted bytes.Buffer
			formatCLIError(&formatted, executedCmd, err)
			got := formatted.String()

			if strings.Contains(got, "\x1b[") {
				t.Errorf("formatCLIError emitted ANSI escapes on buffer: %q", got)
			}
			if count := strings.Count(got, "Error: "); count != 1 {
				t.Errorf("expected exactly 1 'Error: ' prefix, got %d:\n%s", count, got)
			}
			wantHint := "Run '" + tc.wantCmdPath + " --help' for usage."
			if count := strings.Count(got, wantHint); count != 1 {
				t.Errorf("expected exactly 1 hint %q, got %d:\n%s", wantHint, count, got)
			}
			lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
			if len(lines) != 2 {
				t.Errorf("expected 2 lines (error + hint), got %d:\n%s", len(lines), got)
			}
		})
	}
}
