package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMTUCommand_RequiresTarget(t *testing.T) {
	cmd := NewMTUCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err == nil {
		t.Error("expected error when target is missing")
	}
}

func TestMTUCommand_DryRunParses(t *testing.T) {
	cmd := NewMTUCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestMTUCommand_RejectsTCP(t *testing.T) {
	cmd := NewMTUCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--protocol", "tcp", "--dry-run"})

	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "icmp or udp") {
		t.Errorf("error = %v, want protocol rejection mentioning icmp or udp", err)
	}
}

func TestMTUCommand_ValidatesTraceConfigInDryRun(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"max-hops 0", []string{"example.com", "--max-hops", "0", "--dry-run"}, "max hops"},
		{"max-hops 256", []string{"example.com", "--max-hops", "256", "--dry-run"}, "max hops"},
		{"invalid timeout", []string{"example.com", "--timeout", "bad", "--dry-run"}, "timeout"},
		{"invalid protocol", []string{"example.com", "--protocol", "sctp", "--dry-run"}, "protocol"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := NewMTUCmd()
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tt.args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for %v, got nil", tt.args)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestMTUCmd_IPVersionFlags(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		cmd := NewMTUCmd()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"-4", "8.8.8.8", "--dry-run"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		ipv4, err := cmd.Flags().GetBool("ipv4")
		if err != nil {
			t.Fatalf("GetBool(ipv4) failed: %v", err)
		}
		if !ipv4 {
			t.Error("expected ipv4 flag to be true")
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		cmd := NewMTUCmd()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"-6", "google.com", "--dry-run"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		ipv6, err := cmd.Flags().GetBool("ipv6")
		if err != nil {
			t.Fatalf("GetBool(ipv6) failed: %v", err)
		}
		if !ipv6 {
			t.Error("expected ipv6 flag to be true")
		}
	})

	t.Run("mutually exclusive", func(t *testing.T) {
		cmd := NewMTUCmd()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"-4", "-6", "8.8.8.8", "--dry-run"})

		err := cmd.Execute()
		if err == nil {
			t.Fatal("expected error when both -4 and -6 are specified, got nil")
		}
		if !strings.Contains(err.Error(), "mutually exclusive") {
			t.Errorf("error = %v, want substring %q", err, "mutually exclusive")
		}
	})
}
