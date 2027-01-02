package display

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func assertHasSGR(t *testing.T, got, wantPrefix string) {
	t.Helper()
	if !strings.HasPrefix(got, wantPrefix) {
		t.Errorf("got %q, want prefix %q", got, wantPrefix)
	}
	if !strings.HasSuffix(got, "\x1b[0m") {
		t.Errorf("got %q, want ANSI reset suffix", got)
	}
}

func TestPalette_Disabled_EmitsNoANSI(t *testing.T) {
	p := NewPalette(false)
	samples := []string{
		p.Bold("x"), p.Dim("x"), p.Rule(10), p.Cyan("x"), p.Green("x"),
		p.Yellow("x"), p.Red("x"), p.RedBold("x"), p.Magenta("x"),
		p.Source(0, "x"), p.StyleRTT(200*time.Millisecond, "200.0"),
		p.StyleLoss(25, false, false, "25.0%"), p.StyleTag("MPLS"),
		RenderHeader(p, "gtrace 8.8.8.8", p.Bold("gtrace")+" 8.8.8.8", "live", p.Green("live"), 40),
	}
	for _, got := range samples {
		if strings.Contains(got, "\x1b[") {
			t.Errorf("disabled palette emitted ANSI: %q", got)
		}
	}
}

func TestPalette_SemanticThresholds(t *testing.T) {
	p := NewPalette(true)
	// RTT: <50ms green (32), 50-150ms yellow (33), >=150ms red (31)
	assertHasSGR(t, p.StyleRTT(12*time.Millisecond, "12.0"), "\x1b[32m")
	assertHasSGR(t, p.StyleRTT(50*time.Millisecond, "50.0"), "\x1b[33m")
	assertHasSGR(t, p.StyleRTT(149*time.Millisecond, "149.0"), "\x1b[33m")
	assertHasSGR(t, p.StyleRTT(150*time.Millisecond, "150.0"), "\x1b[31m")

	// Loss: 0% dim (2), 1-10% yellow (33), >10% RL yellow (33), >10% bold red (1;31), timeout red (31)
	assertHasSGR(t, p.StyleLoss(0, false, false, "0.0%"), "\x1b[2m")
	assertHasSGR(t, p.StyleLoss(5, false, false, "5.0%"), "\x1b[33m")
	assertHasSGR(t, p.StyleLoss(10, false, false, "10.0%"), "\x1b[33m")
	assertHasSGR(t, p.StyleLoss(25, true, false, "25.0%"), "\x1b[33m")
	assertHasSGR(t, p.StyleLoss(25, false, false, "25.0%"), "\x1b[1;31m")
	assertHasSGR(t, p.StyleLoss(100, false, true, "100.0%"), "\x1b[31m")

	// Tags: MPLS magenta (35), NAT & blackhole red (31), ECMP/RL?/FLAP/^TTL yellow (33), neutral MTU dim (2)
	assertHasSGR(t, p.StyleTag("MPLS"), "\x1b[35m")
	assertHasSGR(t, p.StyleTag("MPLS L=100"), "\x1b[35m")
	assertHasSGR(t, p.StyleTag("NAT"), "\x1b[31m")
	assertHasSGR(t, p.StyleTag("MTU 1400!"), "\x1b[31m")
	assertHasSGR(t, p.StyleTag("MTU 1400 blackhole"), "\x1b[31m")
	assertHasSGR(t, p.StyleTag("ECMP×3"), "\x1b[33m")
	assertHasSGR(t, p.StyleTag("RL?"), "\x1b[33m")
	assertHasSGR(t, p.StyleTag("FLAP"), "\x1b[33m")
	assertHasSGR(t, p.StyleTag("^TTL"), "\x1b[33m")
	assertHasSGR(t, p.StyleTag("MTU 1500"), "\x1b[2m")

	// Source color palette sequence: cyan(36), yellow(33), magenta(35), green(32), blue(34), red(31)
	wantSources := []string{"\x1b[36m", "\x1b[33m", "\x1b[35m", "\x1b[32m", "\x1b[34m", "\x1b[31m", "\x1b[36m"}
	for i, want := range wantSources {
		assertHasSGR(t, p.Source(i, "src"), want)
	}
}

func TestShouldColor_HonorsNoColorEnvAndNonTTY(t *testing.T) {
	prev := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(prev) })

	SetColorsEnabled(true)
	if !ColorsEnabled() {
		t.Fatal("ColorsEnabled() = false after SetColorsEnabled(true)")
	}

	var buf bytes.Buffer
	if ShouldColor(&buf, false) {
		t.Error("ShouldColor on non-TTY buffer = true, want false")
	}

	t.Setenv("NO_COLOR", "1")
	if ShouldColor(&buf, false) {
		t.Error("ShouldColor with NO_COLOR=1 = true, want false")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ShouldColor(&buf, false) {
		t.Error("ShouldColor with TERM=dumb = true, want false")
	}

	DisableColors()
	if ColorsEnabled() {
		t.Error("ColorsEnabled() = true after DisableColors()")
	}
	if DefaultPalette().Enabled {
		t.Error("DefaultPalette().Enabled = true after DisableColors()")
	}
	if ShouldColor(&buf, false) {
		t.Error("ShouldColor after DisableColors() = true, want false")
	}
}

func TestTermSizeAndRenderHeader(t *testing.T) {
	var buf bytes.Buffer
	w, h := TermSize(&buf)
	if w != 80 || h != 24 {
		t.Errorf("TermSize(buffer) = (%d, %d), want (80, 24)", w, h)
	}
	if tw := TermWidth(&buf); tw != 80 {
		t.Errorf("TermWidth(buffer) = %d, want 80", tw)
	}

	p := NewPalette(true)
	wide := RenderHeader(p, "gtrace 8.8.8.8", p.Bold("gtrace")+" 8.8.8.8", "live", p.Green("live"), 40)
	if gotW := DisplayWidth(wide); gotW != 40 {
		t.Errorf("DisplayWidth(wide header) = %d, want 40 (plain=%q)", gotW, StripANSI(wide))
	}
	if !strings.HasPrefix(StripANSI(wide), "gtrace 8.8.8.8") || !strings.HasSuffix(StripANSI(wide), "live") {
		t.Errorf("unexpected header layout: %q", StripANSI(wide))
	}

	tight := RenderHeader(p, "gtrace very-long-hostname.example.com (2001:db8::1)", "gtrace very-long-hostname.example.com (2001:db8::1)", "● live 14c", "● live 14c", 30)
	if gotW := DisplayWidth(tight); gotW > 30 {
		t.Errorf("DisplayWidth(tight header) = %d, want <= 30 (plain=%q)", gotW, StripANSI(tight))
	}
}
