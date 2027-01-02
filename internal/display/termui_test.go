package display

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeLiveView struct {
	mu        sync.Mutex
	events    []Event
	width     int
	height    int
	frame     string
	completed bool
	err       error
}

func (v *fakeLiveView) HandleEvent(ev Event) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.events = append(v.events, ev)
	switch msg := ev.(type) {
	case ResizeEvent:
		v.width = msg.Width
		v.height = msg.Height
	case KeyEvent:
		if msg.Key == "q" || msg.Key == "ctrl+c" {
			v.frame = "final-quit"
			return true
		}
	case RunDoneMsg:
		v.completed = true
		v.err = msg.Err
		v.frame = "final-done"
		return true
	case string:
		v.frame = msg
	}
	return false
}

func (v *fakeLiveView) View() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.frame
}

func (v *fakeLiveView) Completed() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.completed
}

func (v *fakeLiveView) Err() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.err
}

func TestInlineRenderer_RedrawsInPlace_MovesUpExactPrevLineCount(t *testing.T) {
	var buf bytes.Buffer
	r := NewInlineRenderer(&buf, true)

	// First frame: 4 lines, hides cursor, no cursor-up.
	if err := r.Render("L1\nL2\nL3\nL4", 80, 24); err != nil {
		t.Fatalf("first Render: %v", err)
	}
	first := buf.String()
	if !strings.HasPrefix(first, "\x1b[?25l") {
		t.Errorf("first render should hide cursor, got %q", first)
	}
	if strings.Contains(first, "A\r") {
		t.Errorf("first render should not move cursor up, got %q", first)
	}
	if !strings.Contains(first, "L1\r\nL2\r\nL3\r\nL4") {
		t.Errorf("first render missing content: %q", first)
	}

	// Second frame: 4 lines -> moves up 3 lines (prevLines-1) and clears down.
	buf.Reset()
	if err := r.Render("A1\nA2\nA3\nA4", 80, 24); err != nil {
		t.Fatalf("second Render: %v", err)
	}
	second := buf.String()
	if !strings.HasPrefix(second, "\x1b[3A\r\x1b[J") {
		t.Errorf("second render = %q, want prefix \\x1b[3A\\r\\x1b[J", second)
	}
	if strings.Contains(second, "\x1b[?25l") {
		t.Errorf("second render should not re-emit hide cursor: %q", second)
	}

	// Third frame: shrinks to 2 lines -> still moves up 3 from previous 4-line frame.
	buf.Reset()
	if err := r.Render("B1\nB2", 80, 24); err != nil {
		t.Fatalf("third Render: %v", err)
	}
	third := buf.String()
	if !strings.HasPrefix(third, "\x1b[3A\r\x1b[J") {
		t.Errorf("third render = %q, want prefix \\x1b[3A\\r\\x1b[J", third)
	}

	// Fourth frame: single line -> moves up 1 from previous 2-line frame.
	buf.Reset()
	if err := r.Render("ONE", 80, 24); err != nil {
		t.Fatalf("fourth Render: %v", err)
	}
	fourth := buf.String()
	if !strings.HasPrefix(fourth, "\x1b[1A\r\x1b[J") {
		t.Errorf("fourth render = %q, want prefix \\x1b[1A\\r\\x1b[J", fourth)
	}

	// Finish after single-line frame: uses \r\x1b[J (never \x1b[0A), appends \n and restores cursor.
	buf.Reset()
	if err := r.Finish("F1\nF2", 80, 24); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	fin := buf.String()
	if strings.Contains(fin, "\x1b[0A") {
		t.Errorf("Finish emitted invalid \\x1b[0A: %q", fin)
	}
	if !strings.HasPrefix(fin, "\r\x1b[J") {
		t.Errorf("Finish after 1-line frame = %q, want prefix \\r\\x1b[J", fin)
	}
	if !strings.HasSuffix(fin, "F1\r\nF2\r\n\x1b[?25h") {
		t.Errorf("Finish should print final frame, newline, and show cursor: %q", fin)
	}
}

func TestInlineRenderer_ClipsLongLinesAndTallFrames(t *testing.T) {
	var buf bytes.Buffer
	r := NewInlineRenderer(&buf, true)

	lines := []string{
		"\x1b[32m0123456789abcdefghij\x1b[0m",
		"東京大阪京都名古屋",
		"line3",
		"line4",
		"line5",
		"line6",
		"line7",
		"line8",
		"line9",
		"line10",
	}
	if err := r.Render(strings.Join(lines, "\n"), 10, 6); err != nil {
		t.Fatalf("Render: %v", err)
	}

	rendered := strings.TrimPrefix(buf.String(), "\x1b[?25l")
	outLines := strings.Split(rendered, "\r\n")
	// height=6 -> at most height-1 = 5 lines.
	if len(outLines) != 5 {
		t.Fatalf("clipped line count = %d, want 5 (lines=%q)", len(outLines), outLines)
	}
	for i, l := range outLines {
		if !utf8.ValidString(l) {
			t.Errorf("line %d invalid UTF-8: %q", i, l)
		}
		if w := DisplayWidth(l); w > 10 {
			t.Errorf("line %d DisplayWidth = %d, want <= 10 (%q)", i, w, l)
		}
	}
	if !strings.Contains(outLines[0], "\x1b[0m") {
		t.Errorf("clipped ANSI line must reset SGR: %q", outLines[0])
	}
	if !strings.Contains(StripANSI(outLines[4]), "… +6 more") {
		t.Errorf("overflow indicator = %q, want to contain %q", StripANSI(outLines[4]), "… +6 more")
	}

	// Subsequent redraw must move up exact clipped height (5-1 = 4), never unclipped 9.
	buf.Reset()
	if err := r.Render("short", 10, 6); err != nil {
		t.Fatalf("second Render: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "\x1b[4A\r\x1b[J") {
		t.Errorf("redraw after clipped frame = %q, want prefix \\x1b[4A\\r\\x1b[J", buf.String())
	}
}

func TestInlineRenderer_NonTTY_SkipsIntermediateAndPrintsFinalOnce(t *testing.T) {
	var buf bytes.Buffer
	r := NewInlineRenderer(&buf, false)

	if err := r.Render("frame1\nline2", 80, 24); err != nil {
		t.Fatalf("Render 1: %v", err)
	}
	if err := r.Render("frame2\nline2", 80, 24); err != nil {
		t.Fatalf("Render 2: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("non-TTY Render wrote %q, want empty", buf.String())
	}

	if err := r.Finish("final-1\nfinal-2\n", 80, 24); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	got := buf.String()
	if got != "final-1\nfinal-2\n" {
		t.Errorf("non-TTY Finish wrote %q, want %q", got, "final-1\nfinal-2\n")
	}
	if strings.Contains(got, "\x1b[") {
		t.Errorf("non-TTY Finish emitted ANSI escape: %q", got)
	}
}

func TestDecodeKeyInput_SingleKeysAndEscapeSequences(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		want   string
		wantOK bool
	}{
		{"q", []byte{'q'}, "q", true},
		{"uppercase Q", []byte{'Q'}, "q", true},
		{"ctrl+c", []byte{0x03}, "ctrl+c", true},
		{"p", []byte{'p'}, "p", true},
		{"r", []byte{'r'}, "r", true},
		{"n", []byte{'n'}, "n", true},
		{"e", []byte{'e'}, "e", true},
		{"question mark", []byte{'?'}, "?", true},
		{"h", []byte{'h'}, "h", true},
		{"uppercase H", []byte{'H'}, "h", true},
		{"arrow up CSI", []byte("\x1b[A"), "", false},
		{"arrow down CSI", []byte("\x1b[B"), "", false},
		{"extended CSI", []byte("\x1b[1;5C"), "", false},
		{"SS3 escape seq", []byte("\x1bOP"), "", false},
		{"bare escape", []byte{0x1b}, "esc", true},
		{"empty", nil, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, ok := decodeKeyInput(tt.input)
			if ok != tt.wantOK {
				t.Fatalf("decodeKeyInput(%q) ok = %v, want %v (ev=%+v)", tt.input, ok, tt.wantOK, ev)
			}
			if ok && ev.Key != tt.want {
				t.Errorf("decodeKeyInput(%q).Key = %q, want %q", tt.input, ev.Key, tt.want)
			}
		})
	}
}

func TestRunLive_CompletesWithoutBlockingOnStdin(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	events := make(chan Event, 4)
	events <- "frame-1"
	events <- RunDoneMsg{Err: nil}

	view := &fakeLiveView{}
	var out bytes.Buffer

	done := make(chan error, 1)
	go func() {
		done <- RunLive(&out, pr, view, events)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunLive returned error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("RunLive blocked on unread stdin after RunDoneMsg")
	}

	if got := out.String(); got != "final-done\n" {
		t.Errorf("RunLive output = %q, want %q", got, "final-done\n")
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Errorf("non-TTY RunLive emitted ANSI escapes: %q", out.String())
	}

	// Verify RunDoneMsg error propagation and nil stdin safety.
	wantErr := errors.New("probe failed")
	events2 := make(chan Event, 1)
	events2 <- RunDoneMsg{Err: wantErr}
	view2 := &fakeLiveView{}
	var out2 bytes.Buffer
	if err := RunLive(&out2, nil, view2, events2); !errors.Is(err, wantErr) {
		t.Errorf("RunLive error = %v, want %v", err, wantErr)
	}
	if out2.String() != "final-done\n" {
		t.Errorf("RunLive error output = %q, want %q", out2.String(), "final-done\n")
	}
}

func TestRunLive_PropagatesQuitKeyAndResize(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	events := make(chan Event, 4)
	view := &fakeLiveView{frame: "initial"}
	var out bytes.Buffer

	done := make(chan error, 1)
	go func() {
		done <- RunLive(&out, pr, view, events)
	}()

	events <- ResizeEvent{Width: 120, Height: 30}
	// Give the loop a moment to process ResizeEvent before sending quit key.
	time.Sleep(20 * time.Millisecond)
	if _, err := pw.Write([]byte("q")); err != nil {
		t.Fatalf("write quit key: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunLive returned error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("RunLive did not exit on 'q' keypress")
	}

	view.mu.Lock()
	gotW, gotH := view.width, view.height
	view.mu.Unlock()
	if gotW != 120 || gotH != 30 {
		t.Errorf("view size = (%d, %d), want (120, 30)", gotW, gotH)
	}
	if got := out.String(); got != "final-quit\n" {
		t.Errorf("RunLive output = %q, want %q", got, "final-quit\n")
	}
}

func TestInlineRenderer_NoColorEnvAndDumbTerm_EmitsNoANSIOnTallFrames(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	tallFrame := strings.Join([]string{"l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8"}, "\n")

	t.Run("NO_COLOR=1 suppresses dim overflow indicator", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		t.Setenv("TERM", "xterm-256color")
		var buf bytes.Buffer
		r := NewInlineRenderer(&buf, true)
		if err := r.Render(tallFrame, 40, 5); err != nil {
			t.Fatalf("Render: %v", err)
		}
		if strings.Contains(buf.String(), "\x1b[2m") {
			t.Errorf("NO_COLOR=1 emitted SGR dim escape on tall frame: %q", buf.String())
		}
		if !strings.Contains(buf.String(), "… +5 more") {
			t.Errorf("expected overflow indicator, got %q", buf.String())
		}
	})

	t.Run("explicit color disabled suppresses dim overflow indicator", func(t *testing.T) {
		t.Setenv("NO_COLOR", "")
		t.Setenv("TERM", "xterm-256color")
		var buf bytes.Buffer
		r := NewInlineRenderer(&buf, true)
		r.SetColorEnabled(false)
		if err := r.Render(tallFrame, 40, 5); err != nil {
			t.Fatalf("Render: %v", err)
		}
		if strings.Contains(buf.String(), "\x1b[2m") {
			t.Errorf("SetColorEnabled(false) emitted SGR dim escape on tall frame: %q", buf.String())
		}
	})

	t.Run("isInteractiveTTY rejects TERM=dumb", func(t *testing.T) {
		t.Setenv("TERM", "dumb")
		if isInteractiveTerm(true) {
			t.Error("isInteractiveTerm(true) with TERM=dumb = true, want false")
		}
	})
}

func TestRunLive_NonTTY_SkipsTTYKeyReader(t *testing.T) {
	if shouldStartKeyReader(false, true) {
		t.Error("shouldStartKeyReader(outTTY=false, inTTY=true) = true, want false (must not MakeRaw stdin when stdout is piped)")
	}
	if !shouldStartKeyReader(true, true) {
		t.Error("shouldStartKeyReader(outTTY=true, inTTY=true) = false, want true")
	}
	if !shouldStartKeyReader(false, false) {
		t.Error("shouldStartKeyReader(outTTY=false, inTTY=false) = false, want true (non-TTY test pipes allowed)")
	}
}

func TestRunLive_ClosedStdinAndDevNull_ExitsCleanly(t *testing.T) {
	t.Run("closed file stdin", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		_ = pw.Close()
		_ = pr.Close() // deliberately closed before RunLive

		events := make(chan Event, 1)
		events <- RunDoneMsg{Err: nil}
		var out bytes.Buffer
		if err := RunLive(&out, pr, &fakeLiveView{}, events); err != nil {
			t.Fatalf("RunLive with closed stdin returned error: %v", err)
		}
		if out.String() != "final-done\n" {
			t.Errorf("output = %q, want %q", out.String(), "final-done\n")
		}
	})

	t.Run("dev null stdin", func(t *testing.T) {
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatalf("open %s: %v", os.DevNull, err)
		}
		t.Cleanup(func() { _ = devNull.Close() })

		events := make(chan Event, 1)
		events <- RunDoneMsg{Err: nil}
		var out bytes.Buffer
		if err := RunLive(&out, devNull, &fakeLiveView{}, events); err != nil {
			t.Fatalf("RunLive with /dev/null stdin returned error: %v", err)
		}
		if out.String() != "final-done\n" {
			t.Errorf("output = %q, want %q", out.String(), "final-done\n")
		}
	})
}

func TestRunMTR_NonTTY_PreservesStandardColumnsAndNotes(t *testing.T) {
	events := make(chan Event, 4)
	events <- ProbeResultMsg{
		TTL:          1,
		IP:           []byte{192, 0, 2, 1},
		RTT:          5 * time.Millisecond,
		MTU:          1400,
		MTUBlackhole: true,
		NAT:          true,
	}
	events <- CycleCompleteMsg{Cycle: 1, Reached: true}
	events <- RunDoneMsg{TargetIndex: 0, Err: nil}

	var out bytes.Buffer
	opts := MTROptions{
		DiscoverMTU: true,
		DetectNAT:   true,
	}
	if err := RunMTR(&out, nil, "example.com", "192.0.2.1", opts, events, nil); err != nil {
		t.Fatalf("RunMTR: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "\x1b[") {
		t.Errorf("non-TTY RunMTR emitted ANSI: %q", got)
	}
	for _, want := range []string{"ASN", "Best", "Wrst", "StDv", "Notes", "NAT", "MTU 1400!"} {
		if !strings.Contains(got, want) {
			t.Errorf("non-TTY RunMTR dropped %q (likely forced into narrow 80-col tier):\n%s", want, got)
		}
	}
}
