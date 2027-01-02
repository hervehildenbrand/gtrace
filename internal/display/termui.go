package display

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Event represents any input or data message processed by a LiveView.
type Event any

// KeyEvent represents a decoded single-key terminal press.
type KeyEvent struct {
	Key string // "q", "ctrl+c", "p", "r", "n", "e", "?", "h", "esc"
}

// ResizeEvent notifies a LiveView of new terminal dimensions.
type ResizeEvent struct {
	Width  int
	Height int
}

// LiveView is implemented by interactive terminal views driven by RunLive.
type LiveView interface {
	HandleEvent(ev Event) (quit bool)
	View() string
	Completed() bool
	Err() error
}

// InlineRenderer redraws multi-line frames in place on a TTY without using the
// alternate screen buffer, and writes only the final frame on non-TTY outputs.
type InlineRenderer struct {
	w             io.Writer
	isTTY         bool
	colorEnabled  bool
	colorExplicit bool
	prevLines     int
	cursorHidden  bool
}

// NewInlineRenderer creates an InlineRenderer targeting w.
func NewInlineRenderer(w io.Writer, isTTY bool) *InlineRenderer {
	return &InlineRenderer{
		w:     w,
		isTTY: isTTY,
	}
}

// SetColorEnabled overrides ANSI color styling inside InlineRenderer (such as the overflow indicator).
func (r *InlineRenderer) SetColorEnabled(enabled bool) {
	r.colorEnabled = enabled
	r.colorExplicit = true
}

func (r *InlineRenderer) overflowPalette() Palette {
	if r.colorExplicit {
		return NewPalette(r.isTTY && r.colorEnabled && ColorsEnabled())
	}
	return NewPalette(r.isTTY && ColorsEnabled() && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb")
}

func clipANSILine(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if DisplayWidth(s) <= maxWidth {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))
	cur := 0
	ansiOpen := false

	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			start := i
			i += 2
			for i < len(s) {
				c := s[i]
				i++
				if c >= 0x40 && c <= 0x7E {
					break
				}
			}
			seq := s[start:i]
			b.WriteString(seq)
			if seq == "\x1b[0m" || seq == "\x1b[m" {
				ansiOpen = false
			} else {
				ansiOpen = true
			}
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		rw := runeCellWidth(r)
		if cur+rw > maxWidth {
			break
		}
		b.WriteRune(r)
		cur += rw
		i += size
	}

	if ansiOpen {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

func clipFrame(frame string, width, height int, palette Palette) []string {
	trimmed := strings.TrimSuffix(frame, "\n")
	lines := strings.Split(trimmed, "\n")

	if height > 2 && len(lines) > height-1 {
		keep := height - 2
		hidden := len(lines) - keep
		indicator := palette.Dim(fmt.Sprintf("… +%d more", hidden))
		clipped := make([]string, keep+1)
		copy(clipped, lines[:keep])
		clipped[keep] = indicator
		lines = clipped
	}

	if width > 0 {
		for i, line := range lines {
			lines[i] = clipANSILine(line, width)
		}
	}
	return lines
}

// Render redraws frame in place on a TTY. On non-TTY outputs it is a no-op.
func (r *InlineRenderer) Render(frame string, width, height int) error {
	if !r.isTTY {
		return nil
	}
	lines := clipFrame(frame, width, height, r.overflowPalette())
	var buf bytes.Buffer
	if !r.cursorHidden {
		buf.WriteString("\x1b[?25l")
		r.cursorHidden = true
	}
	if r.prevLines > 1 {
		fmt.Fprintf(&buf, "\x1b[%dA\r\x1b[J", r.prevLines-1)
	} else if r.prevLines == 1 {
		buf.WriteString("\r\x1b[J")
	}
	buf.WriteString(strings.Join(lines, "\r\n"))

	_, err := r.w.Write(buf.Bytes())
	r.prevLines = len(lines)
	return err
}

// Finish writes the final frame, appends a trailing newline, and restores
// cursor visibility on a TTY. On non-TTY outputs it writes finalFrame once.
func (r *InlineRenderer) Finish(finalFrame string, width, height int) error {
	if !r.isTTY {
		if finalFrame == "" {
			return nil
		}
		_, err := io.WriteString(r.w, strings.TrimSuffix(finalFrame, "\n")+"\n")
		return err
	}

	lines := clipFrame(finalFrame, width, height, r.overflowPalette())
	var buf bytes.Buffer
	if r.prevLines > 1 {
		fmt.Fprintf(&buf, "\x1b[%dA\r\x1b[J", r.prevLines-1)
	} else if r.prevLines == 1 {
		buf.WriteString("\r\x1b[J")
	}
	buf.WriteString(strings.Join(lines, "\r\n"))
	buf.WriteString("\r\n")
	if r.cursorHidden {
		buf.WriteString("\x1b[?25h")
		r.cursorHidden = false
	}

	_, err := r.w.Write(buf.Bytes())
	r.prevLines = 0
	return err
}

func decodeKeyInput(b []byte) (KeyEvent, bool) {
	if len(b) == 0 {
		return KeyEvent{}, false
	}
	// Bare ESC closes overlays; multi-byte escape sequences (arrows, function keys, etc.) are ignored.
	if b[0] == 0x1b {
		if len(b) == 1 {
			return KeyEvent{Key: "esc"}, true
		}
		return KeyEvent{}, false
	}
	if b[0] == 0x03 {
		return KeyEvent{Key: "ctrl+c"}, true
	}
	if b[0] >= 'A' && b[0] <= 'Z' {
		return KeyEvent{Key: string(b[0] + ('a' - 'A'))}, true
	}
	if b[0] >= 0x20 && b[0] <= 0x7e {
		return KeyEvent{Key: string(b[0])}, true
	}
	return KeyEvent{}, false
}

func startKeyReader(in *os.File) (<-chan KeyEvent, func()) {
	noop := func() {}
	if in == nil {
		return nil, noop
	}
	fi, err := in.Stat()
	if err != nil {
		return nil, noop
	}
	inFd := int(in.Fd())
	isTTY := term.IsTerminal(inFd)
	isPipe := fi.Mode()&os.ModeNamedPipe != 0
	if !isTTY && !isPipe {
		return nil, noop
	}

	var wakeFds [2]int
	if err := unix.Pipe(wakeFds[:]); err != nil {
		return nil, noop
	}

	var oldState *term.State
	if isTTY {
		st, err := term.MakeRaw(inFd)
		if err == nil {
			oldState = st
		}
	}

	keyCh := make(chan KeyEvent, 8)
	stopCh := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		var buf [8]byte
		for {
			fds := []unix.PollFd{
				{Fd: int32(inFd), Events: unix.POLLIN},
				{Fd: int32(wakeFds[0]), Events: unix.POLLIN},
			}
			n, perr := unix.Poll(fds, -1)
			if perr != nil {
				if errors.Is(perr, unix.EINTR) {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			if fds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
				return
			}
			if fds[0].Revents&unix.POLLIN != 0 {
				nr, rerr := unix.Read(inFd, buf[:])
				if rerr != nil {
					if errors.Is(rerr, unix.EINTR) || errors.Is(rerr, unix.EAGAIN) {
						continue
					}
					return
				}
				if nr <= 0 {
					return
				}
				if ev, ok := decodeKeyInput(buf[:nr]); ok {
					select {
					case keyCh <- ev:
					case <-stopCh:
						return
					}
				}
				continue
			}
			if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return
			}
		}
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(stopCh)
			_, _ = unix.Write(wakeFds[1], []byte{1})
			<-done
			_ = unix.Close(wakeFds[0])
			_ = unix.Close(wakeFds[1])
			if oldState != nil {
				_ = term.Restore(inFd, oldState)
			}
			runtime.KeepAlive(in)
		})
	}

	return keyCh, stop
}

func isInteractiveTerm(outIsTTY bool) bool {
	return outIsTTY && os.Getenv("TERM") != "dumb"
}

func shouldStartKeyReader(outTTY, inTTY bool) bool {
	return outTTY || !inTTY
}

// RunLive drives an interactive LiveView inline on out until view signals quit,
// completes, or events closes.
func RunLive(out io.Writer, in *os.File, view LiveView, events <-chan Event) error {
	outIsTTY := false
	if f, ok := out.(interface{ Fd() uintptr }); ok {
		outIsTTY = term.IsTerminal(int(f.Fd()))
	}
	isTTY := isInteractiveTerm(outIsTTY)

	renderer := NewInlineRenderer(out, isTTY)
	if ca, ok := view.(interface{ colorsEnabled() bool }); ok && !ca.colorsEnabled() {
		renderer.SetColorEnabled(false)
	}
	width, height := TermSize(out)
	if isTTY {
		view.HandleEvent(ResizeEvent{Width: width, Height: height})
	}

	var winchCh chan os.Signal
	if isTTY {
		winchCh = make(chan os.Signal, 1)
		signal.Notify(winchCh, syscall.SIGWINCH)
		defer signal.Stop(winchCh)
	}

	keyIn := in
	if in != nil {
		if _, err := in.Stat(); err != nil {
			keyIn = nil
		} else if !shouldStartKeyReader(isTTY, term.IsTerminal(int(in.Fd()))) {
			keyIn = nil
		}
	}
	keyCh, stopKeys := startKeyReader(keyIn)
	defer stopKeys()

	if isTTY {
		_ = renderer.Render(view.View(), width, height)
	}

	drawTick := time.NewTicker(50 * time.Millisecond)
	defer drawTick.Stop()
	secTick := time.NewTicker(time.Second)
	defer secTick.Stop()

	dirty := false
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				goto finish
			}
			if re, isResize := ev.(ResizeEvent); isResize {
				if re.Width > 0 {
					width = re.Width
				}
				if re.Height > 0 {
					height = re.Height
				}
			}
			quit := view.HandleEvent(ev)
			if quit || view.Completed() {
				goto finish
			}
			dirty = true

		case kev, ok := <-keyCh:
			if !ok {
				keyCh = nil
				continue
			}
			quit := view.HandleEvent(kev)
			if quit || view.Completed() {
				goto finish
			}
			_ = renderer.Render(view.View(), width, height)
			dirty = false

		case <-winchCh:
			width, height = TermSize(out)
			if view.HandleEvent(ResizeEvent{Width: width, Height: height}) {
				goto finish
			}
			_ = renderer.Render(view.View(), width, height)
			dirty = false

		case <-drawTick.C:
			if dirty {
				_ = renderer.Render(view.View(), width, height)
				dirty = false
			}

		case <-secTick.C:
			if isTTY {
				_ = renderer.Render(view.View(), width, height)
				dirty = false
			}
		}
	}

finish:
	stopKeys()
	_ = renderer.Finish(view.View(), width, height)
	return view.Err()
}
