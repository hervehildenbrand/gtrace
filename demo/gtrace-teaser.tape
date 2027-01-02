# gtrace Teaser - Short clip
# Quick showcase of inline live MTR + GlobalPing compare for social media
#
# Usage:
#   vhs demo/gtrace-teaser.tape

Output demo/gtrace-teaser.gif
Output demo/gtrace-teaser.mp4

Require gtrace

# -- Terminal appearance --
Set Shell "bash"
Set FontFamily "Menlo"
Set FontSize 16
Set LineHeight 1.2
Set Width 1540
Set Height 840
Set Padding 20
Set Margin 20
Set MarginFill "#1a1a2e"
Set BorderRadius 8
Set WindowBar "Colorful"
Set WindowBarSize 40
Set Theme "Catppuccin Mocha"

# -- Timing --
Set TypingSpeed 40ms
Set Framerate 24
Set PlaybackSpeed 1.0
Set WaitTimeout 60s

Env GTRACE_NO_UPDATE_CHECK "1"

# ============================================================
# Scene 1: Live Inline MTR
# ============================================================

Type "sudo gtrace cloudflare.com"
Sleep 300ms
Enter
Sleep 8s
Type "n"
Sleep 2s
Type "q"
Sleep 1.5s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 2: Compare Local vs GlobalPing Probes
# ============================================================

Type "sudo gtrace 8.8.8.8 --compare --from 'New York;Tokyo'"
Sleep 300ms
Enter
Sleep 500ms
Wait@45s /^>$/
Sleep 3.5s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 3: Closing
# ============================================================

Type "# github.com/hervehildenbrand/gtrace"
Sleep 300ms
Enter
Sleep 3s
