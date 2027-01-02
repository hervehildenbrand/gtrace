# gtrace Demo - Full showcase
# Records animated terminal demo for GitHub README (GIF) and social media (MP4)
#
# Usage:
#   vhs demo/gtrace-demo.tape
#
# Prerequisites:
#   - gtrace built and in PATH
#   - sudo access for local traces (ICMP raw sockets)
#   - GlobalPing API access (optional API key for higher rate limits)

Output demo/gtrace-demo.gif
Output demo/gtrace-demo.mp4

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
# Scene 1: Title Card
# ============================================================

Type "# gtrace - Network Path Analysis Beyond traceroute"
Sleep 300ms
Enter
Sleep 2s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 2: Live Inline MTR
# Wide responsive layout with ASN, org, location, sparklines
# ============================================================

Type "sudo gtrace cloudflare.com"
Sleep 300ms
Enter
Sleep 8s

# Toggle display mode: DNS -> IP -> Both
Type "n"
Sleep 2.5s
Type "n"
Sleep 2.5s

# Quit MTR (final table stays cleanly in scrollback)
Type "q"
Sleep 2s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 3: Multi-Target Split-Pane MTR
# Side-by-side live comparison of multiple targets
# ============================================================

Type "# Side-by-side multi-target live MTR"
Sleep 300ms
Enter
Sleep 400ms
Type "sudo gtrace 1.1.1.1 8.8.8.8"
Sleep 300ms
Enter
Sleep 7s
Type "q"
Sleep 2s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 4: Simple Trace with MPLS Detection
# Single-shot aligned table showing backbone MPLS labels
# ============================================================

Type "# Detect MPLS labels on backbone networks"
Sleep 300ms
Enter
Sleep 400ms
Type "sudo gtrace www.internet2.edu --simple --max-hops 12 --packets 2 --timeout 250ms"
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
# Scene 5: Compare Mode - Local vs GlobalPing Probes
# Unified side-by-side path comparison with latency bars
# ============================================================

Type "# Compare your local path vs GlobalPing probes"
Sleep 300ms
Enter
Sleep 400ms
Type "sudo gtrace 8.8.8.8 --compare --from 'New York;Tokyo'"
Sleep 300ms
Enter
Sleep 500ms
Wait@45s /^>$/
Sleep 4s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 6: Path Graph
# AS-level path summary and annotated hop breakdown
# ============================================================

Type "# Visualize AS paths as a graph"
Sleep 300ms
Enter
Sleep 400ms
Type "sudo gtrace 1.1.1.1 --graph --max-hops 12"
Sleep 300ms
Enter
Sleep 500ms
Wait@30s /^>$/
Sleep 3.5s
Hide
Type "clear"
Enter
Sleep 200ms
Show

# ============================================================
# Scene 7: Closing
# ============================================================

Type "# github.com/hervehildenbrand/gtrace"
Sleep 300ms
Enter
Sleep 3s
