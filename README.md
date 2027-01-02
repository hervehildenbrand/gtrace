# gtrace

[![CI](https://github.com/hervehildenbrand/gtrace/actions/workflows/ci.yml/badge.svg)](https://github.com/hervehildenbrand/gtrace/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/hervehildenbrand/gtrace)](https://goreportcard.com/report/github.com/hervehildenbrand/gtrace)
[![Release](https://img.shields.io/github/v/release/hervehildenbrand/gtrace?include_prereleases)](https://github.com/hervehildenbrand/gtrace/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)](https://github.com/hervehildenbrand/gtrace/releases)

Advanced network path analysis tool combining local traceroute with GlobalPing's distributed probe network.

![gtrace demo](demo/gtrace-demo.gif)

## Why gtrace?

| Feature | gtrace | mtr | traceroute |
|---------|--------|-----|------------|
| MPLS label detection | Yes | No | No |
| ECMP/load balancing detection | Yes | No | No |
| Active ECMP probing (Paris-style) | Yes | No | No |
| NAT detection | Yes | No | No |
| Path MTU discovery | Yes | No | No |
| GlobalPing integration | Yes | No | No |
| ASN + geolocation enrichment | Yes | Partial | No |
| IPv4/IPv6 dual-stack | Yes | Yes | Yes |
| MTR-style continuous mode | Yes | Yes | No |
| Latency jitter (StdDev) | Yes | Yes | No |
| JSON/CSV export | Yes | Yes | No |
| MCP server (AI integration) | Yes | No | No |
| Built-in self-update | Yes | No | No |

## Features

- **Multi-Protocol Traceroute**: ICMP, UDP, and TCP probing
- **IPv4/IPv6 Support**: Dual-stack with `-4` and `-6` flags
- **MPLS Detection**: Extract and display MPLS label stacks from ICMP extensions
- **ECMP Detection**: Passive detection of load-balanced paths with multiple IPs per hop
- **Active ECMP Probing**: Paris traceroute-style flow variation to actively discover ECMP paths
- **NAT Detection**: Identify NAT devices along the path via response TTL analysis
- **Path MTU Discovery**: Active per-hop MTU discovery (tracepath-style) with PMTUD black-hole detection
- **Rich Enrichment**: ASN lookup, reverse DNS, geolocation, IX detection
- **MTR Mode**: Lightweight inline continuous monitoring that preserves scrollback, adapts columns to terminal width, uses terminal-native semantic colors (dark and light theme safe), and tracks latency jitter (StdDev)
- **GlobalPing Integration**: Run traces from 500+ global probe locations
- **Export Formats**: JSON, CSV, and text output
- **MCP Server**: Expose all tools to AI assistants (Claude Code, Cursor, etc.) via Model Context Protocol

## Installation

### Precompiled Binaries

Download the latest release for your platform from the [Releases page](https://github.com/hervehildenbrand/gtrace/releases).

Available for Linux and macOS 13 or later (amd64 and arm64; built with Go 1.27.5).

```bash
# Linux amd64
VERSION=$(curl -sI https://github.com/hervehildenbrand/gtrace/releases/latest | grep -i location | sed 's/.*tag\/v//' | tr -d '\r')
curl -LO "https://github.com/hervehildenbrand/gtrace/releases/download/v${VERSION}/gtrace_${VERSION}_linux_amd64.tar.gz"
tar xzf "gtrace_${VERSION}_linux_amd64.tar.gz"
sudo mv gtrace /usr/local/bin/

# macOS Apple Silicon
VERSION=$(curl -sI https://github.com/hervehildenbrand/gtrace/releases/latest | grep -i location | sed 's/.*tag\/v//' | tr -d '\r')
curl -LO "https://github.com/hervehildenbrand/gtrace/releases/download/v${VERSION}/gtrace_${VERSION}_darwin_arm64.tar.gz"
tar xzf "gtrace_${VERSION}_darwin_arm64.tar.gz"
sudo mv gtrace /usr/local/bin/
```

### From Source

```bash
go install github.com/hervehildenbrand/gtrace/cmd/gtrace@latest
```

### Build Locally

```bash
git clone https://github.com/hervehildenbrand/gtrace.git
cd gtrace
go build -o gtrace ./cmd/gtrace
```

## Quick Start

```bash
# Basic ICMP traceroute
sudo gtrace 8.8.8.8 --simple

# UDP traceroute with ECMP detection
sudo gtrace cloudflare.com --simple --protocol udp --packets 6

# Active ECMP probing (Paris traceroute-style)
sudo gtrace cloudflare.com --simple --protocol udp --ecmp-flows 8

# TCP traceroute to specific port
sudo gtrace example.com --simple --protocol tcp --port 443

# NAT detection
sudo gtrace 8.8.8.8 --simple --detect-nat

# Path MTU discovery (per-hop, with black-hole detection)
sudo gtrace mtu 8.8.8.8

# MTR-style continuous monitoring
sudo gtrace 8.8.8.8

# Compare local and remote traces
sudo gtrace 8.8.8.8 --compare --from "New York;London"

# Visual path graph (git-log style DAG): paths from multiple probes
# converging toward the destination, convergence points highlighted
gtrace 8.8.8.8 --graph --from "Paris;Frankfurt;Tokyo"

# Path graph of the local trace (shows ECMP forks)
sudo gtrace 8.8.8.8 --graph

# IPv6 traceroute
sudo gtrace -6 google.com --simple

# Compare IPv6 local vs remote
sudo gtrace -6 google.com --compare --from Paris
```

## Usage

Running bare `gtrace` with no arguments (or `gtrace --help` / `gtrace <subcommand> --help`) prints grouped help using the unified terminal layout and exits `0` (ANSI colors are automatically disabled when piped, with `NO_COLOR`, or `TERM=dumb`).

### Basic Options

| Flag | Description | Default |
|------|-------------|---------|
| `-4, --ipv4` | Force IPv4 only | false |
| `-6, --ipv6` | Force IPv6 only | false |
| `--protocol` | Protocol: icmp, udp, tcp | icmp |
| `--port` | Target port (TCP/UDP) | 80 (TCP) / 33434 (UDP) |
| `--max-hops` | Maximum TTL | 30 |
| `--packets` | Probes per hop | 3 |
| `--timeout` | Per-hop timeout | 500ms |
| `--simple` | Single-shot trace output (non-interactive) | false |
| `--no-color` | Disable ANSI colors across all standalone modes and subcommands (also auto-disabled when piped, with `NO_COLOR`, or `TERM=dumb`) | false |
| `--graph` | Render path graph after a single-shot trace | false |
| `-D, --decode` | Decode transport headers from ICMP error bodies | false |
| `--dry-run` | Validate args without running trace | false |

Deprecated flags kept runnable with warnings: `--view` (compare mode automatically picks unified table vs stacked boxes), `-v, --verbose` (no effect), `--download-db`, and `--db-status` (local MaxMind GeoIP lookup is not implemented).

### Detection & Discovery

| Flag | Description | Default |
|------|-------------|---------|
| `--detect-nat` | Enable NAT detection via TTL analysis | false |
| `--ecmp-flows` | ECMP flow variations per hop (0=disabled, icmp/udp only) | 0 |
| `--mtu` | Active per-hop Path MTU Discovery with black-hole detection (icmp/udp) | false |
| `--probe-size` | Total IP packet size in bytes (including IP and transport headers; UDP ECMP varies length for late-reply matching, capped at 1500 bytes when growing would exceed it) | 64 |

`--discover-mtu` remains as a deprecated alias for `--mtu`.

### MTR Mode

| Flag | Description | Default |
|------|-------------|---------|
| `--interval` | Interval between cycles (MTR default 1s, monitor default 10s) | 1s |
| `--cycles` | Number of cycles (0=infinite); exits after N cycles and prints the final table (rejected with `--simple`, `--monitor`, `--graph`, `--compare`, `--from`, or `-o`) | 0 |

### Monitoring Mode

| Flag | Description | Default |
|------|-------------|---------|
| `--monitor` | Continuous monitoring mode (single local target only) | false |
| `--alert-latency` | Alert on latency threshold crossing (e.g., `100ms`), including cycle 1 | "" |
| `--alert-loss` | Alert on packet loss threshold crossing (e.g., `5%`), including cycle 1 | "" |

Monitor mode uses `--interval` with a default of `10s` when omitted, and fires threshold alerts once per crossing until recovery.

Live MTR renders inline below your command without wiping scrollback and leaves the final table behind on exit. Columns adapt automatically to terminal width (`<96` narrow, `96–135` standard, `>=136` wide with AS organization and location), and multi-target split view stacks targets vertically when panes would fall below 46 columns.

**Keyboard shortcuts in MTR mode (single-target and split-pane):**
- `p` - Pause/Resume probing (shows `⏸ paused`)
- `r` - Reset statistics and cycle counter (keeps cached hostnames)
- `n` - Cycle `host:dns` / `host:ip` / `host:both` display modes
- `e` - Expand/collapse ECMP sub-rows
- `?` / `h` - Toggle inline help and color legend (`Esc` to close; probing continues in the background)
- `q` - Quit

MTR rows display terminal-native semantic colors (`<50ms` green, `50–150ms` yellow, `>=150ms` red) and compact diagnostic notes including `NAT`, `MPLS`, `RL?`, `ECMP×N`, and `MTU N` (`MTU N!` for a PMTUD black hole).

### GlobalPing Integration

| Flag | Description |
|------|-------------|
| `--from` | Probe locations (max 5). Separate multiple locations with `;` (e.g., `"Paris;Tokyo;DE"` or `"Paris;city:Tokyo,asn:AS2497"`). Plain comma-separated locations still work when no structured filter is used |
| `--compare` | Compare local trace with remote probes (cannot be combined with `--monitor`) |
| `--no-local` | Skip local trace, compare remote locations only (requires `--from` with 2+ locations) |
| `--api-key` | GlobalPing API key for higher rate limits (also supported on `gtrace probes`, with `GLOBALPING_API_KEY` env fallback on `probes` and `mcp`) |

When using `--from`, only explicitly set `--port` (TCP/UDP) and `--packets` (MTR, 1-16) are sent so GlobalPing uses its own defaults otherwise. Unsupported or conflicting combinations are rejected upfront: `--monitor` with `--from`/`--compare`/`--no-local`, multiple targets with `--from`/`--simple`/`--monitor`/`-o`, explicit `--max-hops` with `--from`, explicit `--packets` with `--from --simple`, and `-4`/`-6` conflicting with an IP literal target or DNS resolver.

Use `gtrace probes` to discover probes; `--tag` uses case-insensitive substring matching (for example, `--tag datacenter` matches `datacenter-network`, alongside `eyeball-network`). For `gtrace dns --resolver`, use a non-blacklisted resolver such as `8.8.8.8` (GlobalPing blocks `1.1.1.1`). Failed remote ping and DNS probes display `Status: failed` with the probe's failure output.

### Export

| Flag | Description |
|------|-------------|
| `-o, --output` | Export to file (format auto-detected from extension); supported in single, `--from`, `--graph`, and `--compare` modes, exporting all probe traces |
| `--format` | Explicit format: `json`, `csv`, `text` (or `txt`), validated upfront before tracing or touching an existing `-o` file |

### Enrichment

| Flag | Description |
|------|-------------|
| `--offline` | Disable network enrichment lookups (ASN, GeoIP, rDNS) while keeping local IX prefix lookup with zero network traffic |
| `--db-status` | Deprecated: local MaxMind GeoIP lookup is not implemented; `--offline` keeps local IX lookup only |
| `--download-db` | Deprecated: local MaxMind GeoIP lookup is not implemented; online enrichment is used by default |

### Subcommands

| Command | Description |
|---------|-------------|
| `gtrace mtu <target>` | Per-hop Path MTU Discovery (`--protocol icmp\|udp`, `-4`/`-6`, `--max-hops`, `--timeout`, `-o`, `--offline`, `--no-color`) |
| `gtrace probes [keyword]` | Discover GlobalPing probes (`--country`, `--city`, `--asn`, `--network`, `--tag`, `--limit`, `--api-key`, `--json`, `--no-color`) |
| `gtrace ping <target>` | Distributed ICMP/TCP ping via GlobalPing (`--from`, `--protocol`, `--port`, `--packets`, `-4`/`-6`, `--api-key`, `--json`, `--no-color`) |
| `gtrace dns <domain>` | Distributed DNS lookup via GlobalPing (`--from`, `--type`, `--resolver`, `--port`, `--protocol`, `--trace`, `-4`/`-6`, `--api-key`, `--json`, `--no-color`) |
| `gtrace info <ip-or-hostname>` | Look up ASN, prefix, country, and rDNS (`-4`/`-6`, `--json`, `--no-color`) |
| `gtrace mcp` | Start MCP server over stdio (`--api-key` or `GLOBALPING_API_KEY`) |
| `gtrace upgrade` | Upgrade gtrace to the latest release (`--force`) |

### Self-Update

gtrace checks for new versions on startup and displays a notification after the trace completes. To upgrade in place:

```bash
gtrace upgrade          # Interactive prompt
gtrace upgrade --force  # Non-interactive
```

`gtrace upgrade` verifies the release asset's SHA-256 digest before installing. On Linux, it prints the `sudo setcap` command if file capabilities were reset during the upgrade.

| Environment Variable | Description |
|---------------------|-------------|
| `GTRACE_NO_UPDATE_CHECK=1` | Disable the automatic update check on startup |

## Examples

### Detect MPLS Labels

```bash
sudo gtrace www.internet2.edu --simple
```

Output shows MPLS labels on backbone hops:
```
 8  129.250.2.106                             AS2914   202.00ms                  MPLS L=309833
 9  129.250.6.6                               AS2914   79.00ms                   MPLS L=36001
```

### Detect Load Balancing (ECMP)

```bash
# Passive detection: send multiple probes and observe path divergence
sudo gtrace cloudflare.com --simple --protocol udp --packets 8

# Active probing: Paris traceroute-style flow variation
sudo gtrace google.com --simple --protocol udp --ecmp-flows 8
```

Multiple IPs at the same hop indicate ECMP:
```
 6  72.14.202.232 72.14.205.190 193.251.255.104 72.14.204.184 AS15169  3.44ms
```

### Detect NAT Devices

```bash
sudo gtrace 8.8.8.8 --simple --detect-nat
```

NAT devices are identified by TTL anomalies in ICMP responses:
```
 3  10.0.0.1                                  AS3215   5.42ms 4.89ms 5.01ms      NAT
 7  72.14.236.73                              AS15169  8.21ms 7.98ms 8.44ms      NAT
```

### Path MTU Discovery

```bash
sudo gtrace mtu 8.8.8.8              # dedicated subcommand (accepts -4 / -6)
sudo gtrace mtu -6 google.com        # force IPv6 (mutually exclusive with -4)
sudo gtrace 8.8.8.8 --simple --mtu   # or as a flag on a normal trace
```

Actively discovers each hop's MTU (tracepath-style): probes carry the
Don't Fragment bit starting at the egress interface MTU, and ICMP
Fragmentation Needed / Packet Too Big replies (IPv4 and IPv6) shrink the
probe until the path is measured. Works with `--protocol icmp` (default)
and `udp`; TCP SYN probes have a fixed size and are not supported.

```
 1  192.168.1.1                               priv     0.87ms                    MTU 1500
 2  80.10.255.25                              AS3215   1.57ms                    MTU 1500
 3  10.20.0.1                                 AS3215   5.42ms                    MTU 1400
──────────────────────────────────────────────────────────────────────────────────────────────
✓ Reached 8.8.8.8 in 9 hops  ·  Path MTU: 1400
```

When a hop silently drops oversized packets without sending ICMP feedback
(a PMTUD black hole - the classic cause of hanging TLS handshakes and
stuck downloads), gtrace binary-searches the boundary and flags it:
```
 4  203.0.113.9                                        12.10ms                   MTU 1400 blackhole
```
Live MTR shows the same as a compact `MTU 1400!` marker.

### IPv6 Traceroute

```bash
# Force IPv6
sudo gtrace -6 google.com --simple

# Compare IPv6 paths from different locations
sudo gtrace -6 cloudflare.com --compare --from "Frankfurt;Singapore"
```

### Export to JSON

```bash
sudo gtrace 8.8.8.8 --simple -o trace.json
```

JSON includes full hop data with ASN, geolocation, timing, and detection results:
```json
{
  "target": "8.8.8.8",
  "pathMtu": 1500,
  "hops": [
    {
      "ttl": 1,
      "ip": "192.168.1.1",
      "avgRtt": 0.5,
      "lossPercent": 0,
      "nat": true,
      "mtu": 1500,
      "mtuBlackhole": false
    }
  ]
}
```

`pathMtu` and `mtuBlackhole` appear when MTU discovery ran (`--mtu`).

- **Multi-trace JSON:** exporting more than one trace (for example, `--compare -o compare.json` or multi-location `--from`) wraps them as `{"traces": [...]}` with each trace's `source`, `target`, and `protocol`. Single-trace JSON keeps the top-level object shape above.
- **CSV (12 columns):** `ttl`, `ip`, `hostname`, `asn`, `as_org`, `country`, `city`, `avg_rtt_ms`, `loss_percent`, `mtu`, `mtu_blackhole`, `source`. Multi-trace exports write a single header row followed by every trace's rows.
- **Text:** includes `[MTU:N]` or `[MTU:N blackhole]` on hops with discovered MTU, `Path MTU: N` in the summary when available, and one section per source for multi-trace exports.

### Compare Local vs Remote

```bash
# Compare against a single remote location
sudo gtrace 8.8.8.8 --compare --from Paris

# Compare against multiple remote locations (up to 5)
sudo gtrace 8.8.8.8 --compare --from "Paris;Tokyo"
```

For up to 3 sources, `--compare` renders a unified multi-column table (`# │ ● Local │ ● Paris, FR, OVH SAS │ ...`) with `◉` marking shared routers and semantic latency colors. For 4 or more sources, it renders each source in its own stacked bordered box. Column headers show the actual probe location (e.g., `"Paris, FR, OVH SAS"`). Use `-o` to export all compared traces.

## MCP Server (AI Integration)

gtrace includes a built-in [MCP](https://modelcontextprotocol.io/) server that exposes its tools to AI assistants like Claude Code, Cursor, and other MCP-aware clients.

### Available Tools

| Tool | Description | Needs Root |
|------|-------------|------------|
| `traceroute` | Full traceroute with ASN, geo, MPLS enrichment | Yes |
| `mtr` | MTR report with packet loss and latency stats | Yes |
| `globalping` | Remote traceroute from worldwide probe locations | No |
| `list_probes` | Discover GlobalPing probe locations (filter by country, city, ASN, network, or tag substring) | No |
| `ping` | Distributed ICMP/TCP ping via GlobalPing | No |
| `dns` | Distributed DNS lookup via GlobalPing (all record types, trace mode) | No |
| `asn_lookup` | ASN info for an IP (org, prefix, country) | No |
| `geo_lookup` | Geolocation for an IP (city, coords, timezone) | No |
| `reverse_dns` | Reverse DNS hostname lookup | No |

### Output Formats

Every tool accepts `format: "text"` (default, human-readable) or `format: "json"`, which returns a JSON object in the MCP result's `structuredContent` field. List-shaped tools wrap their arrays under named keys (empty results marshal as `[]`):

- `globalping`: `{"traces": [...]}`
- `ping` and `dns`: `{"results": [...]}`
- `list_probes`: `{"probes": [...]}`

`traceroute` and `globalping` also accept `view: "graph"` to render the visual path graph (forks, merges, per-source strands) instead of the classic table; `view` is ignored when `format` is `json`.

MCP `traceroute` and `mtr` default to port `80` for TCP and `33434` for UDP. MCP `mtr` stops after a 45-second budget and returns partial progress with `reachedTarget` and `truncated` fields in JSON (and summary notes in text when the target is not reached or the budget expires). MCP `globalping` does not accept `max_hops` (GlobalPing does not support configuring max hops), `list_probes` `tag` matches case-insensitive substrings (e.g., `datacenter-network`, `eyeball-network`), and `dns` resolver examples use `8.8.8.8` (GlobalPing blocks `1.1.1.1`). `geo_lookup` returns a tool error for private IPs and lookup failures instead of `0, 0`.

The `traceroute` tool's `discover_mtu` parameter runs active per-hop Path MTU Discovery (icmp/udp only): results include each hop's MTU, PMTUD black-hole flags, and the end-to-end `pathMtu`. GlobalPing probes cannot vary packet size, so the `globalping` tool does not support MTU discovery.

### Setup with Claude Code

```bash
# Add gtrace as an MCP server (requires sudo for traceroute/mtr)
claude mcp add gtrace -- sudo gtrace mcp

# Or without sudo (only lookup + globalping tools will work)
claude mcp add gtrace -- gtrace mcp

# With a GlobalPing API key for higher rate limits
claude mcp add gtrace -- sudo gtrace mcp --api-key YOUR_KEY
```

Restart Claude Code after adding. The tools appear as `mcp__gtrace__traceroute`, `mcp__gtrace__asn_lookup`, etc.

### Setup with Other MCP Clients

Add to your MCP client configuration:

```json
{
  "gtrace": {
    "command": "sudo",
    "args": ["gtrace", "mcp"]
  }
}
```

### Privilege Requirements

- **macOS**: `sudo` is required for traceroute/mtr (raw socket access)
- **Linux**: Either `sudo` or grant the binary `CAP_NET_RAW`:
  ```bash
  sudo setcap cap_net_raw+ep $(which gtrace)
  gtrace mcp  # no sudo needed
  ```
- **Lookup tools** (`asn_lookup`, `geo_lookup`, `reverse_dns`) and **globalping** never need elevated privileges

## Architecture

```
gtrace/
├── cmd/gtrace/          # CLI entry point
├── internal/
│   ├── trace/           # Traceroute engines (ICMP, UDP, TCP)
│   ├── display/         # Inline live MTR and unified terminal renderers
│   ├── enrich/          # ASN, geo, rDNS enrichment
│   ├── export/          # JSON, CSV, text exporters
│   ├── globalping/      # GlobalPing API client
│   ├── mcp/             # MCP server for AI integration
│   ├── monitor/         # Route change detection
│   └── update/          # Auto-update and self-upgrade
└── pkg/hop/             # Hop data structures
```

## Requirements

- Go 1.24+ (to build from source)
- macOS 13 or later (for precompiled macOS binaries)
- Root/sudo privileges for raw socket access

## License

MIT
