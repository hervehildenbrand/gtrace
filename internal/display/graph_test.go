package display

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// testTrace builds a TraceResult where each element of hopIPs is the list of
// responding IPs at that TTL (nil element = all-timeout hop).
func testTrace(source, target, targetIP string, reached bool, hopIPs ...[]string) *hop.TraceResult {
	tr := hop.NewTraceResult(target, targetIP)
	tr.Source = source
	tr.ReachedTarget = reached
	for i, ips := range hopIPs {
		h := hop.NewHop(i + 1)
		if len(ips) == 0 {
			h.AddTimeout()
		} else {
			for _, ip := range ips {
				h.AddProbe(net.ParseIP(ip), 10*time.Millisecond)
			}
		}
		tr.AddHop(h)
	}
	return tr
}

func TestBuildGraph_SingleLinearPath_NodesAndEdges(t *testing.T) {
	tr := testTrace("", "dns.example", "8.8.8.8", true,
		[]string{"10.0.0.1"}, []string{"10.0.0.2"}, []string{"8.8.8.8"})

	g := buildGraph([]*hop.TraceResult{tr})

	// source node + 3 hop nodes
	if len(g.nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(g.nodes))
	}
	src := g.nodes["src:0"]
	if src == nil || !src.isSource || src.label != "Local" {
		t.Fatalf("expected synthetic source node labeled Local, got %+v", src)
	}
	for _, want := range [][2]string{
		{"src:0", "10.0.0.1"}, {"10.0.0.1", "10.0.0.2"}, {"10.0.0.2", "8.8.8.8"},
	} {
		if g.edges[want] == nil {
			t.Errorf("missing edge %v -> %v", want[0], want[1])
		}
	}
	tgt := g.nodes["8.8.8.8"]
	if tgt == nil || !tgt.isTarget {
		t.Error("expected 8.8.8.8 to be marked as target")
	}
	if g.nodes["10.0.0.2"].depth != 2 {
		t.Errorf("expected depth 2 for second hop, got %d", g.nodes["10.0.0.2"].depth)
	}
}

func TestBuildGraph_ECMPHop_SiblingNodes(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, []string{"172.16.0.1", "172.16.0.2"}, []string{"9.9.9.9"})

	g := buildGraph([]*hop.TraceResult{tr})

	if g.nodes["172.16.0.1"] == nil || g.nodes["172.16.0.2"] == nil {
		t.Fatal("expected one node per ECMP sibling IP")
	}
	// fan out from hop 1 and reconverge on hop 3
	for _, want := range [][2]string{
		{"10.0.0.1", "172.16.0.1"}, {"10.0.0.1", "172.16.0.2"},
		{"172.16.0.1", "9.9.9.9"}, {"172.16.0.2", "9.9.9.9"},
	} {
		if g.edges[want] == nil {
			t.Errorf("missing edge %v -> %v", want[0], want[1])
		}
	}
}

func TestBuildGraph_ECMPHop_PerIPRTT(t *testing.T) {
	tr := hop.NewTraceResult("t", "9.9.9.9")
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("172.16.0.1"), 10*time.Millisecond)
	h.AddProbe(net.ParseIP("172.16.0.2"), 30*time.Millisecond)
	tr.AddHop(h)

	g := buildGraph([]*hop.TraceResult{tr})

	if got := g.nodes["172.16.0.1"].rtts; len(got) != 1 || got[0] != "10.0ms" {
		t.Errorf("expected per-IP RTT list [10.0ms], got %v", got)
	}
	if got := g.nodes["172.16.0.2"].rtts; len(got) != 1 || got[0] != "30.0ms" {
		t.Errorf("expected per-IP RTT list [30.0ms], got %v", got)
	}
}

func TestBuildGraph_TwoSources_SharedNodeMerged(t *testing.T) {
	a := testTrace("Paris, FR", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})
	b := testTrace("Tokyo, JP", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"10.2.0.2"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})

	g := buildGraph([]*hop.TraceResult{a, b})

	shared := g.nodes["8.8.4.1"]
	if shared == nil {
		t.Fatal("expected shared node 8.8.4.1")
	}
	if !shared.sources[0] || !shared.sources[1] {
		t.Errorf("expected node shared by both sources, got %v", shared.sources)
	}
	if shared.depth != 3 {
		t.Errorf("expected depth = max TTL (3), got %d", shared.depth)
	}
	if g.sourceLabels[0] != "Paris, FR" || g.sourceLabels[1] != "Tokyo, JP" {
		t.Errorf("unexpected source labels %v", g.sourceLabels)
	}
}

func TestBuildGraph_RoutingLoop_UniqueKeys(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", false,
		[]string{"10.0.0.1"}, []string{"10.0.0.2"}, []string{"10.0.0.1"})

	g := buildGraph([]*hop.TraceResult{tr})

	if g.nodes["10.0.0.1"] == nil || g.nodes["10.0.0.1#1"] == nil {
		t.Fatalf("expected loop revisit to get a distinct key, nodes: %d", len(g.nodes))
	}
	if g.edges[[2]string{"10.0.0.2", "10.0.0.1#1"}] == nil {
		t.Error("expected edge to the revisited node's unique key")
	}
}

func TestBuildGraph_TrailingTimeouts_Trimmed(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", false,
		[]string{"10.0.0.1"}, []string{"10.0.0.2"}, nil, nil)

	g := buildGraph([]*hop.TraceResult{tr})

	// src + 2 responding hops only; trailing timeout hops trimmed
	if len(g.nodes) != 3 {
		t.Fatalf("expected trailing timeouts trimmed (3 nodes), got %d", len(g.nodes))
	}
}

func TestBuildGraph_IntermediateTimeout_StarNode(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, nil, []string{"9.9.9.9"})

	g := buildGraph([]*hop.TraceResult{tr})

	n := g.nodes["t:0:2"]
	if n == nil || !n.isTimeout {
		t.Fatal("expected intermediate timeout node t:0:2")
	}
	if g.edges[[2]string{"10.0.0.1", "t:0:2"}] == nil || g.edges[[2]string{"t:0:2", "9.9.9.9"}] == nil {
		t.Error("expected timeout node chained between neighbors")
	}
}

func TestOrderNodes_TopologicalDepthOrder(t *testing.T) {
	a := testTrace("A", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})
	b := testTrace("B", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"10.2.0.2"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})
	g := buildGraph([]*hop.TraceResult{a, b})

	order := orderNodes(g)

	if len(order) != len(g.nodes) {
		t.Fatalf("expected %d nodes in order, got %d", len(g.nodes), len(order))
	}
	pos := map[string]int{}
	for i, k := range order {
		if _, dup := pos[k]; dup {
			t.Fatalf("node %s emitted twice", k)
		}
		pos[k] = i
	}
	for e := range g.edges {
		if pos[e[0]] >= pos[e[1]] {
			t.Errorf("edge %s -> %s violates topological order", e[0], e[1])
		}
	}
	// the first source opens the graph; later sources start their own strands
	if order[0] != "src:0" {
		t.Errorf("expected src:0 first, got %v", order[0])
	}
}

func TestOrderNodes_CrossSourceCycle_Terminates(t *testing.T) {
	// Source A visits X then Y; source B visits Y then X: X->Y and Y->X.
	a := testTrace("A", "t", "9.9.9.9", false,
		[]string{"203.0.113.1"}, []string{"203.0.113.2"})
	b := testTrace("B", "t", "9.9.9.9", false,
		[]string{"203.0.113.2"}, []string{"203.0.113.1"})
	g := buildGraph([]*hop.TraceResult{a, b})

	order := orderNodes(g)

	if len(order) != len(g.nodes) {
		t.Fatalf("expected all %d nodes emitted despite cycle, got %d", len(g.nodes), len(order))
	}
}

func TestGraphRenderer_EmptyResults_ReturnsError(t *testing.T) {
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestGraphRenderer_SingleLinearPath_RendersChain(t *testing.T) {
	tr := testTrace("", "dns.example", "8.8.8.8", true,
		[]string{"10.0.0.1"}, []string{"10.0.0.2"}, []string{"8.8.8.8"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"Path graph to dns.example (8.8.8.8), 1 source",
		"○      Local",
		"●   1  10.0.0.1",
		"●   2  10.0.0.2",
		"◎   3  8.8.8.8",
		"10.0ms",
		"target reached (1/1 sources)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestGraphRenderer_ECMPHop_ForkAndMergeGlyphs(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, []string{"172.16.0.1", "172.16.0.2"}, []string{"9.9.9.9"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "├─╮") {
		t.Errorf("expected fork connector ├─╮ in output:\n%s", out)
	}
	if !strings.Contains(out, "├─╯") {
		t.Errorf("expected merge connector ├─╯ in output:\n%s", out)
	}
	if !strings.Contains(out, "● │   2  172.16.0.1") || !strings.Contains(out, "│ ●   2  172.16.0.2") {
		t.Errorf("expected sibling rows in their own lanes:\n%s", out)
	}
}

func TestGraphRenderer_TwoSources_ConvergenceMarked(t *testing.T) {
	a := testTrace("Paris", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})
	b := testTrace("Tokyo", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"8.8.4.1"}, []string{"8.8.8.8"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "◉   2  8.8.4.1") {
		t.Errorf("expected convergence marker ◉ for shared node:\n%s", out)
	}
	if !strings.Contains(out, "⇐ Paris + Tokyo") {
		t.Errorf("expected convergence annotation with source names:\n%s", out)
	}
	if !strings.Contains(out, "├─╯") {
		t.Errorf("expected merge connector before convergence node:\n%s", out)
	}
	if !strings.Contains(out, "target reached (2/2 sources)") {
		t.Errorf("expected 2/2 summary:\n%s", out)
	}
}

func TestGraphRenderer_ConvergeThenDiverge_ReSplitsLanes(t *testing.T) {
	a := testTrace("A", "t", "9.9.9.9", false,
		[]string{"203.0.113.9"}, []string{"2.2.2.1"})
	b := testTrace("B", "t", "9.9.9.9", false,
		[]string{"203.0.113.9"}, []string{"3.3.3.1"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "◉   1  203.0.113.9") {
		t.Errorf("expected convergence at shared first hop:\n%s", out)
	}
	if !strings.Contains(out, "├─╮") {
		t.Errorf("expected fork connector after convergence (divergence):\n%s", out)
	}
	if !strings.Contains(out, "● │   2  2.2.2.1") || !strings.Contains(out, "●   2  3.3.3.1") {
		t.Errorf("expected diverged nodes in separate lanes:\n%s", out)
	}
}

func TestGraphRenderer_UnreachedTarget_SummaryLine(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", false,
		[]string{"10.0.0.1"}, []string{"10.0.0.2"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if strings.Contains(out, "◎") {
		t.Errorf("expected no target marker when unreached:\n%s", out)
	}
	if !strings.Contains(out, "target not reached") {
		t.Errorf("expected 'target not reached' summary:\n%s", out)
	}
}

func TestGraphRenderer_TimeoutHop_Star(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, nil, []string{"9.9.9.9"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "*   2  (no response)") {
		t.Errorf("expected timeout star row:\n%s", out)
	}
}

func TestGraphRenderer_NoColor_NoANSI(t *testing.T) {
	a := testTrace("Paris", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"8.8.8.8"})
	b := testTrace("Tokyo", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"8.8.8.8"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Error("noColor output must contain no ANSI escape sequences")
	}
}

func TestGraphRenderer_NarrowWidth_TruncatesRows(t *testing.T) {
	tr := testTrace("", "t", "8.8.8.8", true, []string{"10.0.0.1"}, []string{"8.8.8.8"})
	// long enrichment forces truncation
	tr.Hops[0].Enrichment = hop.Enrichment{
		ASN: 64500, ASOrg: "An Extremely Long Organization Name For Testing",
		City: "Somewhereville", Country: "FR", Hostname: "very-long-hostname.example.org",
	}
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)
	r.termWidth = 40

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if w := DisplayWidth(line); w > 40 {
			t.Errorf("line exceeds width 40 (%d): %q", w, line)
		}
	}
	if !strings.Contains(buf.String(), "...") {
		t.Error("expected truncated node text to end with ...")
	}
}

func TestBuildGraph_ConsecutiveTimeouts_Collapsed(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, nil, nil, nil, []string{"9.9.9.9"})

	g := buildGraph([]*hop.TraceResult{tr})

	// src + hop1 + one collapsed timeout node + target
	if len(g.nodes) != 4 {
		t.Fatalf("expected consecutive timeouts collapsed into one node, got %d nodes", len(g.nodes))
	}
	n := g.nodes["t:0:2"]
	if n == nil || n.count != 3 {
		t.Fatalf("expected timeout node spanning 3 hops, got %+v", n)
	}
	if g.edges[[2]string{"t:0:2", "9.9.9.9"}] == nil {
		t.Error("expected collapsed node chained to next responding hop")
	}
}

func TestGraphRenderer_CollapsedTimeouts_ShowCount(t *testing.T) {
	tr := testTrace("", "t", "9.9.9.9", true,
		[]string{"10.0.0.1"}, nil, nil, nil, []string{"9.9.9.9"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(buf.String(), "(no response ×3)") {
		t.Errorf("expected collapsed timeout count in output:\n%s", buf.String())
	}
}

func TestOrderNodes_PathFollowing_ContiguousStrands(t *testing.T) {
	a := testTrace("A", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"10.1.0.2"}, []string{"8.8.8.8"})
	b := testTrace("B", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"10.2.0.2"}, []string{"8.8.8.8"})
	g := buildGraph([]*hop.TraceResult{a, b})

	order := orderNodes(g)

	want := []string{"src:0", "10.1.0.1", "10.1.0.2", "src:1", "10.2.0.1", "10.2.0.2", "8.8.8.8"}
	if len(order) != len(want) {
		t.Fatalf("expected %d nodes, got %d: %v", len(want), len(order), order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("expected contiguous strands %v, got %v", want, order)
		}
	}
}

func TestGraphRenderer_TwoSources_StrandsReadTopToBottom(t *testing.T) {
	a := testTrace("A", "t", "8.8.8.8", true,
		[]string{"10.1.0.1"}, []string{"10.1.0.2"}, []string{"8.8.8.8"})
	b := testTrace("B", "t", "8.8.8.8", true,
		[]string{"10.2.0.1"}, []string{"10.2.0.2"}, []string{"8.8.8.8"})
	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)

	if err := r.Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	// Source A's full path renders as adjacent rows, then B's, then the merge.
	for _, chunk := range []string{
		"○      A\n●   1  10.1.0.1  10.0ms\n●   2  10.1.0.2  10.0ms\n│ ○      B\n│ ●   1  10.2.0.1  10.0ms\n│ ●   2  10.2.0.2  10.0ms\n├─╯\n◎   3  8.8.8.8",
	} {
		if !strings.Contains(out, chunk) {
			t.Errorf("output missing contiguous strand block:\n--- want ---\n%s\n--- got ---\n%s", chunk, out)
		}
	}
}

// flowHop builds a hop whose probes carry ECMP FlowIDs: pairs of (ip, flowID).
func flowHop(ttl int, pairs ...struct {
	ip   string
	flow int
}) *hop.Hop {
	h := hop.NewHop(ttl)
	for _, p := range pairs {
		h.Probes = append(h.Probes, hop.Probe{
			IP: net.ParseIP(p.ip), RTT: 10 * time.Millisecond, FlowID: p.flow,
		})
	}
	return h
}

type flowProbe = struct {
	ip   string
	flow int
}

func TestBuildGraph_FlowIDs_PerFlowEdges(t *testing.T) {
	tr := hop.NewTraceResult("t", "9.9.9.9")
	tr.AddHop(flowHop(1, flowProbe{"10.0.1.1", 1}, flowProbe{"10.0.1.2", 2}))
	tr.AddHop(flowHop(2, flowProbe{"10.0.2.1", 1}, flowProbe{"10.0.2.2", 2}))

	g := buildGraph([]*hop.TraceResult{tr})

	if g.edges[[2]string{"10.0.1.1", "10.0.2.1"}] == nil || g.edges[[2]string{"10.0.1.2", "10.0.2.2"}] == nil {
		t.Error("expected per-flow edges connecting same FlowID across hops")
	}
	if g.edges[[2]string{"10.0.1.1", "10.0.2.2"}] != nil || g.edges[[2]string{"10.0.1.2", "10.0.2.1"}] != nil {
		t.Error("expected NO cross-flow mesh edges when FlowIDs are tracked")
	}
}

func TestBuildGraph_FlowIDs_UnmatchedNodeFallsBackToMesh(t *testing.T) {
	tr := hop.NewTraceResult("t", "9.9.9.9")
	tr.AddHop(flowHop(1, flowProbe{"10.0.1.1", 1}, flowProbe{"10.0.1.2", 2}))
	// hop 2: flow 1 continues; flow 3 appears with no match in hop 1
	tr.AddHop(flowHop(2, flowProbe{"10.0.2.1", 1}, flowProbe{"10.0.2.9", 3}))

	g := buildGraph([]*hop.TraceResult{tr})

	// unmatched new node must still be connected (mesh fallback from all prev)
	if g.edges[[2]string{"10.0.1.1", "10.0.2.9"}] == nil || g.edges[[2]string{"10.0.1.2", "10.0.2.9"}] == nil {
		t.Error("expected unmatched node to fall back to mesh in-edges")
	}
	// unmatched prev node (flow 2 vanished) must keep an out-edge
	if g.edges[[2]string{"10.0.1.2", "10.0.2.1"}] == nil {
		t.Error("expected prev node with vanished flow to fall back to mesh out-edges")
	}
}

func TestGraphRenderer_FlowStrands_RenderContiguously(t *testing.T) {
	tr := hop.NewTraceResult("t", "9.9.9.9")
	tr.TargetIP = "9.9.9.9"
	tr.AddHop(flowHop(1, flowProbe{"10.0.0.1", 1}, flowProbe{"10.0.0.1", 2}))
	tr.AddHop(flowHop(2, flowProbe{"10.0.1.1", 1}, flowProbe{"10.0.1.2", 2}))
	tr.AddHop(flowHop(3, flowProbe{"10.0.2.1", 1}, flowProbe{"10.0.2.2", 2}))
	tr.AddHop(flowHop(4, flowProbe{"9.9.9.9", 1}, flowProbe{"9.9.9.9", 2}))
	tr.ReachedTarget = true

	buf := new(bytes.Buffer)
	r := NewGraphRenderer(buf, true)
	if err := r.Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	// flow 1's two hops adjacent, then flow 2's two hops, then the merge
	want := "● │   2  10.0.1.1  10.0ms\n● │   3  10.0.2.1  10.0ms\n│ ●   2  10.0.1.2  10.0ms\n│ ●   3  10.0.2.2  10.0ms\n├─╯\n◎   4  9.9.9.9"
	if !strings.Contains(out, want) {
		t.Errorf("expected parallel flow strands:\n--- want ---\n%s\n--- got ---\n%s", want, out)
	}
}

func TestBuildGraph_ProbeRTTList_IncludesStars(t *testing.T) {
	tr := hop.NewTraceResult("t", "9.9.9.9")
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 10*time.Millisecond)
	h.AddProbe(net.ParseIP("10.0.0.1"), 20*time.Millisecond)
	h.AddTimeout()
	tr.AddHop(h)

	g := buildGraph([]*hop.TraceResult{tr})

	got := g.nodes["10.0.0.1"].rtts
	want := []string{"10.0ms", "20.0ms", "*"}
	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}
}

func TestGraph_PrivateHopsNotMerged(t *testing.T) {
	a := testTrace("Paris", "t", "203.0.113.50", true,
		[]string{"192.168.1.1"}, []string{"100.64.0.1"}, []string{"169.254.1.1"}, []string{"203.0.113.50"})
	b := testTrace("Tokyo", "t", "203.0.113.50", true,
		[]string{"192.168.1.1"}, []string{"100.64.0.1"}, []string{"169.254.1.1"}, []string{"203.0.113.50"})

	g := buildGraph([]*hop.TraceResult{a, b})

	for _, ip := range []string{"192.168.1.1", "100.64.0.1", "169.254.1.1"} {
		count := 0
		for _, n := range g.nodes {
			if n.label == ip {
				count++
				if len(n.sources) != 1 {
					t.Errorf("private/CGNAT/link-local node %s (%s) merged across sources: %v", n.key, ip, n.sources)
				}
			}
		}
		if count != 2 {
			t.Errorf("expected 2 distinct nodes for %s, got %d", ip, count)
		}
	}

	shared := g.nodes["203.0.113.50"]
	if shared == nil || !shared.sources[0] || !shared.sources[1] {
		t.Fatalf("expected shared public node 203.0.113.50 across both sources, got %+v", shared)
	}

	buf := new(bytes.Buffer)
	if err := NewGraphRenderer(buf, true).Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected render error: %v", err)
	}
	out := buf.String()
	for _, ip := range []string{"192.168.1.1", "100.64.0.1", "169.254.1.1"} {
		if strings.Contains(out, "◉") {
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, ip) && strings.Contains(line, "◉") {
					t.Errorf("private hop %s must not render convergence marker:\n%s", ip, line)
				}
			}
		}
	}
	if !strings.Contains(out, "◎   4  203.0.113.50") {
		t.Errorf("expected shared public target row in output:\n%s", out)
	}

	// Single-source trace keeps private keys unprefixed.
	single := buildGraph([]*hop.TraceResult{a})
	if single.nodes["192.168.1.1"] == nil {
		t.Error("expected single-source private hop key 192.168.1.1 to remain unprefixed")
	}
}

func TestGraph_SiblingKeepsOwnIdentity(t *testing.T) {
	t.Run("single source ECMP sibling has no primary enrichment", func(t *testing.T) {
		tr := hop.NewTraceResult("t", "8.8.8.8")
		h := hop.NewHop(1)
		h.AddProbe(net.ParseIP("8.8.8.8"), 10*time.Millisecond)
		h.AddProbe(net.ParseIP("72.14.237.93"), 12*time.Millisecond)
		h.Enrichment = hop.Enrichment{Hostname: "dns.google", ASN: 15169, ASOrg: "Google LLC"}
		tr.AddHop(h)
		tr.ReachedTarget = true

		g := buildGraph([]*hop.TraceResult{tr})

		if got := g.nodes["8.8.8.8"].enrich.Hostname; got != "dns.google" {
			t.Errorf("primary hostname = %q, want dns.google", got)
		}
		sibling := g.nodes["72.14.237.93"]
		if sibling == nil {
			t.Fatal("missing sibling node 72.14.237.93")
		}
		if sibling.enrich.Hostname != "" || sibling.enrich.ASN != 0 || sibling.enrich.ASOrg != "" {
			t.Errorf("sibling leaked primary enrichment: %+v", sibling.enrich)
		}

		buf := new(bytes.Buffer)
		if err := NewGraphRenderer(buf, true).Render([]*hop.TraceResult{tr}); err != nil {
			t.Fatalf("unexpected render error: %v", err)
		}
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.Contains(line, "72.14.237.93") && (strings.Contains(line, "dns.google") || strings.Contains(line, "AS15169")) {
				t.Errorf("sibling line leaked primary identity: %q", line)
			}
		}
	})

	t.Run("sibling picks up own enrichment from another source", func(t *testing.T) {
		a := hop.NewTraceResult("A", "8.8.8.8")
		ha := hop.NewHop(1)
		ha.AddProbe(net.ParseIP("8.8.8.8"), 10*time.Millisecond)
		ha.AddProbe(net.ParseIP("72.14.237.93"), 12*time.Millisecond)
		ha.Enrichment = hop.Enrichment{Hostname: "dns.google", ASN: 15169, ASOrg: "Google LLC"}
		a.AddHop(ha)

		b := hop.NewTraceResult("B", "8.8.8.8")
		hb := hop.NewHop(1)
		hb.AddProbe(net.ParseIP("72.14.237.93"), 11*time.Millisecond)
		hb.Enrichment = hop.Enrichment{Hostname: "sibling.example", ASN: 15169, ASOrg: "Google LLC"}
		b.AddHop(hb)

		g := buildGraph([]*hop.TraceResult{a, b})

		if got := g.nodes["72.14.237.93"].enrich.Hostname; got != "sibling.example" {
			t.Errorf("sibling hostname = %q, want sibling.example", got)
		}
	})
}

func TestGraph_ReversedPaths_NoDanglingLane(t *testing.T) {
	a := testTrace("A", "t", "8.8.8.8", true,
		[]string{"203.0.113.1"}, []string{"203.0.113.2"}, []string{"8.8.8.8"})
	b := testTrace("B", "t", "8.8.8.8", true,
		[]string{"203.0.113.2"}, []string{"203.0.113.1"}, []string{"8.8.8.8"})

	buf := new(bytes.Buffer)
	if err := NewGraphRenderer(buf, true).Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected render error: %v", err)
	}
	out := buf.String()

	foundTarget := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "8.8.8.8") && strings.Contains(line, "◎") {
			foundTarget = true
			if strings.Contains(line, "│") {
				t.Errorf("target row has dangling lane glyph %q:\n%s", line, out)
			}
		}
	}
	if !foundTarget {
		t.Errorf("target row not found in output:\n%s", out)
	}
}

func TestGraphRenderer_ASOverview_CGNATLabeledPrivate(t *testing.T) {
	tr := testTrace("Local", "t", "8.8.8.8", true,
		[]string{"100.64.0.1"}, []string{"8.8.8.8"})
	tr.Hops[1].Enrichment = hop.Enrichment{ASN: 15169, ASOrg: "GOOGLE"}

	buf := new(bytes.Buffer)
	if err := NewGraphRenderer(buf, true).Render([]*hop.TraceResult{tr}); err != nil {
		t.Fatalf("unexpected render error: %v", err)
	}
	out := buf.String()

	foundOverview := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "○─▶") {
			foundOverview = true
			if !strings.Contains(line, "private") {
				t.Errorf("expected CGNAT hop to render as 'private' in AS overview: %q", line)
			}
			if strings.Contains(line, "?") {
				t.Errorf("CGNAT hop must not render as '?' in AS overview: %q", line)
			}
		}
	}
	if !foundOverview {
		t.Fatalf("AS overview line not found in output:\n%s", out)
	}
}

func TestGraphRenderer_ColorUsesNativeANSI16_AndCJKWidth(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	a := testTrace("東京", "t", "8.8.8.8", true, []string{"10.1.0.1"}, []string{"8.8.8.8"})
	a.Hops[0].Enrichment = hop.Enrichment{
		ASN:      2497,
		ASOrg:    "東京ネットワーク株式会社",
		Hostname: "東京ルータ非常に長いホスト名.example.jp",
	}
	b := testTrace("大阪", "t", "8.8.8.8", true, []string{"10.2.0.1"}, []string{"8.8.8.8"})

	var buf bytes.Buffer
	r := NewGraphRenderer(&buf, false)
	r.termWidth = 44
	if err := r.Render([]*hop.TraceResult{a, b}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	// Native ANSI 16 codes (36 cyan, 33 yellow), zero 256-color (38;5;) escapes.
	if !strings.Contains(out, "\x1b[36m") || !strings.Contains(out, "\x1b[33m") {
		t.Errorf("expected native ANSI 16 source colors (36, 33), got:\n%q", out)
	}
	if strings.Contains(out, "\x1b[38;5;") {
		t.Errorf("graph renderer emitted legacy 256-color ANSI:\n%q", out)
	}
	for i, line := range strings.Split(out, "\n") {
		if w := DisplayWidth(line); w > 44 {
			t.Errorf("line %d DisplayWidth = %d > 44: %q", i, w, StripANSI(line))
		}
	}
}
