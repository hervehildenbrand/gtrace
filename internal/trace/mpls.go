package trace

import (
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
)

// convertMPLSLabels converts an x/net/icmp MPLSLabelStack (RFC 4950) into hop labels.
func convertMPLSLabels(stack *icmp.MPLSLabelStack) []hop.MPLSLabel {
	if stack == nil || len(stack.Labels) == 0 {
		return nil
	}
	labels := make([]hop.MPLSLabel, 0, len(stack.Labels))
	for _, l := range stack.Labels {
		labels = append(labels, hop.MPLSLabel{
			Label: uint32(l.Label),
			Exp:   uint8(l.TC),
			S:     l.S,
			TTL:   uint8(l.TTL),
		})
	}
	return labels
}
