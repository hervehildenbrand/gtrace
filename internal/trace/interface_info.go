package trace

import (
	"net"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
)

// convertExtensions extracts the first MPLS label stack (RFC 4950) and the first
// non-empty interface information object (RFC 5837) parsed by x/net/icmp.
func convertExtensions(exts []icmp.Extension) ([]hop.MPLSLabel, *hop.InterfaceInfo) {
	var labels []hop.MPLSLabel
	var ifInfo *hop.InterfaceInfo

	for _, ext := range exts {
		switch e := ext.(type) {
		case *icmp.MPLSLabelStack:
			if len(labels) == 0 {
				labels = convertMPLSLabels(e)
			}
		case *icmp.InterfaceInfo:
			if ifInfo == nil {
				ifInfo = convertInterfaceInfo(e)
			}
		}
	}

	return labels, ifInfo
}

// convertInterfaceInfo converts an x/net/icmp InterfaceInfo (RFC 5837) into hop.InterfaceInfo.
func convertInterfaceInfo(ext *icmp.InterfaceInfo) *hop.InterfaceInfo {
	if ext == nil {
		return nil
	}
	var name string
	if ext.Interface != nil {
		name = hop.CleanText(ext.Interface.Name)
	}
	var ip net.IP
	if ext.Addr != nil {
		ip = ext.Addr.IP
	}
	if name == "" && ip == nil {
		return nil
	}
	var role string
	switch ext.Type >> 6 {
	case 0:
		role = "incoming"
	case 1:
		role = "sub-ip"
	case 2:
		role = "outgoing"
	case 3:
		role = "next-hop"
	}
	return &hop.InterfaceInfo{
		Name: name,
		IP:   ip,
		Role: role,
	}
}
