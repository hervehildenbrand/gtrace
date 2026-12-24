package hop

import "net"

// Unreach holds display, description, and export representations of an ICMP
// or ICMPv6 Destination Unreachable code.
type Unreach struct {
	Indicator string
	Text      string
	Name      string
}

// DecodeUnreach decodes an ICMPv4 or ICMPv6 Destination Unreachable code
// using the responding router's IP to select the address family table.
// A nil IP or IPv4-mapped IPv6 address selects the IPv4 table.
func DecodeUnreach(ip net.IP, code int) Unreach {
	if ip != nil && ip.To4() == nil {
		return decodeUnreachV6(code)
	}
	return decodeUnreachV4(code)
}

func decodeUnreachV4(code int) Unreach {
	switch code {
	case 0:
		return Unreach{Indicator: "[!N]", Text: "network unreachable", Name: "network_unreachable"}
	case 1:
		return Unreach{Indicator: "[!H]", Text: "host unreachable", Name: "host_unreachable"}
	case 2:
		return Unreach{Indicator: "", Text: "protocol unreachable", Name: "protocol_unreachable"}
	case 3:
		return Unreach{Indicator: "[!P]", Text: "port unreachable", Name: "port_unreachable"}
	case 4:
		return Unreach{Indicator: "[!F]", Text: "fragmentation needed", Name: "fragmentation_needed"}
	case 9, 10, 13:
		return Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}
	default:
		return Unreach{}
	}
}

func decodeUnreachV6(code int) Unreach {
	switch code {
	case 0:
		return Unreach{Indicator: "[!N]", Text: "no route", Name: "network_unreachable"}
	case 1:
		return Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}
	case 2:
		return Unreach{Indicator: "[!S]", Text: "beyond scope", Name: "beyond_scope"}
	case 3:
		return Unreach{Indicator: "[!H]", Text: "address unreachable", Name: "host_unreachable"}
	case 4:
		return Unreach{Indicator: "[!P]", Text: "port unreachable", Name: "port_unreachable"}
	case 5:
		return Unreach{Indicator: "[!X]", Text: "source policy failed", Name: "admin_prohibited"}
	case 6:
		return Unreach{Indicator: "[!X]", Text: "reject route", Name: "admin_prohibited"}
	default:
		return Unreach{}
	}
}
