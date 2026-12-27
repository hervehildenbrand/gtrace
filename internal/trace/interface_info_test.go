package trace

import (
	"net"
	"testing"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestConvertExtensions_InterfaceInfo(t *testing.T) {
	const attrIfIndex = 1 << 3
	const attrIPAddr = 1 << 2
	const attrName = 1 << 1
	const allAttrs = attrIfIndex | attrIPAddr | attrName

	origDatagram := make([]byte, 28)

	roles := []struct {
		code int
		want string
	}{
		{0, "incoming"},
		{1, "sub-ip"},
		{2, "outgoing"},
		{3, "next-hop"},
	}

	for _, r := range roles {
		t.Run("IPv4 role "+r.want, func(t *testing.T) {
			ip := net.ParseIP("192.0.2.1")
			ext := &icmp.InterfaceInfo{
				Type:      (r.code << 6) | allAttrs,
				Interface: &net.Interface{Index: 3, Name: "eth0"},
				Addr:      &net.IPAddr{IP: ip},
			}
			exts := marshalAndParseExtensions(t, 1, ipv4.ICMPTypeTimeExceeded,
				&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{ext}}, nil)

			labels, ifInfo := convertExtensions(exts)
			if len(labels) != 0 {
				t.Errorf("expected no MPLS labels, got %+v", labels)
			}
			if ifInfo == nil {
				t.Fatal("expected non-nil InterfaceInfo")
			}
			if ifInfo.Name != "eth0" {
				t.Errorf("expected name %q, got %q", "eth0", ifInfo.Name)
			}
			if !ifInfo.IP.Equal(ip) {
				t.Errorf("expected IP %v, got %v", ip, ifInfo.IP)
			}
			if ifInfo.Role != r.want {
				t.Errorf("expected role %q, got %q", r.want, ifInfo.Role)
			}
		})
	}

	t.Run("IPv6 DstUnreach outgoing", func(t *testing.T) {
		ip := net.ParseIP("2001:db8::1")
		ext := &icmp.InterfaceInfo{
			Type:      (2 << 6) | allAttrs,
			Interface: &net.Interface{Index: 3, Name: "eth0"},
			Addr:      &net.IPAddr{IP: ip},
		}
		exts := marshalAndParseExtensions(t, 58, ipv6.ICMPTypeDestinationUnreachable,
			&icmp.DstUnreach{Data: origDatagram, Extensions: []icmp.Extension{ext}}, nil)

		_, ifInfo := convertExtensions(exts)
		if ifInfo == nil {
			t.Fatal("expected non-nil InterfaceInfo")
		}
		if ifInfo.Name != "eth0" {
			t.Errorf("expected name %q, got %q", "eth0", ifInfo.Name)
		}
		if !ifInfo.IP.Equal(ip) {
			t.Errorf("expected IP %v, got %v", ip, ifInfo.IP)
		}
		if ifInfo.Role != "outgoing" {
			t.Errorf("expected role %q, got %q", "outgoing", ifInfo.Role)
		}
	})

	t.Run("MPLS and InterfaceInfo together", func(t *testing.T) {
		stack := &icmp.MPLSLabelStack{
			Labels: []icmp.MPLSLabel{{Label: 42, TC: 0, S: true, TTL: 64}},
		}
		ext := &icmp.InterfaceInfo{
			Type:      (0 << 6) | attrIfIndex | attrName,
			Interface: &net.Interface{Index: 1, Name: "lo0"},
		}
		exts := marshalAndParseExtensions(t, 1, ipv4.ICMPTypeTimeExceeded,
			&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{stack, ext}}, nil)

		labels, ifInfo := convertExtensions(exts)
		assertMPLSLabels(t, labels, []hop.MPLSLabel{{Label: 42, Exp: 0, S: true, TTL: 64}})
		if ifInfo == nil || ifInfo.Name != "lo0" || ifInfo.Role != "incoming" {
			t.Fatalf("unexpected InterfaceInfo: %+v", ifInfo)
		}
	})

	t.Run("nil Interface and nil Addr", func(t *testing.T) {
		// Round-tripped empty object (no attr bits set).
		exts := marshalAndParseExtensions(t, 1, ipv4.ICMPTypeTimeExceeded,
			&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{&icmp.InterfaceInfo{Type: 2 << 6}}}, nil)
		_, ifInfo := convertExtensions(exts)
		if ifInfo != nil {
			t.Errorf("expected nil InterfaceInfo for round-tripped empty object, got %+v", ifInfo)
		}

		// Direct call with nil pointers.
		_, ifInfo = convertExtensions([]icmp.Extension{&icmp.InterfaceInfo{Type: 2 << 6}})
		if ifInfo != nil {
			t.Errorf("expected nil InterfaceInfo for direct empty object, got %+v", ifInfo)
		}
	})

	t.Run("index only without name or addr", func(t *testing.T) {
		ext := &icmp.InterfaceInfo{
			Type:      (0 << 6) | attrIfIndex,
			Interface: &net.Interface{Index: 7},
		}
		exts := marshalAndParseExtensions(t, 1, ipv4.ICMPTypeTimeExceeded,
			&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{ext}}, nil)
		_, ifInfo := convertExtensions(exts)
		if ifInfo != nil {
			t.Errorf("expected nil InterfaceInfo when name and addr are absent, got %+v", ifInfo)
		}
	})

	t.Run("sanitizes control characters in name", func(t *testing.T) {
		ext := &icmp.InterfaceInfo{
			Type:      (0 << 6) | attrIfIndex | attrName,
			Interface: &net.Interface{Index: 5, Name: "eth0\x1b[31m"},
		}
		_, ifInfo := convertExtensions([]icmp.Extension{ext})
		if ifInfo == nil || ifInfo.Name != "eth0[31m" {
			t.Fatalf("expected sanitized name %q, got %+v", "eth0[31m", ifInfo)
		}

		controlOnly := &icmp.InterfaceInfo{
			Type:      (0 << 6) | attrIfIndex | attrName,
			Interface: &net.Interface{Index: 6, Name: "\x00\x07"},
		}
		_, ifInfo = convertExtensions([]icmp.Extension{controlOnly})
		if ifInfo != nil {
			t.Errorf("expected nil InterfaceInfo when name is only control chars, got %+v", ifInfo)
		}
	})
}

func TestInterfaceInfo_Struct(t *testing.T) {
	info := &hop.InterfaceInfo{
		Name: "GigabitEthernet0/1",
		IP:   net.ParseIP("10.0.0.1"),
		Role: "incoming",
	}
	if info.Name != "GigabitEthernet0/1" {
		t.Error("unexpected name")
	}
}
