package trace

import (
	"testing"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func marshalAndParseExtensions(t *testing.T, proto int, msgType icmp.Type, body icmp.MessageBody, mutate func([]byte)) []icmp.Extension {
	t.Helper()

	msg := &icmp.Message{
		Type: msgType,
		Code: 0,
		Body: body,
	}
	raw, err := msg.Marshal(nil)
	if err != nil {
		t.Fatalf("marshal ICMP message: %v", err)
	}
	if mutate != nil {
		mutate(raw)
	}

	parsed, err := icmp.ParseMessage(proto, raw)
	if err != nil {
		t.Fatalf("parse ICMP message: %v", err)
	}

	switch b := parsed.Body.(type) {
	case *icmp.TimeExceeded:
		return b.Extensions
	case *icmp.DstUnreach:
		return b.Extensions
	default:
		t.Fatalf("unexpected ICMP body type %T", parsed.Body)
		return nil
	}
}

func assertMPLSLabels(t *testing.T, got, want []hop.MPLSLabel) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("expected %d labels, got %d (%+v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("label[%d]: expected %+v, got %+v", i, want[i], got[i])
		}
	}
}

func TestConvertExtensions_MPLS(t *testing.T) {
	stack := &icmp.MPLSLabelStack{
		Labels: []icmp.MPLSLabel{
			{Label: 24015, TC: 2, S: false, TTL: 64},
			{Label: 100, TC: 5, S: true, TTL: 1},
		},
	}
	want := []hop.MPLSLabel{
		{Label: 24015, Exp: 2, S: false, TTL: 64},
		{Label: 100, Exp: 5, S: true, TTL: 1},
	}
	origDatagram := make([]byte, 28)

	tests := []struct {
		name  string
		proto int
		typ   icmp.Type
		body  icmp.MessageBody
	}{
		{
			name:  "IPv4 TimeExceeded",
			proto: 1,
			typ:   ipv4.ICMPTypeTimeExceeded,
			body:  &icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{stack}},
		},
		{
			name:  "IPv4 DstUnreach",
			proto: 1,
			typ:   ipv4.ICMPTypeDestinationUnreachable,
			body:  &icmp.DstUnreach{Data: origDatagram, Extensions: []icmp.Extension{stack}},
		},
		{
			name:  "IPv6 TimeExceeded",
			proto: 58,
			typ:   ipv6.ICMPTypeTimeExceeded,
			body:  &icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{stack}},
		},
		{
			name:  "IPv6 DstUnreach",
			proto: 58,
			typ:   ipv6.ICMPTypeDestinationUnreachable,
			body:  &icmp.DstUnreach{Data: origDatagram, Extensions: []icmp.Extension{stack}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exts := marshalAndParseExtensions(t, tc.proto, tc.typ, tc.body, nil)
			labels, ifInfo := convertExtensions(exts)
			assertMPLSLabels(t, labels, want)
			if ifInfo != nil {
				t.Errorf("expected nil InterfaceInfo, got %+v", ifInfo)
			}
		})
	}

	t.Run("nil extensions", func(t *testing.T) {
		labels, ifInfo := convertExtensions(nil)
		if len(labels) != 0 || ifInfo != nil {
			t.Errorf("expected (nil, nil), got (%+v, %+v)", labels, ifInfo)
		}
	})

	t.Run("duplicate MPLS object keeps first", func(t *testing.T) {
		second := &icmp.MPLSLabelStack{
			Labels: []icmp.MPLSLabel{{Label: 999, TC: 0, S: true, TTL: 5}},
		}
		exts := marshalAndParseExtensions(t, 1, ipv4.ICMPTypeTimeExceeded,
			&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{stack, second}}, nil)
		labels, _ := convertExtensions(exts)
		assertMPLSLabels(t, labels, want)
	})
}

func TestConvertExtensions_MPLS_NoLengthField(t *testing.T) {
	stack := &icmp.MPLSLabelStack{
		Labels: []icmp.MPLSLabel{
			{Label: 24015, TC: 1, S: false, TTL: 32},
			{Label: 200, TC: 0, S: true, TTL: 31},
		},
	}
	want := []hop.MPLSLabel{
		{Label: 24015, Exp: 1, S: false, TTL: 32},
		{Label: 200, Exp: 0, S: true, TTL: 31},
	}
	origDatagram := make([]byte, 28)

	tests := []struct {
		name     string
		proto    int
		typ      icmp.Type
		lenIndex int
	}{
		{name: "IPv4", proto: 1, typ: ipv4.ICMPTypeTimeExceeded, lenIndex: 5},
		{name: "IPv6", proto: 58, typ: ipv6.ICMPTypeTimeExceeded, lenIndex: 4},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exts := marshalAndParseExtensions(t, tc.proto, tc.typ,
				&icmp.TimeExceeded{Data: origDatagram, Extensions: []icmp.Extension{stack}},
				func(raw []byte) {
					if raw[tc.lenIndex] == 0 {
						t.Fatalf("expected non-zero length byte at index %d before zeroing", tc.lenIndex)
					}
					raw[tc.lenIndex] = 0
				},
			)
			labels, _ := convertExtensions(exts)
			assertMPLSLabels(t, labels, want)
		})
	}
}

func TestMPLSLabel_String_FormatsCorrectly(t *testing.T) {
	label := hop.MPLSLabel{
		Label: 24015,
		Exp:   0,
		S:     true,
		TTL:   1,
	}

	result := label.String()
	expected := "L=24015 E=0 S=1 TTL=1"

	if result != expected {
		t.Errorf("expected %q, got %q", expected, result)
	}
}
