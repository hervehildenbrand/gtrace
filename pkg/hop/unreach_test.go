package hop

import (
	"net"
	"testing"
)

func TestDecodeUnreach(t *testing.T) {
	v4 := net.ParseIP("192.0.2.1")
	v4Mapped := net.ParseIP("::ffff:192.0.2.1")
	v6 := net.ParseIP("2001:db8::1")

	tests := []struct {
		name string
		ip   net.IP
		code int
		want Unreach
	}{
		// IPv4 table
		{"v4 network unreachable", v4, 0, Unreach{Indicator: "[!N]", Text: "network unreachable", Name: "network_unreachable"}},
		{"v4 host unreachable", v4, 1, Unreach{Indicator: "[!H]", Text: "host unreachable", Name: "host_unreachable"}},
		{"v4 protocol unreachable", v4, 2, Unreach{Indicator: "", Text: "protocol unreachable", Name: "protocol_unreachable"}},
		{"v4 port unreachable", v4, 3, Unreach{Indicator: "[!P]", Text: "port unreachable", Name: "port_unreachable"}},
		{"v4 fragmentation needed", v4, 4, Unreach{Indicator: "[!F]", Text: "fragmentation needed", Name: "fragmentation_needed"}},
		{"v4 admin prohibited code 9", v4, 9, Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}},
		{"v4 admin prohibited code 10", v4, 10, Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}},
		{"v4 admin prohibited code 13", v4, 13, Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}},
		{"v4 unknown code", v4, 99, Unreach{}},

		// nil IP and IPv4-mapped IPv6 default to IPv4 table
		{"nil ip uses v4 table", nil, 3, Unreach{Indicator: "[!P]", Text: "port unreachable", Name: "port_unreachable"}},
		{"nil ip unknown code", nil, 99, Unreach{}},
		{"v4-mapped v6 uses v4 table", v4Mapped, 4, Unreach{Indicator: "[!F]", Text: "fragmentation needed", Name: "fragmentation_needed"}},

		// IPv6 table
		{"v6 no route", v6, 0, Unreach{Indicator: "[!N]", Text: "no route", Name: "network_unreachable"}},
		{"v6 admin prohibited", v6, 1, Unreach{Indicator: "[!X]", Text: "admin prohibited", Name: "admin_prohibited"}},
		{"v6 beyond scope", v6, 2, Unreach{Indicator: "[!S]", Text: "beyond scope", Name: "beyond_scope"}},
		{"v6 address unreachable", v6, 3, Unreach{Indicator: "[!H]", Text: "address unreachable", Name: "host_unreachable"}},
		{"v6 port unreachable", v6, 4, Unreach{Indicator: "[!P]", Text: "port unreachable", Name: "port_unreachable"}},
		{"v6 source policy failed", v6, 5, Unreach{Indicator: "[!X]", Text: "source policy failed", Name: "admin_prohibited"}},
		{"v6 reject route", v6, 6, Unreach{Indicator: "[!X]", Text: "reject route", Name: "admin_prohibited"}},
		{"v6 unknown code", v6, 99, Unreach{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DecodeUnreach(tt.ip, tt.code)
			if got != tt.want {
				t.Errorf("DecodeUnreach(%v, %d) = %+v, want %+v", tt.ip, tt.code, got, tt.want)
			}
		})
	}
}
