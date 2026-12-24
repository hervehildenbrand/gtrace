//go:build !windows

package trace

import "testing"

func TestNetRawFromStatus(t *testing.T) {
	tests := []struct {
		name      string
		status    string
		wantHas   bool
		wantKnown bool
	}{
		{"missing cap_net_raw", "Name:\tgtrace\nCapEff:\t00000000a80405fb\n", false, true},
		{"has cap_net_raw", "Name:\tgtrace\nCapEff:\t000001ffffffffff\n", true, true},
		{"space separated", "CapEff: 00000000a80405fb", false, true},
		{"no CapEff line", "Name:\tgtrace\nPid:\t1234\n", false, false},
		{"malformed CapEff", "CapEff:\tnothex\n", false, false},
		{"trailing garbage CapEff", "CapEff:\t000001ffffffffffxyz\n", false, false},
		{"empty value CapEff", "CapEff:\n", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			has, known := netRawFromStatus(tt.status)
			if has != tt.wantHas || known != tt.wantKnown {
				t.Errorf("netRawFromStatus() = (%v, %v), want (%v, %v)", has, known, tt.wantHas, tt.wantKnown)
			}
		})
	}
}
