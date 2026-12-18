package relay

import (
	"net"
	"testing"
)

func TestDemuxTargetMatchesExitPoolIPs(t *testing.T) {
	target := &DemuxTarget{
		TunnelID:      1,
		ExitServerIP:  "198.51.100.1",
		ExitServerIPs: []string{"198.51.100.2", "198.51.100.3"},
	}
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if !target.matchesPeerIP(ip) {
			t.Fatalf("expected pool member %s to match", ip)
		}
	}
	if target.matchesPeerIP("198.51.100.4") {
		t.Fatal("unexpected match for non-member IP")
	}
	if target.matchesPeerIP("203.0.113.9") {
		t.Fatal("unexpected match for non-member IP")
	}
}

func TestEngineIsAllowedCarrierPeerExitPool(t *testing.T) {
	eng := NewEngine(Config{
		TunnelID:      11,
		Role:          "entry",
		Direction:     "reverse",
		Transport:     "reverse-reality",
		CarrierPort:   443,
		Password:      "pool-secret",
		ExitServerIP:  "198.51.100.1",
		ExitServerIPs: []string{"198.51.100.2", "198.51.100.3"},
	})
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		addr := &net.TCPAddr{IP: net.ParseIP(ip), Port: 41000}
		if !eng.isAllowedCarrierPeer(addr) {
			t.Fatalf("expected %s to be an allowed exit pool peer", ip)
		}
	}
	if eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 41000}) {
		t.Fatal("non-member IP must be rejected")
	}
}
