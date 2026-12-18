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

func TestEngineMultiTargetPoolDialing(t *testing.T) {
	reverseExit := NewEngine(Config{
		TunnelID: 21, Role: "exit", Direction: "reverse", Transport: "reverse-reality", CarrierPort: 443,
		EntryServerIP: "198.51.100.1", EntryServerIPs: []string{"198.51.100.2", "198.51.100.3"},
	})
	ips := reverseExit.targetEntryIPs()
	if len(ips) != 3 || ips[2] != "198.51.100.3" {
		t.Fatalf("expected entry pool dial list, got %+v", ips)
	}
	directEntry := NewEngine(Config{
		TunnelID: 22, Role: "entry", Direction: "direct", Transport: "stealth", CarrierPort: 443,
		ExitServerIP: "203.0.113.1", ExitServerIPs: []string{"203.0.113.2", "203.0.113.3"},
	})
	exitIPs := directEntry.targetDialIPs()
	if len(exitIPs) != 3 || exitIPs[2] != "203.0.113.3" {
		t.Fatalf("expected exit pool dial list, got %+v", exitIPs)
	}
}

func TestEngineUpdatePoolMembersAndDrain(t *testing.T) {
	eng := NewEngine(Config{
		TunnelID: 31, Role: "entry", Direction: "reverse", Transport: "reverse-reality", CarrierPort: 443,
		ExitServerIP: "203.0.113.1", ExitServerIPs: []string{"203.0.113.1"}, PoolManaged: true,
	})
	if !eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 41000}) {
		t.Fatal("initial exit IP should be allowed")
	}
	if eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.2"), Port: 41000}) {
		t.Fatal("unknown exit IP should be rejected")
	}
	eng.UpdatePoolMembers("", nil, "203.0.113.2", []string{"203.0.113.2"}, true)
	if eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 41000}) {
		t.Fatal("removed exit IP must be rejected after live pool update")
	}
	if !eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.2"), Port: 41000}) {
		t.Fatal("new active exit IP should be allowed")
	}
	if !eng.isDraining() {
		t.Fatal("draining state must be applied on live pool update")
	}
	eng.UpdatePoolMembers("", nil, "", nil, false)
	if eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 41000}) {
		t.Fatal("managed pool with empty active set must reject external peers")
	}
}

func TestEngineIsAllowedCarrierPeerEntryPoolDirectListener(t *testing.T) {
	eng := NewEngine(Config{
		TunnelID: 23, Role: "exit", Direction: "direct", Transport: "stealth", CarrierPort: 443,
		EntryServerIP: "198.51.100.1", EntryServerIPs: []string{"198.51.100.2"},
	})
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if !eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP(ip), Port: 41000}) {
			t.Fatalf("expected entry pool peer %s allowed on direct exit listener", ip)
		}
	}
	if eng.isAllowedCarrierPeer(&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 41000}) {
		t.Fatal("non-member IP must be rejected")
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
