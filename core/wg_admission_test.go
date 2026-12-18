package core

import (
	"testing"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/limiter"
)

func TestWGAdmissionEnforcesPoolCapAndBlocks(t *testing.T) {
	const tag = "wg-admission-test"
	lim := limiter.AddLimiter("wireguard", tag, []panel.UserInfo{
		{Id: 1, Uuid: "u1"},
		{Id: 2, Uuid: "u2"},
	}, nil, limiter.Limits{MaxClients: 1, Group: "wg-admission-test-group"})
	defer limiter.DeleteLimiter(tag)

	removed := 0
	adm := newWGAdmission(lim, tag, func(pubKey string) error {
		removed++
		return nil
	}, func(pubKey string) error { return nil })

	if !adm.Allow("peer-1", "u1", "198.51.100.1", true) {
		t.Fatal("first peer should be admitted")
	}
	// Same admitted peer/IP must keep working without re-checking capacity.
	if !adm.Allow("peer-1", "u1", "198.51.100.1", true) {
		t.Fatal("already admitted peer should stay allowed")
	}
	if adm.Allow("peer-2", "u2", "198.51.100.2", true) {
		t.Fatal("second peer should be rejected at max_clients=1")
	}
	if removed != 1 {
		t.Fatalf("rejected peer should be removed from the device, removed=%d", removed)
	}
	if !adm.IsBlocked("peer-2") {
		t.Fatal("rejected peer must be marked blocked")
	}
	adm.Forget("peer-2")
	if adm.IsBlocked("peer-2") {
		t.Fatal("Forget must clear blocked state")
	}
}
