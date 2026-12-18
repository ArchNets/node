package core

import (
	"testing"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/limiter"
)

func TestIPsecPoolCapRejectsSecondNewSA(t *testing.T) {
	const tag = "ipsec-cap-test"
	lim := limiter.AddLimiter("ikev2", tag, []panel.UserInfo{
		{Id: 1, Uuid: "uuid-1"},
		{Id: 2, Uuid: "uuid-2"},
	}, nil, limiter.Limits{MaxClients: 1, Group: "ipsec-cap-test-group"})
	defer limiter.DeleteLimiter(tag)

	core := NewIPsecCore(IPsecConfig{Tag: tag, Mode: "ikev2"})
	core.SetLimiter(lim)
	core.usersByName["u1"] = &IPsecUser{UID: 1, UUID: "uuid-1", Username: "u1"}
	core.usersByName["u2"] = &IPsecUser{UID: 2, UUID: "uuid-2", Username: "u2"}

	sas := []parsedSA{
		{SAKey: tag + ":#1", SAId: "1", Username: "u1", RemoteIP: "198.51.100.1", VirtualIP: "10.10.0.2", InBytes: 100, OutBytes: 100},
		{SAKey: tag + ":#2", SAId: "2", Username: "u2", RemoteIP: "198.51.100.2", VirtualIP: "10.10.0.3", InBytes: 100, OutBytes: 100},
	}
	rejected := core.processSasStats(sas)
	if len(rejected) != 1 || rejected[0].Username != "u2" {
		t.Fatalf("expected second new SA to be rejected at max_clients=1, got %+v", rejected)
	}
}
