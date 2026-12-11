package limiter

import (
	"testing"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/format"
)

// newPoolLimiter builds a limiter with one user, mirroring how a controller creates it.
func newPoolLimiter(tag string, limits Limits) (*Limiter, string) {
	Init()
	users := []panel.UserInfo{{Id: 1, Uuid: "uuid-1"}}
	l := AddLimiter("vless", tag, users, map[int]int{1: 0}, limits)
	return l, format.UserTag(tag, "uuid-1")
}

func TestCheckLimitRejectsNewIPAtMaxClients(t *testing.T) {
	l, tag := newPoolLimiter("vless:90", Limits{MaxClients: 2})

	if _, reject := l.CheckLimit(tag, "1.1.1.1", true); reject {
		t.Fatal("first client must be accepted")
	}
	if _, reject := l.CheckLimit(tag, "2.2.2.2", true); reject {
		t.Fatal("second client must be accepted")
	}
	if _, reject := l.CheckLimit(tag, "3.3.3.3", true); reject != true {
		t.Fatal("third client must be rejected at max_clients=2")
	}
	// Existing clients are never dropped by the cap.
	if _, reject := l.CheckLimit(tag, "1.1.1.1", true); reject {
		t.Fatal("an already-connected IP must keep working at the cap")
	}
}

func TestCheckLimitWithoutMaxClientsNeverRejects(t *testing.T) {
	l, tag := newPoolLimiter("vless:91", Limits{})
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"} {
		if _, reject := l.CheckLimit(tag, ip, true); reject {
			t.Fatalf("ip %s rejected although no max_clients is set", ip)
		}
	}
}

func TestFairShareSplitsBandwidthAcrossActiveIPs(t *testing.T) {
	l, tag := newPoolLimiter("vless:92", Limits{
		FairShareEnabled: true,
		BandwidthMbps:    200,
		FairShareMinMbps: 1,
	})

	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		l.CheckLimit(tag, ip, true)
	}
	// Force a recalculation window.
	l.cap.lastRecalcNano.Store(0)

	l.CheckLimit(tag, "4.4.4.4", true)

	v, ok := l.UserLimitInfo.Load(tag)
	if !ok {
		t.Fatal("user limit info missing")
	}
	info := v.(*UserLimitInfo)
	if info.DynamicSpeedLimit != 50 {
		t.Fatalf("expected fair share 200/4 = 50 Mbps, got %d", info.DynamicSpeedLimit)
	}
}

func TestFairShareRespectsFloor(t *testing.T) {
	l, tag := newPoolLimiter("vless:93", Limits{
		FairShareEnabled: true,
		BandwidthMbps:    3, // 3 Mbps over 8 IPs would be 0
		FairShareMinMbps: 1,
	})

	ips := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8"}
	for i, ip := range ips {
		if i == len(ips)-1 {
			l.cap.lastRecalcNano.Store(0)
		}
		l.CheckLimit(tag, ip, true)
	}

	v, _ := l.UserLimitInfo.Load(tag)
	info := v.(*UserLimitInfo)
	if info.DynamicSpeedLimit != 1 {
		t.Fatalf("expected floor of 1 Mbps, got %d", info.DynamicSpeedLimit)
	}
}

func TestFairShareDisabledLeavesDynamicLimitZero(t *testing.T) {
	l, tag := newPoolLimiter("vless:94", Limits{BandwidthMbps: 100})
	l.CheckLimit(tag, "1.1.1.1", true)

	v, _ := l.UserLimitInfo.Load(tag)
	info := v.(*UserLimitInfo)
	if info.DynamicSpeedLimit != 0 {
		t.Fatalf("fair share is disabled, expected 0, got %d", info.DynamicSpeedLimit)
	}
}

func TestGetOnlineDeviceDoesNotDrainUniqueIPs(t *testing.T) {
	l, tag := newPoolLimiter("vless:95", Limits{MaxClients: 10})
	l.CheckLimit(tag, "1.1.1.1", true)
	l.CheckLimit(tag, "2.2.2.2", true)

	before := l.cap.count()
	if before != 2 {
		t.Fatalf("expected 2 tracked IPs, got %d", before)
	}

	if _, err := l.GetOnlineDevice(); err != nil {
		t.Fatalf("GetOnlineDevice failed: %v", err)
	}

	// UserOnlineIP is drained each push tick; UniqueIPs must survive it, otherwise the cap
	// would reset to zero every push interval.
	if after := l.cap.count(); after != before {
		t.Fatalf("UniqueIPs must survive a push tick: before=%d after=%d", before, after)
	}
}

func TestUniqueIPsExpireAfterTTL(t *testing.T) {
	l, tag := newPoolLimiter("vless:96", Limits{MaxClients: 2})
	l.CheckLimit(tag, "1.1.1.1", true)
	l.CheckLimit(tag, "2.2.2.2", true)

	// Age both entries past the TTL, then force a sweep.
	stale := time.Now().Unix() - uniqueIPTTLSeconds - 5
	l.cap.unique.Store("1.1.1.1", stale)
	l.cap.unique.Store("2.2.2.2", stale)

	l.cap.lastRecalcNano.Store(0)
	l.CheckLimit(tag, "3.3.3.3", true)

	if _, reject := l.CheckLimit(tag, "4.4.4.4", true); reject {
		t.Fatal("expired IPs must not count against max_clients")
	}
}

func TestLimitsFromProtocol(t *testing.T) {
	l := LimitsFromProtocol(&panel.Protocol{
		MaxClients:       150,
		FairShareEnabled: true,
		BandwidthMbps:    300,
		FairShareMinMbps: 2,
	})
	if l.MaxClients != 150 || !l.FairShareEnabled || l.BandwidthMbps != 300 || l.FairShareMinMbps != 2 {
		t.Fatalf("unexpected limits: %+v", l)
	}
	if got := LimitsFromProtocol(nil); got != (Limits{}) {
		t.Fatalf("nil protocol must yield zero limits, got %+v", got)
	}
}

// A client that presents an unknown UUID must not be able to occupy a pool slot: otherwise anyone
// could fill max_clients with garbage credentials and lock real users out.
func TestUnknownUserDoesNotConsumePoolSlot(t *testing.T) {
	l, _ := newPoolLimiter("vless:97", Limits{MaxClients: 1})

	unknownTag := format.UserTag("vless:97", "not-a-real-uuid")
	if _, reject := l.CheckLimit(unknownTag, "9.9.9.9", true); !reject {
		t.Fatal("unknown user must be rejected")
	}
	if n := l.cap.count(); n != 0 {
		t.Fatalf("rejected connection must not be recorded, got %d tracked IPs", n)
	}

	// The single allowed slot is still available to the real user.
	realTag := format.UserTag("vless:97", "uuid-1")
	if _, reject := l.CheckLimit(realTag, "1.1.1.1", true); reject {
		t.Fatal("real user must still get the free slot")
	}
}

// Integer division can floor the share to 0, which the bucketing code reads as "unlimited".
func TestFairShareNeverFloorsToUnlimited(t *testing.T) {
	l, tag := newPoolLimiter("vless:98", Limits{
		FairShareEnabled: true,
		BandwidthMbps:    1, // 1 Mbps across 5 clients => 0 after division
		FairShareMinMbps: 0, // no floor configured
	})

	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"} {
		l.cap.lastRecalcNano.Store(0)
		l.CheckLimit(tag, ip, true)
	}

	v, _ := l.UserLimitInfo.Load(tag)
	info := v.(*UserLimitInfo)
	if info.DynamicSpeedLimit < 1 {
		t.Fatalf("fair share must never become 0 (unlimited), got %d", info.DynamicSpeedLimit)
	}
}

// Two inbounds of the same server must share one cap; otherwise a 3-inbound box silently allows
// 3x the configured max_clients.
func TestCapacityGroupIsSharedAcrossInbounds(t *testing.T) {
	Init()
	users := []panel.UserInfo{{Id: 1, Uuid: "uuid-1"}}
	limits := Limits{MaxClients: 2, Group: "server:1"}

	vless := AddLimiter("vless", "vless:80", users, map[int]int{1: 0}, limits)
	trojan := AddLimiter("trojan", "trojan:80", users, map[int]int{1: 0}, limits)

	vlessTag := format.UserTag("vless:80", "uuid-1")
	trojanTag := format.UserTag("trojan:80", "uuid-1")

	if _, reject := vless.CheckLimit(vlessTag, "1.1.1.1", true); reject {
		t.Fatal("first client rejected")
	}
	if _, reject := trojan.CheckLimit(trojanTag, "2.2.2.2", true); reject {
		t.Fatal("second client rejected")
	}
	// Third client on either inbound must be refused: the group already holds 2.
	if _, reject := vless.CheckLimit(vlessTag, "3.3.3.3", true); !reject {
		t.Fatal("cap is per inbound, not per server: third client was accepted on vless")
	}
	if _, reject := trojan.CheckLimit(trojanTag, "4.4.4.4", true); !reject {
		t.Fatal("cap is per inbound, not per server: third client was accepted on trojan")
	}

	// Deleting one inbound must not release the other's slots.
	DeleteLimiter("vless:80")
	if _, reject := trojan.CheckLimit(trojanTag, "5.5.5.5", true); !reject {
		t.Fatal("cap lost after an unrelated inbound was deleted")
	}

	DeleteLimiter("trojan:80")
}

func TestEmptyGroupKeepsInboundsIndependent(t *testing.T) {
	Init()
	users := []panel.UserInfo{{Id: 1, Uuid: "uuid-1"}}
	limits := Limits{MaxClients: 1}

	a := AddLimiter("vless", "vless:81", users, map[int]int{1: 0}, limits)
	b := AddLimiter("trojan", "trojan:81", users, map[int]int{1: 0}, limits)

	if _, reject := a.CheckLimit(format.UserTag("vless:81", "uuid-1"), "1.1.1.1", true); reject {
		t.Fatal("a rejected")
	}
	// Independent groups: b has its own slot.
	if _, reject := b.CheckLimit(format.UserTag("trojan:81", "uuid-1"), "2.2.2.2", true); reject {
		t.Fatal("b must have its own cap when no group is set")
	}
}
