package core

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/stretchr/testify/assert"
)

func TestWireguardOutboundClassificationAndWorkers(t *testing.T) {
	assert.False(t, hasNonZeroReserved(""))
	assert.False(t, hasNonZeroReserved("0,0,0"))
	assert.True(t, hasNonZeroReserved("1,2,3"))
	assert.True(t, hasNonZeroReserved("120, 0, 5"))

	warpByReserved := panel.Outbound{
		Name:                  "my-tunnel",
		WireguardPeerEndpoint: "1.2.3.4:51820",
		WireguardReserved:     "10,20,30",
	}
	assert.True(t, isCloudflareWarpOutbound(warpByReserved))

	warpByIP := panel.Outbound{
		Name:                  "cf-exit",
		WireguardPeerEndpoint: "162.159.192.1:2408",
	}
	assert.True(t, isCloudflareWarpOutbound(warpByIP))

	customPeer := panel.Outbound{
		Name:                  "🇦🇱 Tirana-Besa",
		WireguardPeerEndpoint: "185.100.200.5:51820",
		WireguardReserved:     "0,0,0",
	}
	assert.False(t, isCloudflareWarpOutbound(customPeer))

	settings, err := BuildWireguardOutboundJSON(customPeer, customPeer.WireguardPeerEndpoint)
	assert.NoError(t, err)
	assert.Equal(t, customPeer.WireguardPrivateKey, settings["secretKey"])
	assert.True(t, settings["noKernelTun"].(bool))
	_, hasDomainStrategy := settings["domainStrategy"]
	assert.False(t, hasDomainStrategy, "xray-core does not parse domainStrategy in wireguard outbound settings")
	_, hasWorkers := settings["workers"]
	assert.False(t, hasWorkers, "xray-core does not parse workers in wireguard outbound settings")
}

func TestSelectWireguardEndpointIP(t *testing.T) {
	v4 := net.ParseIP("1.2.3.4")
	v6 := net.ParseIP("2001:db8::1")
	ips := []net.IP{v6, v4}

	cases := []struct {
		strategy string
		want     net.IP
	}{
		{"", v4}, // legacy IPv4-first preference
		{"ForceIP", v4},
		{"ForceIPv4", v4},
		{"ForceIPv6", v6},
		{"ForceIPv4v6", v4},
		{"ForceIPv6v4", v6},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, selectWireguardEndpointIP(ips, tc.strategy), "strategy %q", tc.strategy)
	}

	// Strict single-family strategies must not fall back to the other family.
	assert.Nil(t, selectWireguardEndpointIP([]net.IP{v4}, "ForceIPv6"))
	assert.Nil(t, selectWireguardEndpointIP([]net.IP{v6}, "ForceIPv4"))

	// Dual-preference strategies fall back when one family is missing.
	assert.Equal(t, v4, selectWireguardEndpointIP([]net.IP{v4}, "ForceIPv6v4"))
	assert.Equal(t, v6, selectWireguardEndpointIP([]net.IP{v6}, "ForceIPv4v6"))
	assert.Nil(t, selectWireguardEndpointIP(nil, "ForceIPv4"))
}

func TestBuildWireguardStreamSettings(t *testing.T) {
	assert.Nil(t, buildWireguardStreamSettings(panel.Outbound{}))

	stream := buildWireguardStreamSettings(panel.Outbound{DomainStrategy: "ForceIPv6v4"})
	if assert.NotNil(t, stream) && assert.NotNil(t, stream.SocketSettings) {
		assert.Equal(t, "ForceIPv6v4", stream.SocketSettings.DomainStrategy)
	}

	assert.Nil(t, buildWireguardStreamSettings(panel.Outbound{DomainStrategy: "garbage"}))
}

func TestMapFreedomDomainStrategyAndKernelConfig(t *testing.T) {
	assert.Equal(t, "UseIPv4", mapFreedomDomainStrategy("ForceIPv4", false))
	assert.Equal(t, "UseIPv6", mapFreedomDomainStrategy("ForceIPv6", true))
	assert.Equal(t, "UseIPv4v6", mapFreedomDomainStrategy("ForceIPv4v6", true))
	assert.Equal(t, "UseIPv6v4", mapFreedomDomainStrategy("ForceIPv6v4", true))
	assert.Equal(t, "UseIP", mapFreedomDomainStrategy("ForceIP", false))
	assert.Equal(t, "UseIPv4v6", mapFreedomDomainStrategy("", true))
	assert.Equal(t, "UseIPv4", mapFreedomDomainStrategy("", false))

	cfg, err := buildKernelFreedomOutbound("wg-custom-out", 5100, "ForceIPv4", false)
	assert.NoError(t, err)
	assert.Equal(t, "wg-custom-out", cfg.Tag)
	assert.NotNil(t, cfg.SenderSettings)
}

func TestWireguardWatchdog_CustomPeerNeverRotatesToWarpOrReloadsCore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reloadCh := make(chan struct{}, 2)
	c := &XrayCore{
		watchdogCtx:       ctx,
		watchdogCancel:    cancel,
		ReloadCh:          reloadCh,
		wgOutbounds:       make(map[string]*WireguardOutbound),
		wgFailures:        make(map[string]int),
		wgEndpointIndex:   make(map[string]int),
		wgHandlerMissing:  make(map[string]bool),
		wgEscalationCount: make(map[string]int),
		wgRecovering:      make(map[string]bool),
		wgNextProbeAt:     make(map[string]time.Time),
	}

	customOb := &WireguardOutbound{
		Outbound: panel.Outbound{
			Name:                   "🇦🇱 Tirana-Besa",
			Protocol:               "wireguard",
			WireguardPrivateKey:    "cGFzc3dvcmQxMjM0NTY3ODkxMjM0NTY3ODkxMjM0NTY=",
			WireguardAddress:       "10.10.0.2/32",
			WireguardPeerPublicKey: "dDUfRvZSDy8jZBsB4kQflTO+iwlLbR+jgb840fumqUM=",
			WireguardPeerEndpoint:  "185.100.200.5:51820",
		},
		KernelHandle: &KernelWGHandle{}, // closed/uninitialized handle to test non-WARP path safely
	}

	// Simulate 2 failures reaching recovery threshold
	c.wgFailures[customOb.Outbound.Name] = 1
	c.probeAndRecoverOutbound(customOb.Outbound.Name, customOb)

	// Endpoint must NEVER be mutated to Cloudflare WARP fallback IPs, and backoff must be armed
	assert.Equal(t, "185.100.200.5:51820", customOb.Outbound.WireguardPeerEndpoint)
	assert.Equal(t, 0, c.wgEndpointIndex[customOb.Outbound.Name])
	assert.True(t, c.wgNextProbeAt[customOb.Outbound.Name].After(time.Now()))

	// ReloadCh must remain empty (no core reload triggered across active users)
	select {
	case <-reloadCh:
		t.Fatal("custom WireGuard peer failure must NOT trigger full Xray core reload")
	default:
	}
}
