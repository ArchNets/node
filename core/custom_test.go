package core

import (
	"encoding/json"
	"testing"

	"github.com/archnets/node/api/panel"
	"github.com/stretchr/testify/assert"
)

func TestGetCustomConfig_Wireguard(t *testing.T) {
	// Test case 1: WireGuard with IPv4 only
	outboundIPv4 := panel.Outbound{
		Name:                   "warp_v4",
		Protocol:               "wireguard",
		WireguardPrivateKey:    "private_key_v4",
		WireguardAddress:       "172.16.0.2/32",
		WireguardMTU:           1420,
		WireguardPeerPublicKey: "peer_pub_key",
		WireguardPeerEndpoint:  "162.159.192.1:2408",
		WireguardReserved:      "1,2,3",
	}

	serverConfigIPv4 := &panel.ServerConfigResponse{
		Data: &panel.Data{
			Outbound: &[]panel.Outbound{outboundIPv4},
		},
	}

	dnsCfg, outboundCfg, routerCfg, wgOutbounds, err := GetCustomConfig(serverConfigIPv4)
	assert.NoError(t, err)
	assert.NotNil(t, dnsCfg)
	assert.NotNil(t, outboundCfg)
	assert.NotNil(t, routerCfg)
	assert.NotNil(t, wgOutbounds)

	// Verify the outbound was compiled
	wgOut, ok := wgOutbounds["warp_v4"]
	assert.True(t, ok)
	assert.Equal(t, "warp_v4", wgOut.Config.Tag)

	// Unmarshal and assert properties using BuildWireguardOutboundJSON
	settings, err := BuildWireguardOutboundJSON(outboundIPv4, "162.159.192.1:2408")
	assert.NoError(t, err)
	assert.Equal(t, "private_key_v4", settings["secretKey"])
	assert.Equal(t, 1420, settings["mtu"])
	assert.Equal(t, []string{"172.16.0.2/32"}, settings["address"])
	assert.Equal(t, []int{1, 2, 3}, settings["reserved"])
	assert.True(t, settings["noKernelTun"].(bool))

	peers := settings["peers"].([]interface{})
	assert.Len(t, peers, 1)
	peer := peers[0].(map[string]interface{})
	assert.Equal(t, "peer_pub_key", peer["publicKey"])
	assert.Equal(t, "162.159.192.1:2408", peer["endpoint"])
	assert.Equal(t, 25, peer["keepAlive"])
}

func TestGetCustomConfig_Wireguard_IPv6(t *testing.T) {
	// Test case 2: WireGuard with dual stack (IPv4 and IPv6) - replace with static IP so no live DNS lookups are done
	outboundDual := panel.Outbound{
		Name:                   "warp_dual",
		Protocol:               "wireguard",
		WireguardPrivateKey:    "private_key_dual",
		WireguardAddress:       "172.16.0.2/32,2606:4700:110:8f86:3ab3:7f16:c22c:c339/128",
		WireguardMTU:           1420,
		WireguardPeerPublicKey: "peer_pub_key",
		WireguardPeerEndpoint:  "162.159.192.1:2408",
	}

	serverConfigDual := &panel.ServerConfigResponse{
		Data: &panel.Data{
			Outbound: &[]panel.Outbound{outboundDual},
		},
	}

	_, _, _, wgOutbounds, err := GetCustomConfig(serverConfigDual)
	assert.NoError(t, err)
	assert.NotNil(t, wgOutbounds)

	wgOut, ok := wgOutbounds["warp_dual"]
	assert.True(t, ok)
	assert.Equal(t, "warp_dual", wgOut.Config.Tag)

	// Assert dual-stack settings
	settings, err := BuildWireguardOutboundJSON(outboundDual, "162.159.192.1:2408")
	assert.NoError(t, err)
	assert.Equal(t, []string{"172.16.0.2/32", "2606:4700:110:8f86:3ab3:7f16:c22c:c339/128"}, settings["address"])
}

func TestGetCustomConfig_NamedDirectRejectAndXhttpMode(t *testing.T) {
	outbounds := []panel.Outbound{
		{Name: "my-direct", Protocol: "direct"},
		{Name: "my-reject", Protocol: "reject"},
		{
			Name:      "xhttp-out",
			Protocol:  "vless",
			Address:   "10.0.0.1",
			Port:      443,
			Password:  "11111111-1111-1111-1111-111111111111",
			Transport: "xhttp",
			Host:      "example.com",
			Path:      "/x",
			XhttpMode: "stream-up",
			Security:  "none",
		},
	}

	serverConfig := &panel.ServerConfigResponse{
		Data: &panel.Data{Outbound: &outbounds},
	}

	_, outboundCfg, _, _, err := GetCustomConfig(serverConfig)
	assert.NoError(t, err)

	tags := map[string]bool{}
	for _, o := range outboundCfg {
		if o != nil {
			tags[o.Tag] = true
		}
	}
	assert.True(t, tags["my-direct"], "named direct outbound must be built")
	assert.True(t, tags["my-reject"], "named reject outbound must be built")
	assert.True(t, tags["xhttp-out"], "xhttp vless outbound must be built")

	var parsed panel.Outbound
	assert.NoError(t, json.Unmarshal([]byte(`{"name":"x","protocol":"vless","xhttp_mode":"packet-up"}`), &parsed))
	assert.Equal(t, "packet-up", parsed.XhttpMode)
}

func TestGetNextEndpoint_Rotation(t *testing.T) {
	c := New(nil, nil)
	original := "127.0.0.1:2408"
	tag := "warp_test"

	// Call 1..N: Should return fallback pool entries in order
	for i, expected := range fallbackEndpoints {
		ep := c.getNextEndpoint(tag, original)
		assert.Equal(t, expected, ep, "at index %d", i)
	}

	// Call N+1: Should wrap back to first fallback endpoint
	epNext := c.getNextEndpoint(tag, original)
	assert.Equal(t, fallbackEndpoints[0], epNext)
}

func TestGetCustomConfig_DNSProtocols(t *testing.T) {
	dnsItems := []panel.DNSItem{
		{Proto: "udp", Address: "1.1.1.1"},
		{Proto: "tcp", Address: "1.0.0.1"},
		{Proto: "tls", Address: "1.1.1.1:853"},
		{Proto: "https", Address: "1.1.1.1/dns-query"},
		{Proto: "quic", Address: "dns.adguard.com"},
		{Proto: "local", Address: "127.0.0.1"},
		{Proto: "unknown_proto", Address: "8.8.8.8"},
		{Proto: "udp", Address: "   "}, // Empty address should be skipped
	}

	serverConfig := &panel.ServerConfigResponse{
		Data: &panel.Data{
			DNS: &dnsItems,
		},
	}

	dnsCfg, _, _, _, err := GetCustomConfig(serverConfig)
	assert.NoError(t, err)
	assert.NotNil(t, dnsCfg)

	// 7 valid custom items (custom DNS takes priority over localhost fallback)
	assert.Len(t, dnsCfg.NameServer, 7)

	// Check formatted addresses
	assert.Equal(t, "1.1.1.1", dnsCfg.NameServer[0].Address.Address.AsAddress().String())
	assert.Equal(t, "tcp://1.0.0.1", dnsCfg.NameServer[1].Address.Address.AsAddress().String())
	assert.Equal(t, "tls://1.1.1.1:853", dnsCfg.NameServer[2].Address.Address.AsAddress().String())
	assert.Equal(t, "https://1.1.1.1/dns-query", dnsCfg.NameServer[3].Address.Address.AsAddress().String())
	assert.Equal(t, "quic://dns.adguard.com", dnsCfg.NameServer[4].Address.Address.AsAddress().String())
	assert.Equal(t, "localhost", dnsCfg.NameServer[5].Address.Address.AsAddress().String())
	assert.Equal(t, "8.8.8.8", dnsCfg.NameServer[6].Address.Address.AsAddress().String())
}

func TestGetCustomConfig_DNSFallbackLocalhost(t *testing.T) {
	// When no custom DNS configured, should fall back to localhost
	serverConfig := &panel.ServerConfigResponse{
		Data: &panel.Data{},
	}

	dnsCfg, _, _, _, err := GetCustomConfig(serverConfig)
	assert.NoError(t, err)
	assert.NotNil(t, dnsCfg)
	assert.Len(t, dnsCfg.NameServer, 1)
	assert.Equal(t, "localhost", dnsCfg.NameServer[0].Address.Address.AsAddress().String())
}

func TestGetCustomConfig_DirectOutboundAndRouting(t *testing.T) {
	serverConfig := &panel.ServerConfigResponse{
		Data: &panel.Data{
			Routing: &[]panel.RoutingRule{
				{
					Domain:      []string{"full:www.google.com"},
					OutboundTag: "direct",
				},
				{
					Domain:      []string{"domain:legacy.com"},
					OutboundTag: "Default",
				},
			},
		},
	}

	_, outboundCfg, routerCfg, _, err := GetCustomConfig(serverConfig)
	assert.NoError(t, err)
	assert.NotEmpty(t, outboundCfg)

	// The default freedom outbound must be tagged "direct"
	assert.Equal(t, "direct", outboundCfg[0].Tag)
	assert.Equal(t, "block", outboundCfg[1].Tag)
	assert.Equal(t, "dns_out", outboundCfg[2].Tag)

	assert.NotNil(t, routerCfg)
	// Both rules targeting "direct" and legacy "Default" must route to tag "direct"
	var directRuleCount int
	for _, rule := range routerCfg.Rule {
		if rule.GetTag() == "direct" {
			directRuleCount++
		}
	}
	assert.Equal(t, 2, directRuleCount, "expected both direct and legacy Default to route to tag 'direct'")
}
