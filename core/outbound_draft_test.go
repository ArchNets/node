package core

import (
	"context"
	"testing"

	"github.com/archnets/node/api/panel"
	"github.com/stretchr/testify/assert"
)

func TestBuildPanelOutboundForDraft_Protocols(t *testing.T) {
	cases := []panel.Outbound{
		{Name: "d", Protocol: "direct"},
		{Name: "f", Protocol: "freedom"},
		{Name: "r", Protocol: "reject"},
		{Name: "s", Protocol: "shadowsocks", Address: "example.com", Port: 443, Password: "p", Cipher: "aes-128-gcm"},
		{
			Name:                   "wg",
			Protocol:               "wireguard",
			WireguardPrivateKey:    "cGFzc3dvcmQxMjM0NTY3ODkxMjM0NTY3ODkxMjM0NTY=",
			WireguardAddress:       "172.16.0.2/32",
			WireguardPeerPublicKey: "dDUfRvZSDy8jZBsB4kQflTO+iwlLbR+jgb840fumqUM=",
			WireguardPeerEndpoint:  "162.159.192.1:2408",
		},
	}
	for _, ob := range cases {
		cfg, err := BuildPanelOutboundForDraft(ob)
		assert.NoError(t, err, "protocol %s", ob.Protocol)
		if cfg != nil {
			assert.Equal(t, ob.Name, cfg.Tag)
		}
	}

	_, err := BuildPanelOutboundForDraft(panel.Outbound{Name: "x", Protocol: "hysteria"})
	assert.Error(t, err)
}

func TestRunOutboundDraftTest_FreedomConnectionRefused(t *testing.T) {
	out := RunOutboundDraftTest(context.Background(), `{"name":"d","protocol":"freedom"}`, "http://127.0.0.1:1/")
	assert.Equal(t, "failed", out.Status)
	assert.NotEmpty(t, out.Error)
	assert.NotContains(t, out.Error, "init test core")
	assert.NotContains(t, out.Error, "start test core")
}

func TestRunOutboundDraftTest_InvalidInput(t *testing.T) {
	out := RunOutboundDraftTest(context.Background(), "{bad json", "")
	assert.Equal(t, "failed", out.Status)

	out = RunOutboundDraftTest(context.Background(), `{"name":"x","protocol":"hysteria"}`, "")
	assert.Equal(t, "failed", out.Status)
	assert.Contains(t, out.Error, "unsupported outbound protocol")
}
