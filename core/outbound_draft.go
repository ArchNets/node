package core

import (
	"context"
	"encoding/json"
	"net"
	"strings"

	"github.com/archnets/node/api/panel"
	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xcore "github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

// RunOutboundDraftTest builds one panel outbound in an isolated in-memory
// xray-core instance and tests it against testURL. No inbound ports are bound
// and WireGuard always uses the userspace path, so the node's live core and
// kernel network state are untouched.
func RunOutboundDraftTest(ctx context.Context, outboundJSON string, testURL string) OutboundTestOutcome {
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}

	var ob panel.Outbound
	if err := json.Unmarshal([]byte(outboundJSON), &ob); err != nil {
		return OutboundTestOutcome{Status: "failed", Error: "decode outbound: " + err.Error()}
	}
	obConfig, err := BuildPanelOutboundForDraft(ob)
	if err != nil {
		return OutboundTestOutcome{Status: "failed", Error: "build outbound: " + err.Error()}
	}

	logConf := &coreConf.LogConfig{LogLevel: "warning", AccessLog: "none"}
	cfg := &xcore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(logConf.Build()),
			serial.ToTypedMessage(&xdispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*xcore.OutboundHandlerConfig{obConfig},
	}

	inst, err := xcore.New(cfg)
	if err != nil {
		return OutboundTestOutcome{Status: "failed", Error: "init test core: " + err.Error()}
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return OutboundTestOutcome{Status: "failed", Error: "start test core: " + err.Error()}
	}
	defer func() {
		_ = inst.Close()
	}()

	dial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		dest, pErr := xnet.ParseDestination(network + ":" + addr)
		if pErr != nil {
			return nil, pErr
		}
		return xcore.Dial(dctx, inst, dest)
	}
	return runOutboundHTTPProbe(ctx, testURL, dial)
}
