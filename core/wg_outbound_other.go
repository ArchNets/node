//go:build !linux

package core

import (
	"fmt"

	"github.com/archnets/node/api/panel"
	"github.com/xtls/xray-core/core"
)

type KernelWGHandle struct{}

func (h *KernelWGHandle) Close() error                       { return nil }
func (h *KernelWGHandle) UpdateEndpoint(endpoint string) error { return nil }

func tryBuildKernelWireguardOutbound(idx int, outbounditem panel.Outbound, endpoint string) (*core.OutboundHandlerConfig, *KernelWGHandle, error) {
	return nil, nil, fmt.Errorf("kernel wireguard outbound is only supported on Linux")
}
