//go:build !linux

package transport

import (
	"errors"
	"net"
)

// Multi-carrier l3-udp and per-lane FEC are Linux-only fast paths. These
// fallbacks keep the cross-platform API surface buildable; callers return an
// error and the engine keeps the standard one-by-one carrier path.

func OpenMultiL3UDPCarrier(bindHost string, basePort, count int, isServer bool) (net.PacketConn, error) {
	return nil, errors.New("l3 multi-udp carrier is only supported on Linux")
}

func NewMultiFECPacketConn(base net.PacketConn, dataShards, parityShards int, secret string) (net.PacketConn, error) {
	return nil, errors.New("multi-lane FEC is only supported on Linux")
}
