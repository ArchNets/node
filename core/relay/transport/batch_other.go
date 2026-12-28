//go:build !linux

package transport

import "net"

// batchUDPConn is a non-Linux fallback that keeps the plain UDP socket
// behavior. It intentionally does not implement PacketBatchConn, so wrappers
// and FEC code take their one-by-one fallback path on these platforms.
type batchUDPConn struct {
	*net.UDPConn
}

func newBatchUDPConn(u *net.UDPConn) *batchUDPConn {
	return &batchUDPConn{UDPConn: u}
}
