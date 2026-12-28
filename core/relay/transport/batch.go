package transport

import "net"

// PacketBatchConn is an optional capability of a datagram carrier: moving many
// datagrams in one syscall. Receivers use recvmmsg (which blocks exactly like a
// single read until the first datagram, then takes whatever else arrived) and
// senders use sendmmsg or UDP_SEGMENT (GSO) when a batch of equal-sized frames
// is ready. Callers fall back to one-by-one operations when a carrier does not
// implement this interface.
//
// The interface is declared on every platform so the wrapper and FEC code can
// probe for it with a type assertion; only the Linux implementation currently
// satisfies it, while other platforms keep the one-by-one path.
type PacketBatchConn interface {
	ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error)
	WriteBatch(bufs [][]byte, to net.Addr) (int, error)
}
