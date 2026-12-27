//go:build linux

package transport

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// multiUDPConn stripes L3 datagrams across N independent UDP carriers of an
// l3-udp tunnel. Entry listens on carrier_port + i; exit opens N ephemeral
// sockets, socket i -> entry:carrier_port+i. L3 packets are self-contained so
// no tunnel-level reassembly is needed; per-carrier batch/GSO and FEC above
// the logical connection preserve the fast path.
type multiUDPConn struct {
	conns    []*batchUDPConn
	fds      []int
	peers    []net.Addr
	peerMu   sync.RWMutex
	pfds     []unix.PollFd
	count    int
	basePort int
	isServer bool
	closed   atomic.Bool
	rr       atomic.Uint64
	writeMu  sync.Mutex
	groups   [][][]byte
}

// OpenMultiL3UDPCarrier opens count parallel l3-udp carrier sockets.
func OpenMultiL3UDPCarrier(bindHost string, basePort, count int, isServer bool) (net.PacketConn, error) {
	if count < 2 {
		count = 2
	}
	if count > 16 {
		count = 16
	}
	if basePort <= 0 || basePort+count-1 > 65535 {
		return nil, fmt.Errorf("l3 multi-udp: invalid carrier port range %d+%d", basePort, count)
	}
	m := &multiUDPConn{
		count:    count,
		basePort: basePort,
		isServer: isServer,
		peers:    make([]net.Addr, count),
		pfds:     make([]unix.PollFd, count),
		groups:   make([][][]byte, count),
	}
	for i := 0; i < count; i++ {
		port := 0
		if isServer {
			port = basePort + i
		}
		pc, err := openBaseUDPPacketConn(bindHost, port, isServer)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("l3 multi-udp carrier %d (port %d): %w", i, port, err)
		}
		bc, ok := pc.(*batchUDPConn)
		if !ok {
			_ = pc.Close()
			_ = m.Close()
			return nil, errors.New("l3 multi-udp: base carrier is not batch UDP")
		}
		m.conns = append(m.conns, bc)
		var fd int
		raw, scErr := bc.SyscallConn()
		if scErr == nil {
			_ = raw.Control(func(u uintptr) { fd = int(u) })
		}
		m.fds = append(m.fds, fd)
	}
	return m, nil
}

func (m *multiUDPConn) destFor(i int, to net.Addr) net.Addr {
	if !m.isServer {
		ua, ok := to.(*net.UDPAddr)
		if !ok || ua == nil {
			return to
		}
		return &net.UDPAddr{IP: ua.IP, Port: m.basePort + i}
	}
	m.peerMu.RLock()
	p := m.peers[i]
	m.peerMu.RUnlock()
	if p != nil {
		return p
	}
	return to // fallback until this carrier's keepalive is learned
}

func (m *multiUDPConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	// Small control frames (FEC-encoded keepalive) are broadcast to every
	// carrier so both sides learn all socket peer addresses immediately.
	if len(bufs) == 1 && len(bufs[0]) <= 32 {
		for i, c := range m.conns {
			dst := m.destFor(i, to)
			if dst == nil {
				continue
			}
			_, _ = c.WriteTo(bufs[0], dst)
		}
		return 1, nil
	}
	start := int(m.rr.Add(1) % uint64(m.count))
	for i := range m.groups {
		m.groups[i] = m.groups[i][:0]
	}
	for k, p := range bufs {
		i := (start + k) % m.count
		m.groups[i] = append(m.groups[i], p)
	}
	sent := 0
	for i, g := range m.groups {
		if len(g) == 0 {
			continue
		}
		dst := m.destFor(i, to)
		if dst == nil {
			continue
		}
		if _, err := m.conns[i].WriteBatch(g, dst); err != nil {
			return sent, err
		}
		sent += len(g)
	}
	return sent, nil
}

func (m *multiUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	_, err := m.WriteBatch([][]byte{p}, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (m *multiUDPConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	maxN := batchN(bufs, sizes, froms)
	if maxN == 0 {
		return 0, nil
	}
	for !m.closed.Load() {
		for i := range m.pfds {
			m.pfds[i] = unix.PollFd{Fd: int32(m.fds[i]), Events: unix.POLLIN}
		}
		nReady, err := unix.Poll(m.pfds, 200)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return 0, err
		}
		if nReady == 0 {
			continue
		}
		out := 0
		for i := range m.pfds {
			if out >= maxN {
				break
			}
			if m.pfds[i].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) == 0 {
				continue
			}
			got, rErr := m.conns[i].ReadBatch(bufs[out:maxN], sizes[out:maxN], froms[out:maxN])
			if rErr != nil {
				if out > 0 {
					return out, nil
				}
				return 0, rErr
			}
			if m.isServer {
				for k := 0; k < got; k++ {
					if froms[out+k] != nil {
						m.peerMu.Lock()
						m.peers[i] = froms[out+k]
						m.peerMu.Unlock()
					}
				}
			}
			out += got
		}
		if out > 0 {
			return out, nil
		}
	}
	return 0, net.ErrClosed
}

func (m *multiUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	sizes := []int{0}
	froms := []net.Addr{nil}
	n, err := m.ReadBatch([][]byte{p}, sizes, froms)
	if err != nil {
		return 0, nil, err
	}
	if n == 0 {
		return 0, nil, net.ErrClosed
	}
	return sizes[0], froms[0], nil
}

func (m *multiUDPConn) Close() error {
	m.closed.Store(true)
	var first error
	for _, c := range m.conns {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m *multiUDPConn) LocalAddr() net.Addr {
	if len(m.conns) == 0 {
		return nil
	}
	return m.conns[0].LocalAddr()
}

func (m *multiUDPConn) SetDeadline(t time.Time) error {
	var first error
	for _, c := range m.conns {
		if err := c.SetDeadline(t); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m *multiUDPConn) SetReadDeadline(t time.Time) error {
	var first error
	for _, c := range m.conns {
		if err := c.SetReadDeadline(t); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m *multiUDPConn) SetWriteDeadline(t time.Time) error {
	var first error
	for _, c := range m.conns {
		if err := c.SetWriteDeadline(t); err != nil && first == nil {
			first = err
		}
	}
	return first
}
