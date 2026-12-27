//go:build linux

package transport

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// laneConn exposes one carrier socket of a multiUDPConn as a PacketConn with
// its own peer mapping, so an independent FECPacketConn can wrap each lane.
type laneConn struct {
	m   *multiUDPConn
	idx int
}

func (l *laneConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := l.m.conns[l.idx].ReadFrom(p)
	if err == nil && l.m.isServer && addr != nil {
		l.m.peerMu.Lock()
		l.m.peers[l.idx] = addr
		l.m.peerMu.Unlock()
	}
	return n, addr, err
}

func (l *laneConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst := l.m.destFor(l.idx, addr)
	if dst == nil {
		return 0, errors.New("multi-fec: no peer address")
	}
	return l.m.conns[l.idx].WriteTo(p, dst)
}

func (l *laneConn) WriteBatch(bufs [][]byte, addr net.Addr) (int, error) {
	dst := l.m.destFor(l.idx, addr)
	if dst == nil {
		return 0, errors.New("multi-fec: no peer address")
	}
	return l.m.conns[l.idx].WriteBatch(bufs, dst)
}

func (l *laneConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	n, err := l.m.conns[l.idx].ReadBatch(bufs, sizes, froms)
	if err == nil && l.m.isServer {
		for i := 0; i < n; i++ {
			if froms[i] != nil {
				l.m.peerMu.Lock()
				l.m.peers[l.idx] = froms[i]
				l.m.peerMu.Unlock()
			}
		}
	}
	return n, err
}

func (l *laneConn) Close() error                       { return nil }
func (l *laneConn) LocalAddr() net.Addr                { return l.m.conns[l.idx].LocalAddr() }
func (l *laneConn) SetDeadline(t time.Time) error      { return l.m.conns[l.idx].SetDeadline(t) }
func (l *laneConn) SetReadDeadline(t time.Time) error  { return l.m.conns[l.idx].SetReadDeadline(t) }
func (l *laneConn) SetWriteDeadline(t time.Time) error { return l.m.conns[l.idx].SetWriteDeadline(t) }

type laneBatch struct {
	bufs  [][]byte
	sizes []int
	froms []net.Addr
	n     int
	lane  int
}

// multiFECConn gives every striped carrier its own FEC encoder/decoder and
// executes lane sends/reads concurrently.
type multiFECConn struct {
	base    *multiUDPConn
	lanes   []net.PacketConn
	count   int
	closed  atomic.Bool
	rr      atomic.Uint64
	readCh  chan *laneBatch
	pool    sync.Pool
	pendMu  sync.Mutex
	pend    []*laneBatch
	pendIdx int
	wg      sync.WaitGroup
}

// NewMultiFECPacketConn wraps a multiUDPConn with one independent FEC codec per
// lane. A keepalive payload (raw small datagram) is broadcast through every lane.
func NewMultiFECPacketConn(base net.PacketConn, dataShards, parityShards int, secret string) (net.PacketConn, error) {
	m, ok := base.(*multiUDPConn)
	if !ok {
		return nil, errors.New("multi-fec: base is not multiUDPConn")
	}
	mf := &multiFECConn{
		base:   m,
		count:  m.count,
		lanes:  make([]net.PacketConn, 0, m.count),
		readCh: make(chan *laneBatch, m.count*8),
	}
	mf.pool.New = func() any {
		b := &laneBatch{bufs: make([][]byte, 32), sizes: make([]int, 32), froms: make([]net.Addr, 32)}
		for i := range b.bufs {
			b.bufs[i] = make([]byte, 4096)
		}
		return b
	}
	for i := 0; i < m.count; i++ {
		lc := &laneConn{m: m, idx: i}
		var lp net.PacketConn = lc
		if dataShards > 0 && parityShards > 0 {
			fc, err := NewFECPacketConnWithSecret(lc, dataShards, parityShards, secret)
			if err != nil {
				_ = m.Close()
				return nil, err
			}
			lp = fc
		}
		mf.lanes = append(mf.lanes, lp)
	}
	for i := 0; i < m.count; i++ {
		mf.wg.Add(1)
		go mf.readLoop(i)
	}
	return mf, nil
}

func (m *multiFECConn) readLoop(idx int) {
	defer m.wg.Done()
	lane := m.lanes[idx]
	for !m.closed.Load() {
		b := m.pool.Get().(*laneBatch)
		b.n = 0
		b.lane = idx
		n, err := lane.(PacketBatchConn).ReadBatch(b.bufs, b.sizes, b.froms)
		if err != nil {
			m.pool.Put(b)
			if m.closed.Load() {
				return
			}
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if n <= 0 {
			m.pool.Put(b)
			continue
		}
		b.n = n
		select {
		case m.readCh <- b:
		case <-time.After(2 * time.Second):
			m.pool.Put(b)
		}
	}
}

func (m *multiFECConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	// Raw keepalive from engine: broadcast through every lane so every peer
	// mapping is learned immediately.
	if len(bufs) == 1 && len(bufs[0]) <= 32 {
		for _, l := range m.lanes {
			_, _ = l.WriteTo(bufs[0], to)
		}
		return 1, nil
	}
	start := int(m.rr.Add(1) % uint64(m.count))
	groups := make([][][]byte, m.count)
	for k, p := range bufs {
		i := (start + k) % m.count
		groups[i] = append(groups[i], p)
	}
	var wg sync.WaitGroup
	errs := make([]error, m.count)
	for i, g := range groups {
		if len(g) == 0 {
			continue
		}
		wg.Add(1)
		go func(i int, g [][]byte) {
			defer wg.Done()
			if _, err := m.lanes[i].(PacketBatchConn).WriteBatch(g, to); err != nil {
				errs[i] = err
			}
		}(i, g)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (m *multiFECConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	_, err := m.WriteBatch([][]byte{p}, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (m *multiFECConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	maxN := batchN(bufs, sizes, froms)
	if maxN == 0 {
		return 0, nil
	}
	out := 0
	// Drain any pending remainder first.
	m.pendMu.Lock()
	for out < maxN && m.pendIdx < len(m.pend) {
		b := m.pend[m.pendIdx]
		avail := b.n - 0
		_ = avail
		used := 0
		for used < b.n && out < maxN {
			sizes[out] = copy(bufs[out], b.bufs[used][:b.sizes[used]])
			froms[out] = b.froms[used]
			out++
			used++
		}
		if used >= b.n {
			m.pool.Put(b)
			m.pendIdx++
			continue
		}
		// Keep the remainder in place (shifting consumed entries).
		copy(b.bufs, b.bufs[used:b.n])
		copy(b.sizes, b.sizes[used:b.n])
		copy(b.froms, b.froms[used:b.n])
		b.n -= used
		break
	}
	if m.pendIdx >= len(m.pend) {
		m.pend = m.pend[:0]
		m.pendIdx = 0
	}
	m.pendMu.Unlock()
	if out > 0 {
		return out, nil
	}
	for !m.closed.Load() {
		select {
		case b := <-m.readCh:
			n := b.n
			if n > maxN {
				n = maxN
			}
			for i := 0; i < n; i++ {
				sizes[i] = copy(bufs[i], b.bufs[i][:b.sizes[i]])
				froms[i] = b.froms[i]
			}
			if b.n > n {
				copy(b.bufs, b.bufs[n:b.n])
				copy(b.sizes, b.sizes[n:b.n])
				copy(b.froms, b.froms[n:b.n])
				b.n -= n
				m.pendMu.Lock()
				m.pend = append(m.pend, b)
				m.pendMu.Unlock()
			} else {
				m.pool.Put(b)
			}
			return n, nil
		default:
			select {
			case b := <-m.readCh:
				n := b.n
				if n > maxN {
					n = maxN
				}
				for i := 0; i < n; i++ {
					sizes[i] = copy(bufs[i], b.bufs[i][:b.sizes[i]])
					froms[i] = b.froms[i]
				}
				if b.n > n {
					copy(b.bufs, b.bufs[n:b.n])
					copy(b.sizes, b.sizes[n:b.n])
					copy(b.froms, b.froms[n:b.n])
					b.n -= n
					m.pendMu.Lock()
					m.pend = append(m.pend, b)
					m.pendMu.Unlock()
				} else {
					m.pool.Put(b)
				}
				return n, nil
			case <-time.After(200 * time.Millisecond):
				if m.closed.Load() {
					return 0, net.ErrClosed
				}
			}
		}
	}
	return 0, net.ErrClosed
}

func (m *multiFECConn) ReadFrom(p []byte) (int, net.Addr, error) {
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

func (m *multiFECConn) Close() error {
	m.closed.Store(true)
	err := m.base.Close()
	m.wg.Wait()
	return err
}

func (m *multiFECConn) LocalAddr() net.Addr { return m.base.LocalAddr() }
func (m *multiFECConn) SetDeadline(t time.Time) error {
	return m.base.SetDeadline(t)
}
func (m *multiFECConn) SetReadDeadline(t time.Time) error {
	return m.base.SetReadDeadline(t)
}
func (m *multiFECConn) SetWriteDeadline(t time.Time) error {
	return m.base.SetWriteDeadline(t)
}
