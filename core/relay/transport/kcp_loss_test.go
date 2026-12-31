package transport

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type lossyAddr struct{ name string }

func (a lossyAddr) Network() string { return "udp" }
func (a lossyAddr) String() string  { return a.name }

type lossyNet struct {
	mu    sync.Mutex
	rng   *rand.Rand
	loss  float64
	delay time.Duration
}

func (n *lossyNet) drop() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rng.Float64() < n.loss
}

type lossyPacketConn struct {
	local  net.Addr
	peer   net.Addr
	in     chan []byte
	closed chan struct{}
	once   sync.Once
	net    *lossyNet
	target *lossyPacketConn
}

func (c *lossyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-c.in:
		n := copy(p, b)
		return n, c.peer, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *lossyPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.net.drop() {
		return len(p), nil
	}
	b := append([]byte(nil), p...)
	if c.net.delay > 0 {
		target := c.target
		go func() {
			time.Sleep(c.net.delay)
			select {
			case target.in <- b:
			case <-c.closed:
			}
		}()
		return len(p), nil
	}
	select {
	case c.target.in <- b:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (c *lossyPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *lossyPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *lossyPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *lossyPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *lossyPacketConn) SetWriteDeadline(time.Time) error { return nil }

func newLossyPair(loss float64) (*lossyPacketConn, *lossyPacketConn) {
	l := &lossyNet{loss: loss, rng: rand.New(rand.NewPCG(1, 2))}
	a := &lossyPacketConn{local: lossyAddr{"a"}, peer: lossyAddr{"b"}, in: make(chan []byte, 4096), closed: make(chan struct{}), net: l}
	b := &lossyPacketConn{local: lossyAddr{"b"}, peer: lossyAddr{"a"}, in: make(chan []byte, 4096), closed: make(chan struct{}), net: l}
	a.target = b
	b.target = a
	return a, b
}

func dialTestKCP(t *testing.T, serverPC, clientPC *lossyPacketConn, password string, settings KCPSettings) (net.Conn, net.Conn, *UDPCarrierListener) {
	t.Helper()
	ln := newPacketCarrierListenerWithSettings(serverPC, password, settings)
	if ln == nil {
		t.Fatal("listener init failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accCh := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(ctx); err == nil {
			accCh <- c
		}
	}()
	dialConn, err := dialPacketCarrierWithSettings(ctx, clientPC, serverPC.LocalAddr(), password, settings)
	if err != nil {
		ln.Close()
		t.Fatalf("dial failed: %v", err)
	}
	select {
	case srvConn := <-accCh:
		return dialConn, srvConn, ln
	case <-ctx.Done():
		ln.Close()
		_ = dialConn.Close()
		t.Fatal("accept timeout")
		return nil, nil, nil
	}
}

func TestKCPMuxThroughputUnderLoss(t *testing.T) {
	settings := GamingKCPSettings()
	serverPC, clientPC := newLossyPair(0.03)
	serverPC.net.delay = 37 * time.Millisecond
	dialConn, srvConn, ln := dialTestKCP(t, serverPC, clientPC, "mux-loss-tput", settings)
	defer ln.Close()
	serverMux := NewMuxSessionWithConfig(srvConn, false, SmuxConfigForProfile("gaming"))
	clientMux := NewMuxSessionWithConfig(dialConn, true, SmuxConfigForProfile("gaming"))
	defer serverMux.Close()
	defer clientMux.Close()
	streamCh := make(chan net.Conn, 1)
	go func() {
		if st, err := serverMux.AcceptStream(); err == nil {
			streamCh <- st
		}
	}()
	clientStream, err := clientMux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var serverStream net.Conn
	select {
	case serverStream = <-streamCh:
	case <-time.After(3 * time.Second):
		t.Fatal("accept stream timeout")
	}
	var readBytes atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			n, err := serverStream.Read(buf)
			if err != nil {
				return
			}
			readBytes.Add(int64(n))
		}
	}()
	start := time.Now()
	buf := make([]byte, 32768)
	for time.Since(start) < 2*time.Second {
		_ = clientStream.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := clientStream.Write(buf); err != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	_ = clientStream.Close()
	_ = serverStream.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
	mbps := float64(readBytes.Load()) * 8 / 1e6 / elapsed
	t.Logf("smux throughput under 3%% loss + 74ms RTT: %.2f Mbps", mbps)
	if mbps < 10 {
		t.Fatalf("smux throughput collapsed under 3%% loss: %.2f Mbps", mbps)
	}
}

func TestKCPDatagramDuplicateWithFECUnderLoss(t *testing.T) {
	entryPC, exitPC := newLossyPair(0.03)
	entryCh, err := NewKCPDatagramChannel(entryPC, "dgram-bidir-loss", true, nil, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer entryCh.Close()
	exitCh, err := NewKCPDatagramChannel(exitPC, "dgram-bidir-loss", false, entryPC.LocalAddr(), 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer exitCh.Close()
	if err := exitCh.SendRegister(entryPC.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var peer net.Addr
	for i := 0; i < 5; i++ {
		_, p, err := entryCh.ReadFrame()
		if err == nil {
			peer = p
			break
		}
		_ = exitCh.SendRegister(entryPC.LocalAddr())
	}
	if peer == nil {
		t.Fatal("register not received under loss")
	}
	const flows = 4
	const perFlow = 50
	var received atomic.Int64
	stopRead := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopRead:
				return
			default:
			}
			f, from, err := exitCh.ReadFrame()
			if err != nil {
				return
			}
			if f.Type == KCPDatagramTypeData {
				received.Add(1)
				_ = exitCh.SendData(f.FlowID, f.TargetPort, f.Payload, from, 2)
			}
		}
	}()
	payload := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	var wg sync.WaitGroup
	for flow := 0; flow < flows; flow++ {
		wg.Add(1)
		go func(flowID uint64) {
			defer wg.Done()
			for i := 0; i < perFlow; i++ {
				_ = entryCh.SendData(flowID, 5301, payload, peer, 2)
				time.Sleep(time.Millisecond)
			}
		}(uint64(3000 + flow))
	}
	wg.Wait()
	time.Sleep(250 * time.Millisecond)
	close(stopRead)
	got := received.Load()
	expected := int64(flows * perFlow)
	if got < expected*8/10 {
		t.Fatalf("datagram FEC delivered %d/%d under 3%% loss (duplicate capped when FEC on)", got, expected)
	}
}

func TestKCPDatagramPeerExpiryPrunesStaleExit(t *testing.T) {
	pc, _ := newLossyPair(0)
	ch, err := NewKCPDatagramChannel(pc, "peer-expiry", true, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	oldPeer := lossyAddr{"old"}
	newPeer := lossyAddr{"new"}
	ch.peerMu.Lock()
	ch.peers[addrKey(oldPeer)] = &kcpDatagramPeer{addr: oldPeer, lastSeen: time.Now().Add(-2 * kcpDatagramPeerTimeout)}
	ch.peerOrder = append(ch.peerOrder, addrKey(oldPeer))
	ch.peerMu.Unlock()
	ch.addPeer(newPeer)
	if ch.PeerCount() != 1 {
		t.Fatalf("expected stale peer pruned, active peers=%d", ch.PeerCount())
	}
	if ch.IsPeerActive(oldPeer) {
		t.Fatal("stale peer reported active")
	}
	if !ch.IsPeerActive(newPeer) {
		t.Fatal("new peer reported inactive")
	}
	for i := 0; i < 4; i++ {
		if got := ch.PickPeer(); got == nil || got.String() != newPeer.String() {
			t.Fatalf("PickPeer returned %v, want %s", got, newPeer.String())
		}
	}
}
