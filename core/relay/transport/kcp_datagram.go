package transport

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// KCP datagram side-channel wire format:
//
//	[4B magic "AKDG"][24B authenticated header][ChaCha20-Poly1305 ciphertext+tag]
//
// The magic is added/stripped by the side-channel PacketConn so the KCP
// listener and the UDP datagram fast path can share one carrier UDP port.
const (
	kcpDatagramMagic = "AKDG"
	kcpDGHeaderLen   = 24
	kcpDGVersion     = 1
)

const (
	KCPDatagramTypeRegister byte = 1
	KCPDatagramTypeData     byte = 2
)

const (
	KCPDatagramDirEntryToExit byte = 1
	KCPDatagramDirExitToEntry byte = 2
)

// KCPDatagramFrame is a decrypted KCP/UDP side-channel frame. Payload is valid
// until the next ReadFrame call on the same channel.
type KCPDatagramFrame struct {
	Type       byte
	Flags      byte
	Direction  byte
	TargetPort uint16
	FlowID     uint64
	Seq        uint64
	Payload    []byte
}

type kcpDGReplayWindow struct {
	initialized bool
	highest     uint64
	bitmap      uint64
}

func (r *kcpDGReplayWindow) accept(seq uint64) bool {
	if !r.initialized {
		r.initialized = true
		r.highest = seq
		r.bitmap = 1
		return true
	}
	if seq > r.highest {
		diff := seq - r.highest
		if diff >= 64 {
			r.bitmap = 1
		} else {
			r.bitmap = (r.bitmap << diff) | 1
		}
		r.highest = seq
		return true
	}
	diff := r.highest - seq
	if diff >= 64 {
		return false
	}
	bit := uint64(1) << diff
	if r.bitmap&bit != 0 {
		return false
	}
	r.bitmap |= bit
	return true
}

// KCPDatagramChannel encrypts/decrypts UDP fast-path frames over a PacketConn
// (optionally wrapped with Reed-Solomon FEC). It supports multiple authenticated
// peers per channel instance.
type kcpDatagramPeer struct {
	addr     net.Addr
	lastSeen time.Time
}

const kcpDatagramPeerTimeout = 6 * time.Second

type KCPDatagramChannel struct {
	conn       net.PacketConn
	isEntry    bool
	sendDir    byte
	recvDir    byte
	aeadOut    cipher.AEAD
	aeadIn     cipher.AEAD
	seq        atomic.Uint64
	sendPool   sync.Pool
	peerMu     sync.RWMutex
	peers      map[string]*kcpDatagramPeer
	peerOrder  []string
	peerRR     atomic.Uint64
	replayMu   sync.Mutex
	replay     map[string]*kcpDGReplayWindow
	readMu     sync.Mutex
	readBuf    []byte
	payloadBuf []byte
	closeOnce  sync.Once
	closed     atomic.Bool
	hasFEC     bool
	fecData    int
	fecParity  int
}

// NewKCPDatagramChannel builds an encrypted datagram channel. dataShards/parityShards > 0
// wrap the side connection in Reed-Solomon FEC using the existing FECPacketConn.
func NewKCPDatagramChannel(side net.PacketConn, password string, isEntry bool, initialPeer net.Addr, dataShards, parityShards int) (*KCPDatagramChannel, error) {
	if side == nil {
		return nil, errors.New("kcp datagram: nil side connection")
	}
	conn := side
	hasFEC := false
	if dataShards > 0 && parityShards > 0 {
		fecConn, err := NewFECPacketConnWithSecret(side, dataShards, parityShards, password)
		if err != nil {
			_ = side.Close()
			return nil, err
		}
		conn = fecConn
		hasFEC = true
	}

	outKey, err := DeriveRealityKey(password, "archnet-kcp-datagram-a2b")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	inKey, err := DeriveRealityKey(password, "archnet-kcp-datagram-b2a")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// If this side is exit, outgoing is b2a and incoming is a2b.
	if !isEntry {
		outKey, inKey = inKey, outKey
	}
	aeadOut, err := chacha20poly1305.New(outKey[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	aeadIn, err := chacha20poly1305.New(inKey[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	ch := &KCPDatagramChannel{
		conn:       conn,
		isEntry:    isEntry,
		sendDir:    KCPDatagramDirExitToEntry,
		recvDir:    KCPDatagramDirEntryToExit,
		aeadOut:    aeadOut,
		aeadIn:     aeadIn,
		peers:      make(map[string]*kcpDatagramPeer),
		replay:     make(map[string]*kcpDGReplayWindow),
		readBuf:    make([]byte, 65536+1024),
		payloadBuf: make([]byte, 65536),
		hasFEC:     hasFEC,
		fecData:    dataShards,
		fecParity:  parityShards,
	}
	if isEntry {
		ch.sendDir = KCPDatagramDirEntryToExit
		ch.recvDir = KCPDatagramDirExitToEntry
	}
	if initialPeer != nil {
		ch.addPeer(initialPeer)
	}
	ch.sendPool.New = func() any {
		b := make([]byte, 2048)
		return &b
	}
	return ch, nil
}

func (c *KCPDatagramChannel) HasFEC() bool { return c.hasFEC }
func (c *KCPDatagramChannel) FECSettings() (int, int) {
	return c.fecData, c.fecParity
}

func addrKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.Network() + "|" + addr.String()
}

func (c *KCPDatagramChannel) addPeer(addr net.Addr) {
	if addr == nil {
		return
	}
	k := addrKey(addr)
	now := time.Now()
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	p, exists := c.peers[k]
	if !exists {
		p = &kcpDatagramPeer{addr: addr}
		c.peers[k] = p
		c.peerOrder = append(c.peerOrder, k)
	}
	p.addr = addr
	p.lastSeen = now
}

// prunePeersLocked drops peers that stopped registering/sending (e.g. an Exit
// restarted on a new UDP source port). Registration is sent every 2s.
func (c *KCPDatagramChannel) prunePeersLocked(now time.Time) {
	if len(c.peerOrder) == 0 {
		return
	}
	kept := c.peerOrder[:0]
	for _, k := range c.peerOrder {
		p := c.peers[k]
		if p == nil || now.Sub(p.lastSeen) > kcpDatagramPeerTimeout {
			delete(c.peers, k)
			continue
		}
		kept = append(kept, k)
	}
	c.peerOrder = kept
}

// PeerCount returns the number of active authenticated peer addresses.
func (c *KCPDatagramChannel) PeerCount() int {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	c.prunePeersLocked(time.Now())
	return len(c.peerOrder)
}

// IsPeerActive reports whether addr is still in the active peer set.
func (c *KCPDatagramChannel) IsPeerActive(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	c.prunePeersLocked(time.Now())
	_, ok := c.peers[addrKey(addr)]
	return ok
}

// PickPeer returns an active authenticated peer address in round-robin order.
func (c *KCPDatagramChannel) PickPeer() net.Addr {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	c.prunePeersLocked(time.Now())
	if len(c.peerOrder) == 0 {
		return nil
	}
	idx := int((c.peerRR.Add(1) - 1) % uint64(len(c.peerOrder)))
	return c.peers[c.peerOrder[idx]].addr
}

func (c *KCPDatagramChannel) buildHeader(typ byte, targetPort uint16, flowID uint64, seq uint64, flags byte) [kcpDGHeaderLen]byte {
	var hdr [kcpDGHeaderLen]byte
	hdr[0] = kcpDGVersion
	hdr[1] = typ
	hdr[2] = c.sendDir
	hdr[3] = flags
	binary.BigEndian.PutUint16(hdr[4:6], targetPort)
	binary.BigEndian.PutUint64(hdr[8:16], flowID)
	binary.BigEndian.PutUint64(hdr[16:24], seq)
	return hdr
}

func (c *KCPDatagramChannel) sealFrame(typ byte, targetPort uint16, flowID uint64, payload []byte, flags byte) ([]byte, error) {
	seq := c.seq.Add(1)
	hdr := c.buildHeader(typ, targetPort, flowID, seq, flags)
	var nonce [12]byte
	nonce[0] = c.sendDir
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	frameLen := kcpDGHeaderLen + len(payload) + c.aeadOut.Overhead()
	bufPtr := c.sendPool.Get().(*[]byte)
	buf := *bufPtr
	if cap(buf) < frameLen {
		buf = make([]byte, frameLen)
		bufPtr = &buf
	} else {
		buf = buf[:frameLen]
	}
	copy(buf[:kcpDGHeaderLen], hdr[:])
	sealed := c.aeadOut.Seal(buf[kcpDGHeaderLen:kcpDGHeaderLen], nonce[:], payload, hdr[:])
	out := buf[:kcpDGHeaderLen+len(sealed)]
	return out, nil
}

func (c *KCPDatagramChannel) putFrame(buf []byte) {
	if cap(buf) >= 2048 {
		b := buf[:2048]
		c.sendPool.Put(&b)
	}
}

// SendRegister sends an authenticated empty registration frame to addr (or a picked peer).
func (c *KCPDatagramChannel) SendRegister(addr net.Addr) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if addr == nil {
		addr = c.PickPeer()
	}
	if addr == nil {
		return errors.New("kcp datagram: no peer registered")
	}
	out, err := c.sealFrame(KCPDatagramTypeRegister, 0, 0, nil, 0)
	if err != nil {
		return err
	}
	defer c.putFrame(out)
	_, err = c.conn.WriteTo(out, addr)
	return err
}

// SendData sends one datagram frame, optionally duplicating it copies times (1-4)
// for burst-loss resilience. The receiver deduplicates by sequence number.
func (c *KCPDatagramChannel) SendData(flowID uint64, targetPort uint16, payload []byte, addr net.Addr, copies int) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if len(payload) > 65507 {
		return errors.New("kcp datagram: payload too large")
	}
	if copies < 1 {
		copies = 1
	}
	if copies > 4 {
		copies = 4
	}
	// Block FEC owns the redundancy; combining duplicated payloads with FEC
	// multiplies shard load and can starve sparse flows. Use duplicate mode
	// with FEC off (or FEC mode with duplicate=1).
	if c.hasFEC && copies > 1 {
		copies = 1
	}
	if addr == nil {
		addr = c.PickPeer()
	}
	if addr == nil {
		return errors.New("kcp datagram: no peer registered")
	}
	out, err := c.sealFrame(KCPDatagramTypeData, targetPort, flowID, payload, byte(copies-1))
	if err != nil {
		return err
	}
	defer c.putFrame(out)
	var lastErr error
	for i := 0; i < copies; i++ {
		if _, lastErr = c.conn.WriteTo(out, addr); lastErr != nil {
			return lastErr
		}
	}
	return nil
}

// ReadFrame reads and authenticates the next frame. Malformed, replayed, or
// foreign-direction packets are discarded silently until a valid frame arrives.
func (c *KCPDatagramChannel) ReadFrame() (KCPDatagramFrame, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.closed.Load() {
			return KCPDatagramFrame{}, nil, net.ErrClosed
		}
		n, from, err := c.conn.ReadFrom(c.readBuf)
		if err != nil {
			return KCPDatagramFrame{}, nil, err
		}
		if n < kcpDGHeaderLen+c.aeadIn.Overhead() {
			continue
		}
		hdr := c.readBuf[:kcpDGHeaderLen]
		if hdr[0] != kcpDGVersion {
			continue
		}
		typ := hdr[1]
		if typ != KCPDatagramTypeRegister && typ != KCPDatagramTypeData {
			continue
		}
		if hdr[2] != c.recvDir {
			continue
		}
		seq := binary.BigEndian.Uint64(hdr[16:24])
		key := addrKey(from)
		c.replayMu.Lock()
		rw := c.replay[key]
		if rw == nil {
			rw = &kcpDGReplayWindow{}
			c.replay[key] = rw
		}
		ok := rw.accept(seq)
		c.replayMu.Unlock()
		if !ok {
			continue
		}
		var nonce [12]byte
		nonce[0] = hdr[2]
		binary.BigEndian.PutUint64(nonce[4:12], seq)
		plain, openErr := c.aeadIn.Open(c.payloadBuf[:0], nonce[:], c.readBuf[kcpDGHeaderLen:n], hdr)
		if openErr != nil {
			continue
		}
		c.addPeer(from)
		return KCPDatagramFrame{
			Type:       typ,
			Flags:      hdr[3],
			Direction:  hdr[2],
			TargetPort: binary.BigEndian.Uint16(hdr[4:6]),
			FlowID:     binary.BigEndian.Uint64(hdr[8:16]),
			Seq:        seq,
			Payload:    plain,
		}, from, nil
	}
}

func (c *KCPDatagramChannel) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.conn != nil {
			err = c.conn.Close()
		}
	})
	return err
}

// ─── Shared-port listener demux ─────────────────────────────────────────────

type kcpUDPMuxPacket struct {
	buf  []byte
	addr net.Addr
}

type kcpUDPDemux struct {
	conn      *net.UDPConn
	kcpCh     chan kcpUDPMuxPacket
	dataCh    chan kcpUDPMuxPacket
	done      chan struct{}
	closeOnce sync.Once
	bufPool   sync.Pool
}

func newKCPUDPDemux(conn *net.UDPConn) *kcpUDPDemux {
	d := &kcpUDPDemux{
		conn:   conn,
		kcpCh:  make(chan kcpUDPMuxPacket, 4096),
		dataCh: make(chan kcpUDPMuxPacket, 4096),
		done:   make(chan struct{}),
	}
	d.bufPool.New = func() any {
		b := make([]byte, 2048)
		return &b
	}
	go d.readLoop()
	return d
}

func (d *kcpUDPDemux) getBuf(n int) []byte {
	if n <= 2048 {
		bp := d.bufPool.Get().(*[]byte)
		return (*bp)[:n]
	}
	return make([]byte, n)
}

func (d *kcpUDPDemux) putBuf(b []byte) {
	if cap(b) >= 2048 {
		x := b[:2048]
		d.bufPool.Put(&x)
	}
}

func (d *kcpUDPDemux) readLoop() {
	readBuf := make([]byte, 65536)
	for {
		n, addr, err := d.conn.ReadFromUDP(readBuf)
		if err != nil {
			select {
			case <-d.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		isDatagram := n >= len(kcpDatagramMagic) && string(readBuf[:len(kcpDatagramMagic)]) == kcpDatagramMagic
		payload := readBuf[:n]
		if isDatagram {
			payload = readBuf[len(kcpDatagramMagic):n]
		}
		buf := d.getBuf(len(payload))
		copy(buf, payload)
		pkt := kcpUDPMuxPacket{buf: buf, addr: addr}
		if isDatagram {
			select {
			case d.dataCh <- pkt:
			case <-d.done:
				d.putBuf(buf)
				return
			default:
				// Never block KCP reads for an overwhelmed UDP fast path.
				d.putBuf(buf)
			}
		} else {
			select {
			case d.kcpCh <- pkt:
			case <-d.done:
				d.putBuf(buf)
				return
			}
		}
	}
}

func (d *kcpUDPDemux) close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.done)
		err = d.conn.Close()
	})
	return err
}

var kcpSideWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func writeMagicUDP(conn *net.UDPConn, p []byte, addr net.Addr) error {
	total := len(kcpDatagramMagic) + len(p)
	var bp *[]byte
	var buf []byte
	if total <= 2048 {
		bp = kcpSideWritePool.Get().(*[]byte)
		buf = (*bp)[:total]
	} else {
		buf = make([]byte, total)
	}
	copy(buf, kcpDatagramMagic)
	copy(buf[len(kcpDatagramMagic):], p)
	_, err := conn.WriteTo(buf, addr)
	if bp != nil {
		b := buf[:2048]
		kcpSideWritePool.Put(&b)
	}
	return err
}

type kcpDemuxSideConn struct {
	d      *kcpUDPDemux
	isData bool
}

func (c *kcpDemuxSideConn) ReadFrom(p []byte) (int, net.Addr, error) {
	ch := c.d.kcpCh
	if c.isData {
		ch = c.d.dataCh
	}
	select {
	case pkt := <-ch:
		n := copy(p, pkt.buf)
		c.d.putBuf(pkt.buf)
		return n, pkt.addr, nil
	case <-c.d.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *kcpDemuxSideConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.isData {
		return c.d.conn.WriteTo(p, addr)
	}
	if err := writeMagicUDP(c.d.conn, p, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *kcpDemuxSideConn) Close() error                       { return c.d.close() }
func (c *kcpDemuxSideConn) LocalAddr() net.Addr                { return c.d.conn.LocalAddr() }
func (c *kcpDemuxSideConn) SetDeadline(t time.Time) error      { return c.d.conn.SetDeadline(t) }
func (c *kcpDemuxSideConn) SetReadDeadline(t time.Time) error  { return c.d.conn.SetReadDeadline(t) }
func (c *kcpDemuxSideConn) SetWriteDeadline(t time.Time) error { return c.d.conn.SetWriteDeadline(t) }

// ListenKCPDatagramCarrier creates a shared UDP carrier listener that accepts
// both KCP packets (for TCP/mux streams) and encrypted UDP fast-path datagrams.
func ListenKCPDatagramCarrier(addr, password string, settings KCPSettings) (*UDPCarrierListener, net.PacketConn, error) {
	uAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, err
	}
	uConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return nil, nil, err
	}
	_ = uConn.SetReadBuffer(8 * 1024 * 1024)
	_ = uConn.SetWriteBuffer(8 * 1024 * 1024)
	SetSocketQoS(uConn)
	demux := newKCPUDPDemux(uConn)
	kcpSide := &kcpDemuxSideConn{d: demux, isData: false}
	ln := newPacketCarrierListenerWithSettings(kcpSide, password, settings)
	if ln == nil {
		_ = demux.close()
		return nil, nil, errors.New("listen kcp datagram carrier: failed to initialize kcp listener")
	}
	dataSide := &kcpDemuxSideConn{d: demux, isData: true}
	return ln, dataSide, nil
}

// ─── Dialer side datagram connection ────────────────────────────────────────

type kcpDialDatagramSideConn struct {
	conn    *net.UDPConn
	readBuf []byte
}

func newKCPDialDatagramSideConn(conn *net.UDPConn) *kcpDialDatagramSideConn {
	_ = conn.SetReadBuffer(8 * 1024 * 1024)
	_ = conn.SetWriteBuffer(8 * 1024 * 1024)
	SetSocketQoS(conn)
	return &kcpDialDatagramSideConn{conn: conn, readBuf: make([]byte, 65536)}
}

func (c *kcpDialDatagramSideConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := c.readBuf
	for {
		n, addr, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		if n < len(kcpDatagramMagic) || string(buf[:len(kcpDatagramMagic)]) != kcpDatagramMagic {
			continue
		}
		n = copy(p, buf[len(kcpDatagramMagic):n])
		return n, addr, nil
	}
}

func (c *kcpDialDatagramSideConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := writeMagicUDP(c.conn, p, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *kcpDialDatagramSideConn) Close() error                  { return c.conn.Close() }
func (c *kcpDialDatagramSideConn) LocalAddr() net.Addr           { return c.conn.LocalAddr() }
func (c *kcpDialDatagramSideConn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }
func (c *kcpDialDatagramSideConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}
func (c *kcpDialDatagramSideConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// DialKCPDatagramSide opens the dialer-side UDP socket used for the KCP UDP
// datagram fast path. It returns the side connection and the remote address.
func DialKCPDatagramSide(remoteAddr string) (net.PacketConn, net.Addr, error) {
	raddr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve kcp datagram remote %s: %w", remoteAddr, err)
	}
	uConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, nil, err
	}
	return newKCPDialDatagramSideConn(uConn), raddr, nil
}
