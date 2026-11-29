package transport

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ConnectionStripe multi-flow carrier (ported from WaterWall's ConnectionStripeCommon).
//
// Aggregates N parallel authenticated Stealth (Noise NNpsk0) TCP connections ("lanes") into
// a single ordered full-duplex net.Conn stream. Bypasses per-connection ISP throttling by
// striping <= 16 KiB DATA records round-robin across all N lanes and reassembling them strictly
// in sequence order on the receiver.
//
// Wire header (24 bytes, big endian):
//   [0]      type (1=JOIN, 2=READY, 3=DATA, 4=WINDOW, 5=CLOSE, 6=CLOSE_ACK)
//   [1..3]   reserved (0)
//   [4..7]   bodyLen (uint32)
//   [8..15]  byteOffset (uint64)
//   [16..23] aux (uint64: record index for DATA)
//
// JOIN body (24 bytes, total 48 bytes):
//   [0..15]  sessionID (16B random)
//   [16..17] laneIndex (uint16)
//   [18..19] laneCount (uint16)
//   [20..23] receiveWindow (uint32)

const (
	stripeHeaderSize       = 24
	stripeJoinBodySize     = 24
	stripeMaxFrame         = 16384
	stripeDefaultLanes     = 4
	stripeMaxLanes         = 16
	stripeDefaultRxWindow  = 2 * 1024 * 1024
	stripeTypeJoin     byte = 1
	stripeTypeReady    byte = 2
	stripeTypeData     byte = 3
	stripeTypeWindow   byte = 4
	stripeTypeClose    byte = 5
	stripeTypeCloseAck byte = 6
)

type stripeHeader struct {
	typ     byte
	bodyLen uint32
	offset  uint64
	aux     uint64
}

func writeStripeFrame(w io.Writer, h stripeHeader, body []byte) error {
	var hdr [stripeHeaderSize]byte
	hdr[0] = h.typ
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(body)))
	binary.BigEndian.PutUint64(hdr[8:16], h.offset)
	binary.BigEndian.PutUint64(hdr[16:24], h.aux)
	if len(body) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	pkt := make([]byte, stripeHeaderSize+len(body))
	copy(pkt[:stripeHeaderSize], hdr[:])
	copy(pkt[stripeHeaderSize:], body)
	_, err := w.Write(pkt)
	return err
}

func readStripeFrame(r io.Reader) (stripeHeader, []byte, error) {
	var hdr [stripeHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return stripeHeader{}, nil, err
	}
	h := stripeHeader{
		typ:     hdr[0],
		bodyLen: binary.BigEndian.Uint32(hdr[4:8]),
		offset:  binary.BigEndian.Uint64(hdr[8:16]),
		aux:     binary.BigEndian.Uint64(hdr[16:24]),
	}
	if h.bodyLen > stripeMaxFrame*4 {
		return stripeHeader{}, nil, errors.New("stripe: frame exceeds max body length")
	}
	if h.bodyLen == 0 {
		return h, nil, nil
	}
	body := make([]byte, h.bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return stripeHeader{}, nil, err
	}
	return h, body, nil
}

type stripeLane struct {
	conn net.Conn
	wmu  sync.Mutex
}

// StripeConn aggregates N parallel lanes into one ordered net.Conn stream.
type StripeConn struct {
	lanes []*stripeLane
	l0    *stripeLane

	writeMu    sync.Mutex
	txIndex    uint64
	txOffset   uint64
	txCursor   int
	closed     atomic.Bool
	closeOnce  sync.Once

	rxMu        sync.Mutex
	rxCond      *sync.Cond
	rxReorder   map[uint64][]byte
	nextRxIndex uint64
	pendingRead []byte
	rxEOF       bool
	rxErr       error
}

func newStripeConn(lanes []net.Conn) *StripeConn {
	wrapped := make([]*stripeLane, len(lanes))
	for i, c := range lanes {
		wrapped[i] = &stripeLane{conn: c}
	}
	sc := &StripeConn{
		lanes:     wrapped,
		l0:        wrapped[0],
		rxReorder: make(map[uint64][]byte),
	}
	sc.rxCond = sync.NewCond(&sc.rxMu)
	for _, lane := range wrapped {
		go sc.readLaneLoop(lane)
	}
	return sc
}

func (s *StripeConn) readLaneLoop(lane *stripeLane) {
	for !s.closed.Load() {
		h, body, err := readStripeFrame(lane.conn)
		if err != nil {
			s.rxMu.Lock()
			if len(s.rxReorder) == 0 && !s.rxEOF {
				s.rxErr = err
				s.rxEOF = true
				s.rxCond.Broadcast()
			}
			s.rxMu.Unlock()
			return
		}
		switch h.typ {
		case stripeTypeData:
			s.rxMu.Lock()
			s.rxReorder[h.aux] = body
			s.rxCond.Broadcast()
			s.rxMu.Unlock()
		case stripeTypeClose:
			s.rxMu.Lock()
			s.rxEOF = true
			s.rxCond.Broadcast()
			s.rxMu.Unlock()
			return
		case stripeTypeWindow, stripeTypeCloseAck:
			// acknowledged
		}
	}
}

func (s *StripeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()

	for len(s.pendingRead) == 0 {
		if data, ok := s.rxReorder[s.nextRxIndex]; ok {
			delete(s.rxReorder, s.nextRxIndex)
			s.nextRxIndex++
			s.pendingRead = data
			break
		}
		if s.rxEOF {
			if s.rxErr != nil {
				return 0, s.rxErr
			}
			return 0, io.EOF
		}
		s.rxCond.Wait()
	}

	n := copy(p, s.pendingRead)
	s.pendingRead = s.pendingRead[n:]
	return n, nil
}

func (s *StripeConn) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > stripeMaxFrame {
			n = stripeMaxFrame
		}
		idx := s.txIndex
		off := s.txOffset
		s.txIndex++
		s.txOffset += uint64(n)

		lane := s.lanes[s.txCursor%len(s.lanes)]
		s.txCursor++

		lane.wmu.Lock()
		err := writeStripeFrame(lane.conn, stripeHeader{
			typ:    stripeTypeData,
			offset: off,
			aux:    idx,
		}, p[:n])
		lane.wmu.Unlock()
		if err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *StripeConn) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.l0.wmu.Lock()
		_ = writeStripeFrame(s.l0.conn, stripeHeader{typ: stripeTypeClose}, nil)
		s.l0.wmu.Unlock()

		s.rxMu.Lock()
		s.rxEOF = true
		s.rxCond.Broadcast()
		s.rxMu.Unlock()

		for _, lane := range s.lanes {
			_ = lane.conn.Close()
		}
	})
	return nil
}

func (s *StripeConn) LocalAddr() net.Addr  { return s.l0.conn.LocalAddr() }
func (s *StripeConn) RemoteAddr() net.Addr { return s.l0.conn.RemoteAddr() }
func (s *StripeConn) SetDeadline(t time.Time) error {
	for _, lane := range s.lanes {
		_ = lane.conn.SetDeadline(t)
	}
	return nil
}
func (s *StripeConn) SetReadDeadline(t time.Time) error {
	for _, lane := range s.lanes {
		_ = lane.conn.SetReadDeadline(t)
	}
	return nil
}
func (s *StripeConn) SetWriteDeadline(t time.Time) error {
	for _, lane := range s.lanes {
		_ = lane.conn.SetWriteDeadline(t)
	}
	return nil
}

// DialStripeCarrier opens N parallel Stealth (Noise NNpsk0) connections and joins them into one StripeConn.
func DialStripeCarrier(dialCtx CarrierDialer, password string, laneCount int) (net.Conn, error) {
	if laneCount <= 0 {
		laneCount = stripeDefaultLanes
	}
	if laneCount > stripeMaxLanes {
		laneCount = stripeMaxLanes
	}

	var sessionID [16]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, err
	}

	lanes := make([]net.Conn, laneCount)
	errCh := make(chan error, laneCount)
	var wg sync.WaitGroup
	for i := 0; i < laneCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := DialStealthCarrier(dialCtx, password)
			if err != nil {
				errCh <- err
				return
			}
			var joinBody [stripeJoinBodySize]byte
			copy(joinBody[0:16], sessionID[:])
			binary.BigEndian.PutUint16(joinBody[16:18], uint16(idx))
			binary.BigEndian.PutUint16(joinBody[18:20], uint16(laneCount))
			binary.BigEndian.PutUint32(joinBody[20:24], stripeDefaultRxWindow)

			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := writeStripeFrame(c, stripeHeader{typ: stripeTypeJoin}, joinBody[:]); err != nil {
				_ = c.Close()
				errCh <- err
				return
			}
			_ = c.SetWriteDeadline(time.Time{})
			lanes[idx] = c
		}(i)
	}
	wg.Wait()
	close(errCh)

	if len(errCh) > 0 {
		for _, c := range lanes {
			if c != nil {
				_ = c.Close()
			}
		}
		return nil, <-errCh
	}

	// Wait for READY on lane 0
	_ = lanes[0].SetReadDeadline(time.Now().Add(6 * time.Second))
	h, _, err := readStripeFrame(lanes[0])
	_ = lanes[0].SetReadDeadline(time.Time{})
	if err != nil || h.typ != stripeTypeReady {
		for _, c := range lanes {
			_ = c.Close()
		}
		return nil, fmt.Errorf("stripe: expected READY on lane 0 (err=%v)", err)
	}

	return newStripeConn(lanes), nil
}

type stripePendingSession struct {
	mu      sync.Mutex
	count   int
	lanes   []net.Conn
	joined  int
	created time.Time
}

// StripeAssembler collects incoming Stealth lanes on Entry and emits a complete *StripeConn once all lanes join.
type StripeAssembler struct {
	mu       sync.Mutex
	sessions map[[16]byte]*stripePendingSession
}

func NewStripeAssembler() *StripeAssembler {
	return &StripeAssembler{
		sessions: make(map[[16]byte]*stripePendingSession),
	}
}

// AcceptLane inspects an incoming TCP connection with Stealth NNpsk0, reads its JOIN frame,
// and returns (StripeConn, true, nil) once all N lanes of that session have joined.
// If more lanes are still pending, it returns (nil, false, nil).
func (a *StripeAssembler) AcceptLane(rawConn net.Conn, password string, hasUserForwarder bool) (InspectAction, *StripeConn, net.Conn, error) {
	action, sConn, err := InspectStealthTraffic(rawConn, password, hasUserForwarder)
	if err != nil || action != ActionReverseCarrier {
		return action, nil, sConn, err
	}

	_ = sConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	h, body, err := readStripeFrame(sConn)
	_ = sConn.SetReadDeadline(time.Time{})
	if err != nil || h.typ != stripeTypeJoin || len(body) != stripeJoinBodySize {
		_ = sConn.Close()
		return ActionDPIProbe, nil, nil, errors.New("stripe: invalid JOIN frame")
	}

	var sid [16]byte
	copy(sid[:], body[0:16])
	laneIdx := int(binary.BigEndian.Uint16(body[16:18]))
	laneCount := int(binary.BigEndian.Uint16(body[18:20]))
	if laneCount <= 0 || laneCount > stripeMaxLanes || laneIdx < 0 || laneIdx >= laneCount {
		_ = sConn.Close()
		return ActionDPIProbe, nil, nil, errors.New("stripe: invalid lane geometry")
	}

	a.mu.Lock()
	// Sweep stale incomplete sessions older than 15s
	now := time.Now()
	for k, st := range a.sessions {
		if now.Sub(st.created) > 15*time.Second {
			delete(a.sessions, k)
			st.mu.Lock()
			for _, lc := range st.lanes {
				if lc != nil {
					_ = lc.Close()
				}
			}
			st.mu.Unlock()
		}
	}

	sess, exists := a.sessions[sid]
	if !exists {
		sess = &stripePendingSession{
			count:   laneCount,
			lanes:   make([]net.Conn, laneCount),
			created: now,
		}
		a.sessions[sid] = sess
	}
	a.mu.Unlock()

	sess.mu.Lock()
	if sess.count != laneCount || sess.lanes[laneIdx] != nil {
		sess.mu.Unlock()
		_ = sConn.Close()
		return ActionDPIProbe, nil, nil, errors.New("stripe: duplicate or mismatched lane")
	}
	sess.lanes[laneIdx] = sConn
	sess.joined++
	complete := sess.joined == sess.count
	var readyLanes []net.Conn
	if complete {
		readyLanes = sess.lanes
	}
	sess.mu.Unlock()

	if !complete {
		return ActionReverseCarrier, nil, nil, nil
	}

	a.mu.Lock()
	delete(a.sessions, sid)
	a.mu.Unlock()

	_ = readyLanes[0].SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeStripeFrame(readyLanes[0], stripeHeader{
		typ:    stripeTypeReady,
		offset: stripeDefaultRxWindow,
		aux:    uint64(laneCount),
	}, nil); err != nil {
		for _, c := range readyLanes {
			_ = c.Close()
		}
		return ActionDPIProbe, nil, nil, err
	}
	_ = readyLanes[0].SetWriteDeadline(time.Time{})

	return ActionReverseCarrier, newStripeConn(readyLanes), nil, nil
}
