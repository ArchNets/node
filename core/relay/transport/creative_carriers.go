package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync/atomic"
)

// ============================================================================
// l3-turn: STUN/TURN (RFC 5766/8656) Send/Data Indication lookalike.
// WebRTC media (Google Meet, browser games) and PlayStation voice use TURN.
// Wire shape: 20-byte STUN header (magic cookie 0x2112A442), XOR-PEER-ADDRESS
// attribute + DATA attribute carrying the tunnel payload.
// ============================================================================

const (
	stunHeaderLen   = 20
	stunMagicCookie = 0x2112A442
	stunAttrXorPeer = 0x0012
	stunAttrData    = 0x0013
	stunSendInd     = 0x0016
	stunDataInd     = 0x0017
)

type turnPacketConn struct {
	net.PacketConn
	isServer bool
	seq      atomic.Uint32
	batch    wrapperBatchBuffers
}

func NewTURNPacketConn(pc net.PacketConn, isServer bool) net.PacketConn {
	return &turnPacketConn{PacketConn: pc, isServer: isServer}
}

func stunPad4(n int) int { return (n + 3) &^ 3 }

func (c *turnPacketConn) buildFrame(idx, payloadLen int) []byte {
	attrsLen := (4 + 8) + (4 + stunPad4(payloadLen))
	frame := c.batch.frame(idx, stunHeaderLen+attrsLen)
	msgType := uint16(stunDataInd) // exit (server side) sends Data Indication to client
	if c.isServer {
		msgType = stunSendInd // entry (client side) sends Send Indication to server
	}
	binary.BigEndian.PutUint16(frame[0:2], msgType)
	binary.BigEndian.PutUint16(frame[2:4], uint16(attrsLen))
	binary.BigEndian.PutUint32(frame[4:8], stunMagicCookie)
	s := c.seq.Add(1)
	binary.BigEndian.PutUint64(frame[8:16], uint64(s)<<16|0x51f3)
	binary.BigEndian.PutUint32(frame[16:20], 0x9a7c0001^s)
	off := stunHeaderLen
	// XOR-PEER-ADDRESS (dummy documentation peer address)
	binary.BigEndian.PutUint16(frame[off:off+2], stunAttrXorPeer)
	binary.BigEndian.PutUint16(frame[off+2:off+4], 8)
	frame[off+4] = 0x00
	frame[off+5] = 0x01 // IPv4
	binary.BigEndian.PutUint16(frame[off+6:off+8], uint16(0x4e20)^uint16(stunMagicCookie>>16))
	peer := [4]byte{203, 0, 113, 7}
	for i := 0; i < 4; i++ {
		frame[off+8+i] = peer[i] ^ byte((uint32(stunMagicCookie)>>uint(24-8*i))&0xff)
	}
	off += 12
	// DATA attribute
	binary.BigEndian.PutUint16(frame[off:off+2], stunAttrData)
	binary.BigEndian.PutUint16(frame[off+2:off+4], uint16(payloadLen))
	off += 4
	return frame[off : off+stunPad4(payloadLen)] // payload + padding region; caller fills
}

func parseTURN(raw []byte) ([]byte, bool) {
	if len(raw) < stunHeaderLen || binary.BigEndian.Uint32(raw[4:8]) != stunMagicCookie {
		return nil, false
	}
	msgType := binary.BigEndian.Uint16(raw[0:2])
	if msgType != stunSendInd && msgType != stunDataInd {
		return nil, false
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if stunHeaderLen+msgLen > len(raw) {
		msgLen = len(raw) - stunHeaderLen
	}
	off := stunHeaderLen
	end := stunHeaderLen + msgLen
	for off+4 <= end {
		at := binary.BigEndian.Uint16(raw[off : off+2])
		al := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		off += 4
		if off+al > end {
			break
		}
		if at == stunAttrData && al > 0 {
			return raw[off : off+al], true
		}
		off += stunPad4(al)
	}
	return nil, false
}

func (c *turnPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	frame := c.buildFrame(0, len(p))
	copy(frame, p)
	// zero DATA padding
	for i := len(p); i < stunPad4(len(p)); i++ {
		frame[i] = 0
	}
	full := c.batch.frames[0]
	if _, err := c.PacketConn.WriteTo(full, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *turnPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := rawPacketBufPool.Get().(*[]byte)
	defer rawPacketBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		payload, ok := parseTURN(buf[:n])
		if !ok || len(payload) == 0 {
			continue
		}
		return copy(p, payload), addr, nil
	}
}

func (c *turnPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
	bw, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		for i, p := range bufs {
			if _, err := c.WriteTo(p, to); err != nil {
				return i, err
			}
		}
		return len(bufs), nil
	}
	frames := make([][]byte, len(bufs))
	for i, p := range bufs {
		payload := c.buildFrame(i, len(p))
		copy(payload, p)
		for k := len(p); k < stunPad4(len(p)); k++ {
			payload[k] = 0
		}
		frames[i] = c.batch.frames[i]
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *turnPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, parseTURN)
}

// ============================================================================
// l3-rustdesk: RustDesk self-hosted rendezvous/hole-punching lookalike.
// Real RustDesk uses protobuf RendezvousMessage over UDP 21116:
//   entry/client -> field 8  PunchHoleRequest  { id, nat_type, version, udp_port, socket_addr_v6=payload }
//   exit/server  -> field 11 PunchHoleResponse { socket_addr, pk=payload, is_udp=true }
// The payload rides a natural binary protobuf field (bytes), so packets look
// like RustDesk rendezvous traffic while remaining opaque ciphertext.
// ============================================================================

type rustDeskPacketConn struct {
	net.PacketConn
	isServer bool
	seq      atomic.Uint32
	peerID   string
	batch    wrapperBatchBuffers
}

func NewRustDeskPacketConn(pc net.PacketConn, password string, isServer bool) net.PacketConn {
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write([]byte("archnet-rustdesk-id"))
	sum := mac.Sum(nil)
	// 9-digit numeric RustDesk-style peer id
	v := binary.BigEndian.Uint32(sum[:4]) % 900000000
	id := make([]byte, 9)
	n := 100000000 + int(v)
	for i := 8; i >= 0; i-- {
		id[i] = byte('0' + n%10)
		n /= 10
	}
	return &rustDeskPacketConn{PacketConn: pc, isServer: isServer, peerID: string(id)}
}

func appendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendStringField(dst []byte, tag byte, s string) []byte {
	dst = append(dst, tag)
	dst = appendVarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendBytesField(dst []byte, tag byte, b []byte) []byte {
	dst = append(dst, tag)
	dst = appendVarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func (c *rustDeskPacketConn) encode(p []byte, scratch []byte) []byte {
	inner := scratch[:0]
	if c.isServer {
		// PunchHoleRequest (field 8 -> outer tag 0x42)
		inner = appendStringField(inner, 0x0a, c.peerID)        // id = 1
		inner = append(inner, 0x10, 0x02)                       // nat_type = 2 (SYMMETRIC)
		inner = appendStringField(inner, 0x32, "1.4.5-archnet") // version = 6
		inner = append(inner, 0x38, 0x90, 0xa5, 0x01)           // udp_port = 21136
		inner = appendBytesField(inner, 0x52, p)                // socket_addr_v6 = 10
		out := make([]byte, 0, len(inner)+4)
		out = append(out, 0x42) // RendezvousMessage field 8
		out = appendVarint(out, uint64(len(inner)))
		return append(out, inner...)
	}
	// PunchHoleResponse (field 11 -> outer tag 0x5a)
	inner = appendBytesField(inner, 0x0a, []byte{0, 1, 0, 0}) // socket_addr = 1
	inner = appendBytesField(inner, 0x12, p)                  // pk = 2 (opaque key bytes)
	inner = append(inner, 0x48, 0x01)                         // is_udp = 9
	out := make([]byte, 0, len(inner)+4)
	out = append(out, 0x5a) // RendezvousMessage field 11
	out = appendVarint(out, uint64(len(inner)))
	return append(out, inner...)
}

func skipProtoValue(raw []byte, off, wire int) (int, bool) {
	switch wire {
	case 0: // varint
		for off < len(raw) {
			if raw[off]&0x80 == 0 {
				return off + 1, true
			}
			off++
		}
		return 0, false
	case 1:
		if off+8 > len(raw) {
			return 0, false
		}
		return off + 8, true
	case 2:
		l, n := binary.Uvarint(raw[off:])
		if n <= 0 || off+n+int(l) > len(raw) {
			return 0, false
		}
		return off + n + int(l), true
	case 5:
		if off+4 > len(raw) {
			return 0, false
		}
		return off + 4, true
	}
	return 0, false
}

func parseRustDesk(raw []byte) ([]byte, bool) {
	if len(raw) < 4 {
		return nil, false
	}
	outerTag := raw[0]
	if outerTag != 0x42 && outerTag != 0x5a {
		return nil, false
	}
	outerLen, n := binary.Uvarint(raw[1:])
	if n <= 0 || 1+n+int(outerLen) > len(raw) {
		return nil, false
	}
	inner := raw[1+n : 1+n+int(outerLen)]
	off := 0
	for off < len(inner) {
		tag, tn := binary.Uvarint(inner[off:])
		if tn <= 0 {
			return nil, false
		}
		off += tn
		wire := int(tag & 7)
		if wire == 2 {
			l, ln := binary.Uvarint(inner[off:])
			if ln <= 0 || off+ln+int(l) > len(inner) {
				return nil, false
			}
			val := inner[off+ln : off+ln+int(l)]
			// PunchHoleRequest.socket_addr_v6 = field10 (tag 0x52) or
			// PunchHoleResponse.pk = field2 (tag 0x12)
			if tag == 0x52 || tag == 0x12 {
				return val, true
			}
			off += ln + int(l)
			continue
		}
		next, ok := skipProtoValue(inner, off, wire)
		if !ok {
			return nil, false
		}
		off = next
	}
	return nil, false
}

func (c *rustDeskPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	frame := c.encode(p, nil)
	if _, err := c.PacketConn.WriteTo(frame, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *rustDeskPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := rawPacketBufPool.Get().(*[]byte)
	defer rawPacketBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		payload, ok := parseRustDesk(buf[:n])
		if !ok || len(payload) == 0 {
			continue
		}
		return copy(p, payload), addr, nil
	}
}

func (c *rustDeskPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
	bw, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		for i, p := range bufs {
			if _, err := c.WriteTo(p, to); err != nil {
				return i, err
			}
		}
		return len(bufs), nil
	}
	frames := make([][]byte, len(bufs))
	for i, p := range bufs {
		frame := c.encode(p, nil)
		buf := c.batch.frame(i, len(frame))
		copy(buf, frame)
		frames[i] = buf
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *rustDeskPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, parseRustDesk)
}
