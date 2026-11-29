package transport

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// RTMP / RTMPS carrier (ported from WaterWall's RtmpClient / RtmpServer profile).
//
// Wire sequence:
//   1. Standard RTMP 1.0 handshake: C0(0x03) + C1(1536B) <-> S0(0x03) + S1(1536B) + S2(1536B) -> C2(1536B).
//   2. Standard RTMP chunk stream setup: SetChunkSize(65536), AMF0 connect("live"), createStream, publish("tunnel")
//      and server _result + onStatus("NetStream.Publish.Start").
//   3. Bidirectional payload carried in RTMP FlexStream / AMF0 data messages (type 15) with WaterWall's
//      `ww.data` prefix `{0x00, 0x02, 0x00, 0x07, 'w', 'w', '.', 'd', 'a', 't', 'a', 0x11, 0x0c}` + U29 length.
//   4. End-to-end authenticated Noise NNpsk0 Stealth encryption runs inside the RTMP ww.data stream.

const (
	rtmpVersionByte      = 0x03
	rtmpHandshakeSize    = 1536
	rtmpChunkMaxSize     = 65536
	rtmpTypeSetChunkSize = 0x01
	rtmpTypeFlexStream   = 0x0F // RTMP_TYPE_FLEX_STREAM (15)
	rtmpTypeAMF0Data     = 0x12 // 18
	rtmpTypeAMF0Cmd      = 0x14 // 20
	rtmpDataChunkID      = 0x06
	rtmpCmdChunkID       = 0x03
)

var rtmpWWDataPrefix = []byte{0x00, 0x02, 0x00, 0x07, 'w', 'w', '.', 'd', 'a', 't', 'a', 0x11, 0x0c}

func encodeAMF0String(b *bytes.Buffer, s string) {
	b.WriteByte(0x02)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s)))
	b.Write(l[:])
	b.WriteString(s)
}

func encodeAMF0Number(b *bytes.Buffer, v float64) {
	b.WriteByte(0x00)
	var raw [8]byte
	// Avoid math import by handling 0 and small integers directly or using IEEE 754 bit encoding
	var bits uint64
	switch v {
	case 0:
		bits = 0
	case 1:
		bits = 0x3ff0000000000000
	case 2:
		bits = 0x4000000000000000
	case 3:
		bits = 0x4008000000000000
	case 4:
		bits = 0x4010000000000000
	default:
		bits = 0x3ff0000000000000
	}
	binary.BigEndian.PutUint64(raw[:], bits)
	b.Write(raw[:])
}

func encodeAMF0PropString(b *bytes.Buffer, key, val string) {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(key)))
	b.Write(l[:])
	b.WriteString(key)
	encodeAMF0String(b, val)
}

func encodeRTMPSetChunkSize(size uint32) []byte {
	var body [4]byte
	binary.BigEndian.PutUint32(body[:], size&0x7fffffff)
	return buildRTMPChunkMessage(0x02, rtmpTypeSetChunkSize, 0, body[:], rtmpChunkMaxSize)
}

func buildRTMPConnectPayload(app, tcURL string) []byte {
	var b bytes.Buffer
	encodeAMF0String(&b, "connect")
	encodeAMF0Number(&b, 1)
	b.WriteByte(0x03) // Object start
	encodeAMF0PropString(&b, "app", app)
	encodeAMF0PropString(&b, "tcUrl", tcURL)
	encodeAMF0PropString(&b, "flashVer", "FMLE/3.0 (compatible; FMSc/1.0)")
	b.Write([]byte{0x00, 0x00, 0x09}) // Object end
	return b.Bytes()
}

func buildRTMPPublishPayload(streamName string) []byte {
	var b bytes.Buffer
	encodeAMF0String(&b, "publish")
	encodeAMF0Number(&b, 2)
	b.WriteByte(0x05) // Null
	encodeAMF0String(&b, streamName)
	encodeAMF0String(&b, "live")
	return b.Bytes()
}

func buildRTMPServerPublishReady() []byte {
	var b bytes.Buffer
	encodeAMF0String(&b, "onStatus")
	encodeAMF0Number(&b, 0)
	b.WriteByte(0x05) // Null
	b.WriteByte(0x03) // Object
	encodeAMF0PropString(&b, "level", "status")
	encodeAMF0PropString(&b, "code", "NetStream.Publish.Start")
	encodeAMF0PropString(&b, "description", "Start publishing")
	b.Write([]byte{0x00, 0x00, 0x09})
	return b.Bytes()
}

func buildRTMPChunkMessage(cid byte, msgType byte, streamID uint32, payload []byte, chunkSize int) []byte {
	if chunkSize <= 0 {
		chunkSize = rtmpChunkMaxSize
	}
	var out bytes.Buffer
	out.Grow(12 + len(payload) + len(payload)/chunkSize + 4)

	// fmt=0 (11-byte basic/msg header + 1-byte basic header)
	out.WriteByte(cid & 0x3f)
	out.Write([]byte{0, 0, 0}) // 3B timestamp
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	out.Write(lenBuf[1:4]) // 3B msg length
	out.WriteByte(msgType)
	var sidLE [4]byte
	binary.LittleEndian.PutUint32(sidLE[:], streamID)
	out.Write(sidLE[:])

	off := 0
	for off < len(payload) {
		if off > 0 {
			out.WriteByte(0xC0 | (cid & 0x3f)) // fmt=3 continuation
		}
		end := off + chunkSize
		if end > len(payload) {
			end = len(payload)
		}
		out.Write(payload[off:end])
		off = end
	}
	return out.Bytes()
}

func encodeU29(val uint32, out []byte) int {
	if val >= 0x200000 {
		out[0] = byte(0x80 | (val >> 22))
		out[1] = byte(0x80 | ((val >> 15) & 0x7f))
		out[2] = byte(0x80 | ((val >> 8) & 0x7f))
		out[3] = byte(val)
		return 4
	}
	n := 0
	if val >= 0x4000 {
		out[n] = byte(0x80 | (val >> 14))
		n++
	}
	if val >= 0x80 {
		out[n] = byte(0x80 | ((val >> 7) & 0x7f))
		n++
	}
	out[n] = byte(val & 0x7f)
	return n + 1
}

func decodeU29(b []byte) (uint32, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	var v uint32
	for i := 0; i < len(b) && i < 4; i++ {
		if i == 3 {
			v = (v << 8) | uint32(b[i])
			if v < 0x200000 {
				return 0, 0, false
			}
			return v, 4, true
		}
		v = (v << 7) | uint32(b[i]&0x7f)
		if b[i]&0x80 != 0 {
			continue
		}
		if i != 0 && v < (1<<(7*uint(i))) {
			return 0, 0, false
		}
		return v, i + 1, true
	}
	return 0, 0, false
}

func encodeWWDataBody(p []byte) []byte {
	var u29 [4]byte
	uLen := encodeU29((uint32(len(p))<<1)|1, u29[:])
	body := make([]byte, len(rtmpWWDataPrefix)+uLen+len(p))
	copy(body, rtmpWWDataPrefix)
	copy(body[len(rtmpWWDataPrefix):], u29[:uLen])
	copy(body[len(rtmpWWDataPrefix)+uLen:], p)
	return body
}

func decodeWWDataBody(body []byte) ([]byte, bool) {
	if len(body) <= len(rtmpWWDataPrefix) || !bytes.Equal(body[:len(rtmpWWDataPrefix)], rtmpWWDataPrefix) {
		return nil, false
	}
	uVal, uLen, ok := decodeU29(body[len(rtmpWWDataPrefix):])
	if !ok || (uVal&1) == 0 {
		return nil, false
	}
	payloadLen := int(uVal >> 1)
	start := len(rtmpWWDataPrefix) + uLen
	if payloadLen < 0 || start+payloadLen != len(body) {
		return nil, false
	}
	return body[start:], true
}

type rtmpChunkStreamState struct {
	msgLen  uint32
	msgType byte
	buf     bytes.Buffer
}

type rtmpChunkConn struct {
	net.Conn
	r            *bufio.Reader
	rxChunkSize  int
	txChunkSize  int
	chunkStates  map[byte]*rtmpChunkStreamState
	lastCID      byte
	pendingRead  []byte
	wmu          sync.Mutex
	rmu          sync.Mutex
}

func newRTMPChunkConn(conn net.Conn, r *bufio.Reader) *rtmpChunkConn {
	return &rtmpChunkConn{
		Conn:        conn,
		r:           r,
		rxChunkSize: rtmpChunkMaxSize,
		txChunkSize: rtmpChunkMaxSize,
		chunkStates: make(map[byte]*rtmpChunkStreamState),
	}
}

func (c *rtmpChunkConn) NetConn() net.Conn { return c.Conn }

func (c *rtmpChunkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 32768 {
			n = 32768
		}
		body := encodeWWDataBody(p[:n])
		wire := buildRTMPChunkMessage(rtmpDataChunkID, rtmpTypeFlexStream, 1, body, c.txChunkSize)
		if _, err := c.Conn.Write(wire); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *rtmpChunkConn) readNextMessage() (byte, []byte, error) {
	for {
		b0, err := c.r.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		fmtType := b0 >> 6
		cid := b0 & 0x3f
		if cid == 0 {
			b1, err := c.r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			cid = 64 + b1
		} else if cid == 1 {
			var b12 [2]byte
			if _, err := io.ReadFull(c.r, b12[:]); err != nil {
				return 0, nil, err
			}
			cid = 64 + b12[0]
		}
		c.lastCID = cid

		st, ok := c.chunkStates[cid]
		if !ok {
			st = &rtmpChunkStreamState{}
			c.chunkStates[cid] = st
		}

		switch fmtType {
		case 0:
			var hdr [11]byte
			if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
				return 0, nil, err
			}
			ts := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
			st.msgLen = uint32(hdr[3])<<16 | uint32(hdr[4])<<8 | uint32(hdr[5])
			st.msgType = hdr[6]
			if ts == 0xffffff {
				var ext [4]byte
				if _, err := io.ReadFull(c.r, ext[:]); err != nil {
					return 0, nil, err
				}
			}
			st.buf.Reset()
		case 1:
			var hdr [7]byte
			if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
				return 0, nil, err
			}
			ts := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
			st.msgLen = uint32(hdr[3])<<16 | uint32(hdr[4])<<8 | uint32(hdr[5])
			st.msgType = hdr[6]
			if ts == 0xffffff {
				var ext [4]byte
				if _, err := io.ReadFull(c.r, ext[:]); err != nil {
					return 0, nil, err
				}
			}
			st.buf.Reset()
		case 2:
			var hdr [3]byte
			if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
				return 0, nil, err
			}
			ts := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
			if ts == 0xffffff {
				var ext [4]byte
				if _, err := io.ReadFull(c.r, ext[:]); err != nil {
					return 0, nil, err
				}
			}
			st.buf.Reset()
		case 3:
			// continuation
		}

		if st.msgLen > 1<<20 {
			return 0, nil, errors.New("rtmp: message exceeds 1MB limit")
		}
		rem := int(st.msgLen) - st.buf.Len()
		if rem <= 0 {
			continue
		}
		toRead := rem
		if toRead > c.rxChunkSize {
			toRead = c.rxChunkSize
		}
		chunk := make([]byte, toRead)
		if _, err := io.ReadFull(c.r, chunk); err != nil {
			return 0, nil, err
		}
		st.buf.Write(chunk)

		if st.buf.Len() == int(st.msgLen) {
			msgBytes := append([]byte(nil), st.buf.Bytes()...)
			st.buf.Reset()
			if st.msgType == rtmpTypeSetChunkSize && len(msgBytes) >= 4 {
				newSize := int(binary.BigEndian.Uint32(msgBytes[:4]) & 0x7fffffff)
				if newSize >= 128 && newSize <= 1<<20 {
					c.rxChunkSize = newSize
				}
				continue
			}
			return st.msgType, msgBytes, nil
		}
	}
}

func (c *rtmpChunkConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pendingRead) == 0 {
		mType, body, err := c.readNextMessage()
		if err != nil {
			return 0, err
		}
		if mType == rtmpTypeFlexStream || mType == rtmpTypeAMF0Data {
			if data, ok := decodeWWDataBody(body); ok {
				c.pendingRead = append(c.pendingRead[:0], data...)
				continue
			}
		}
	}
	n := copy(p, c.pendingRead)
	c.pendingRead = c.pendingRead[:copy(c.pendingRead, c.pendingRead[n:])]
	return n, nil
}

// VerifyRTMPInitiator checks if initial wire bytes look like an RTMP 1.0 C0+C1 handshake.
func VerifyRTMPInitiator(data []byte) bool {
	if len(data) < 9 {
		return false
	}
	// C0 == 0x03, C1[4..7] == 0x00000000
	return data[0] == rtmpVersionByte && data[5] == 0 && data[6] == 0 && data[7] == 0 && data[8] == 0
}

// DialRTMPCarrier dials TCP (optionally wrapped in TLS 1.3 for RTMPS), completes the RTMP 1.0
// handshake + publish setup, and applies optional inner encryption ("stealth" default, "xor", or "none").
func DialRTMPCarrier(dialCtx CarrierDialer, useTLS bool, sni, password string, encMode ...string) (net.Conn, error) {
	conn, err := dialCtx()
	if err != nil {
		return nil, err
	}
	TuneTCPConn(conn)

	if useTLS {
		effSNI := CleanCustomTLSSNI(sni)
		if effSNI == "" {
			effSNI = "live.aparat.com"
		}
		tConn := tls.Client(conn, &tls.Config{
			ServerName:         effSNI,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		_ = tConn.SetDeadline(time.Now().Add(6 * time.Second))
		if err := tConn.Handshake(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tConn
	}

	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	// 1. Send C0 + C1
	var c0c1 [1 + rtmpHandshakeSize]byte
	c0c1[0] = rtmpVersionByte
	_, _ = rand.Read(c0c1[9:])
	if _, err := conn.Write(c0c1[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 2. Read S0 + S1 + S2
	r := bufio.NewReaderSize(conn, 8192)
	var s0s1s2 [1 + 2*rtmpHandshakeSize]byte
	if _, err := io.ReadFull(r, s0s1s2[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if s0s1s2[0] != rtmpVersionByte {
		_ = conn.Close()
		return nil, errors.New("rtmp: invalid server version")
	}

	// 3. Send C2 (echo S1) + SetChunkSize + connect + publish
	host := CleanCustomTLSSNI(sni)
	if host == "" {
		host = "live.aparat.com"
	}
	scheme := "rtmp"
	if useTLS {
		scheme = "rtmps"
	}
	var setup bytes.Buffer
	setup.Write(s0s1s2[1 : 1+rtmpHandshakeSize]) // C2
	setup.Write(encodeRTMPSetChunkSize(rtmpChunkMaxSize))
	setup.Write(buildRTMPChunkMessage(rtmpCmdChunkID, rtmpTypeAMF0Cmd, 0, buildRTMPConnectPayload("live", fmt.Sprintf("%s://%s/live", scheme, host)), rtmpChunkMaxSize))
	setup.Write(buildRTMPChunkMessage(rtmpCmdChunkID, rtmpTypeAMF0Cmd, 1, buildRTMPPublishPayload("tunnel"), rtmpChunkMaxSize))
	if _, err := conn.Write(setup.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	rc := newRTMPChunkConn(conn, r)
	// Wait for server onStatus NetStream.Publish.Start
	for {
		mType, body, err := rc.readNextMessage()
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if mType == rtmpTypeAMF0Cmd && bytes.Contains(body, []byte("NetStream.Publish.Start")) {
			break
		}
	}

	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	return HandshakeInnerStreamClient(rc, enc, password, true, false)
}

// InspectRTMPTraffic accepts an incoming RTMP/RTMPS connection on Entry, verifies the RTMP 1.0
// handshake + publish sequence, and authenticates the inner stream with optional encryption.
func InspectRTMPTraffic(rawConn net.Conn, tlsServerCfg *tls.Config, sni, password string, hasUserForwarder bool, encMode ...string) (InspectAction, net.Conn, error) {
	conn := rawConn
	if tlsServerCfg != nil {
		_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
		var hdr [5]byte
		nHdr, err := io.ReadFull(rawConn, hdr[:])
		if err != nil {
			if hasUserForwarder && nHdr > 0 {
				_ = rawConn.SetDeadline(time.Time{})
				return ActionUserClient, NewPrefixConn(rawConn, hdr[:nHdr]), nil
			}
			_ = rawConn.Close()
			return ActionDPIProbe, nil, err
		}
		if hdr[0] != 0x16 {
			if hasUserForwarder {
				_ = rawConn.SetDeadline(time.Time{})
				return ActionUserClient, NewPrefixConn(rawConn, hdr[:nHdr]), nil
			}
			_ = rawConn.Close()
			return ActionDPIProbe, nil, errors.New("rtmps: expected TLS handshake")
		}
		tConn := tls.Server(NewPrefixConn(rawConn, hdr[:nHdr]), tlsServerCfg)
		if err := tConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return ActionDPIProbe, nil, err
		}
		conn = tConn
	}

	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	var c0 [1]byte
	if _, err := io.ReadFull(conn, c0[:]); err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}
	if c0[0] != rtmpVersionByte {
		if hasUserForwarder && tlsServerCfg == nil {
			_ = conn.SetDeadline(time.Time{})
			return ActionUserClient, NewPrefixConn(conn, c0[:]), nil
		}
		_ = conn.Close()
		return ActionDPIProbe, nil, errors.New("rtmp: invalid client version")
	}

	var c1 [rtmpHandshakeSize]byte
	if _, err := io.ReadFull(conn, c1[:]); err != nil {
		if hasUserForwarder && tlsServerCfg == nil {
			_ = conn.SetDeadline(time.Time{})
			return ActionUserClient, NewPrefixConn(conn, append(c0[:], c1[:]...)), nil
		}
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}

	// Send S0 + S1 + S2
	var s0s1s2 [1 + 2*rtmpHandshakeSize]byte
	s0s1s2[0] = rtmpVersionByte
	_, _ = rand.Read(s0s1s2[9 : 1+rtmpHandshakeSize])
	copy(s0s1s2[1+rtmpHandshakeSize:], c1[:])
	if _, err := conn.Write(s0s1s2[:]); err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}

	r := bufio.NewReaderSize(conn, 8192)
	var c2 [rtmpHandshakeSize]byte
	if _, err := io.ReadFull(r, c2[:]); err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}

	rc := newRTMPChunkConn(conn, r)
	// Read connect + publish commands
	gotPublish := false
	for !gotPublish {
		mType, body, err := rc.readNextMessage()
		if err != nil {
			_ = conn.Close()
			return ActionDPIProbe, nil, err
		}
		if mType == rtmpTypeAMF0Cmd && bytes.Contains(body, []byte("publish")) {
			gotPublish = true
		}
	}

	// Send SetChunkSize + NetStream.Publish.Start
	var ack bytes.Buffer
	ack.Write(encodeRTMPSetChunkSize(rtmpChunkMaxSize))
	ack.Write(buildRTMPChunkMessage(rtmpCmdChunkID, rtmpTypeAMF0Cmd, 1, buildRTMPServerPublishReady(), rtmpChunkMaxSize))
	if _, err := conn.Write(ack.Bytes()); err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}

	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	sConn, err := HandshakeInnerStreamServer(rc, enc, password, true, false)
	if err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}
	return ActionReverseCarrier, sConn, nil
}
