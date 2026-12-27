package transport

import (
	"encoding/binary"
	"net"
	"time"
)

// Shared batch scratch buffers for the direct-TUN UDP framing wrappers.
// Each wrapper owns one instance; it is only touched by its carrier's single
// read pump and single send hook (under the wrapper's own tx lock if any).
type wrapperBatchBuffers struct {
	frames   [][]byte
	raw      [][]byte
	rawSizes []int
	rawFroms []net.Addr
}

func (b *wrapperBatchBuffers) frame(idx, size int) []byte {
	for len(b.frames) <= idx {
		b.frames = append(b.frames, nil)
	}
	if cap(b.frames[idx]) < size {
		b.frames[idx] = make([]byte, size)
	} else {
		b.frames[idx] = b.frames[idx][:size]
	}
	return b.frames[idx]
}

func (b *wrapperBatchBuffers) ensureRaw(n int) {
	if len(b.raw) >= n {
		return
	}
	b.raw = make([][]byte, n)
	for i := range b.raw {
		b.raw[i] = make([]byte, 4096)
	}
	b.rawSizes = make([]int, n)
	b.rawFroms = make([]net.Addr, n)
}

func batchN(bufs [][]byte, sizes []int, froms []net.Addr) int {
	n := len(bufs)
	if len(sizes) < n {
		n = len(sizes)
	}
	if len(froms) < n {
		n = len(froms)
	}
	return n
}

// batchReadFramed reads raw frames in one recvmmsg batch, validates/decapsulates
// each with extract, and returns the first non-empty decoded batch.
func batchReadFramed(br PacketBatchConn, scratch *wrapperBatchBuffers, bufs [][]byte, sizes []int, froms []net.Addr,
	extract func(raw []byte) ([]byte, bool)) (int, error) {
	n := batchN(bufs, sizes, froms)
	if n == 0 {
		return 0, nil
	}
	scratch.ensureRaw(n)
	for {
		got, err := br.ReadBatch(scratch.raw[:n], scratch.rawSizes[:n], scratch.rawFroms[:n])
		if err != nil {
			return 0, err
		}
		out := 0
		for i := 0; i < got && out < n; i++ {
			payload, ok := extract(scratch.raw[i][:scratch.rawSizes[i]])
			if !ok || len(payload) == 0 {
				continue
			}
			sizes[out] = copy(bufs[out], payload)
			froms[out] = scratch.rawFroms[i]
			out++
		}
		if out > 0 {
			return out, nil
		}
	}
}

// --- DTLS 1.3 camouflage wrapper ---

func (c *dtls13PacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, dtls13HeaderLen+len(p))
		frame[0], frame[1], frame[2] = 0x17, 0xfe, 0xfd
		binary.BigEndian.PutUint16(frame[3:5], 1)
		frame[5], frame[6] = 0, 0
		binary.BigEndian.PutUint32(frame[7:11], s)
		binary.BigEndian.PutUint16(frame[11:13], uint16(len(p)))
		copy(frame[dtls13HeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *dtls13PacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < dtls13HeaderLen || raw[0] != 0x17 || raw[1] != 0xfe || raw[2] != 0xfd {
			return nil, false
		}
		recLen := int(binary.BigEndian.Uint16(raw[11:13]))
		if recLen <= 0 || dtls13HeaderLen+recLen > len(raw) {
			recLen = len(raw) - dtls13HeaderLen
		}
		return raw[dtls13HeaderLen : dtls13HeaderLen+recLen], true
	})
}

// --- QUIC v1 short-header wrapper ---

func (c *quicV1PacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, quicV1HeaderLen+len(p))
		frame[0] = 0x41 | byte((s&1)<<5)
		copy(frame[1:9], c.dcid[:])
		binary.BigEndian.PutUint16(frame[9:11], uint16(s))
		copy(frame[quicV1HeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *quicV1PacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < quicV1HeaderLen || (raw[0]&0x40) == 0 {
			return nil, false
		}
		for i := 0; i < 8; i++ {
			if raw[1+i] != c.dcid[i] {
				return nil, false
			}
		}
		return raw[quicV1HeaderLen:], true
	})
}

// --- SRTP media lookalike wrapper ---

func (c *srtpPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, srtpHeaderLen+len(p))
		frame[0], frame[1] = 0x80, 0x60
		binary.BigEndian.PutUint16(frame[2:4], uint16(s))
		binary.BigEndian.PutUint32(frame[4:8], c.ts.Add(3000))
		binary.BigEndian.PutUint32(frame[8:12], c.ssrc)
		copy(frame[srtpHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *srtpPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < srtpHeaderLen || (raw[0]&0xc0) != 0x80 {
			return nil, false
		}
		if binary.BigEndian.Uint32(raw[8:12]) != c.ssrc {
			return nil, false
		}
		return raw[srtpHeaderLen:], true
	})
}

// --- WireGuard stealth header wrapper ---

func (c *wgStealthPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, wgStealthHeaderLen+len(p))
		mask := byte(s)
		frame[0], frame[1], frame[2], frame[3] = c.magic[0]^mask, c.magic[1]^mask, c.magic[2]^mask, c.magic[3]
		binary.BigEndian.PutUint32(frame[4:8], s)
		copy(frame[wgStealthHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *wgStealthPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < wgStealthHeaderLen {
			return nil, false
		}
		mask := raw[7]
		if raw[0] != c.magic[0]^mask || raw[1] != c.magic[1]^mask || raw[2] != c.magic[2]^mask || raw[3] != c.magic[3] {
			return nil, false
		}
		return raw[wgStealthHeaderLen:], true
	})
}

// --- DNSCrypt response lookalike wrapper ---

func (c *dnsCryptPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, dnsCryptHeaderLen+len(p))
		binary.BigEndian.PutUint16(frame[0:2], uint16(s))
		binary.BigEndian.PutUint16(frame[2:4], 0x8180)
		binary.BigEndian.PutUint16(frame[4:6], 1)
		binary.BigEndian.PutUint16(frame[6:8], 1)
		copy(frame[8:12], c.magic[:])
		copy(frame[dnsCryptHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *dnsCryptPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < dnsCryptHeaderLen || binary.BigEndian.Uint16(raw[2:4]) != 0x8180 {
			return nil, false
		}
		for i := 0; i < 4; i++ {
			if raw[8+i] != c.magic[i] {
				return nil, false
			}
		}
		return raw[dnsCryptHeaderLen:], true
	})
}

// --- NTP server lookalike wrapper ---

func (c *ntpPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		frame := c.batch.frame(i, ntpHeaderLen+len(p))
		frame[0], frame[1], frame[2], frame[3] = 0x24, 0x02, 0x06, 0xec
		copy(frame[4:8], c.magic[:])
		copy(frame[ntpHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *ntpPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < ntpHeaderLen || raw[0] != 0x24 {
			return nil, false
		}
		for i := 0; i < 4; i++ {
			if raw[4+i] != c.magic[i] {
				return nil, false
			}
		}
		return raw[ntpHeaderLen:], true
	})
}

// --- OpenVPN DCO lookalike wrapper ---

func (c *openvpnDCOPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := c.seq.Add(1)
		frame := c.batch.frame(i, openvpnDCOHeaderLen+len(p))
		frame[0] = 0x48
		copy(frame[1:4], c.magic[:])
		binary.BigEndian.PutUint32(frame[4:8], s)
		copy(frame[openvpnDCOHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *openvpnDCOPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < openvpnDCOHeaderLen || raw[0] != 0x48 {
			return nil, false
		}
		for i := 0; i < 3; i++ {
			if raw[1+i] != c.magic[i] {
				return nil, false
			}
		}
		return raw[openvpnDCOHeaderLen:], true
	})
}

// --- ENet lookalike wrapper ---

func (c *enetPacketConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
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
		s := uint16(c.seq.Add(1))
		nowMs := uint16(time.Now().UnixMilli() & 0xFFFF)
		frame := c.batch.frame(i, enetHeaderLen+len(p))
		binary.BigEndian.PutUint16(frame[0:2], enetFlagSentTime|c.peerTag)
		binary.BigEndian.PutUint16(frame[2:4], nowMs)
		frame[4], frame[5] = enetCmdSendReliable, 0x00
		binary.BigEndian.PutUint16(frame[6:8], s)
		binary.BigEndian.PutUint16(frame[8:10], uint16(len(p)))
		copy(frame[enetHeaderLen:], p)
		frames[i] = frame
	}
	if _, err := bw.WriteBatch(frames, to); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (c *enetPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	br, ok := c.PacketConn.(PacketBatchConn)
	if !ok {
		k, a, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], froms[0] = k, a
		return 1, nil
	}
	return batchReadFramed(br, &c.batch, bufs, sizes, froms, func(raw []byte) ([]byte, bool) {
		if len(raw) < enetHeaderLen {
			return nil, false
		}
		hdrWord := binary.BigEndian.Uint16(raw[0:2])
		if (hdrWord&enetFlagSentTime) == 0 || (hdrWord&enetPeerIDMask) != c.peerTag || raw[4] != enetCmdSendReliable {
			return nil, false
		}
		dataLen := int(binary.BigEndian.Uint16(raw[8:10]))
		if dataLen <= 0 || enetHeaderLen+dataLen > len(raw) {
			return nil, false
		}
		return raw[enetHeaderLen : enetHeaderLen+dataLen], true
	})
}
