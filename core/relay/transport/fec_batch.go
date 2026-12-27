package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"time"
)

const fecBatchReadWidth = 32

// getBatchFrame returns a reusable, distinct buffer for one outgoing FEC frame.
func (c *FECPacketConn) getBatchFrame(idx, size int) []byte {
	for len(c.batchFrames) <= idx {
		c.batchFrames = append(c.batchFrames, nil)
	}
	if cap(c.batchFrames[idx]) < size {
		c.batchFrames[idx] = make([]byte, size)
	} else {
		c.batchFrames[idx] = c.batchFrames[idx][:size]
	}
	return c.batchFrames[idx]
}

func (c *FECPacketConn) queuePending(data []byte, addr net.Addr) {
	c.recvMu.Lock()
	c.pending = append(c.pending, fecRebuiltPacket{data: data, addr: addr})
	c.recvMu.Unlock()
}

func (c *FECPacketConn) applyHeaderMask(buf []byte) {
	if c.headerMask == 0 || len(buf) < FECHeaderLen {
		return
	}
	h0 := binary.LittleEndian.Uint32(buf[0:4]) ^ uint32(c.headerMask>>32)
	h1 := binary.LittleEndian.Uint16(buf[4:6]) ^ uint16(c.headerMask&0xFFFF)
	binary.LittleEndian.PutUint32(buf[0:4], h0)
	binary.LittleEndian.PutUint16(buf[4:6], h1)
}

// encodeBatchLocked encodes bufs into FEC data frames and any due parity frames.
// Caller holds c.sendMu.
func (c *FECPacketConn) encodeBatchLocked(bufs [][]byte, addr net.Addr) ([][]byte, error) {
	frames := c.batchFrameSlices[:0]
	frameIdx := 0
	for _, p := range bufs {
		if len(p) > 65533 {
			return nil, errors.New("fec: packet exceeds max payload size")
		}
		bodyLen := FECLenPrefix + len(p)
		frameSize := FECHeaderLen + bodyLen
		buf := c.getBatchFrame(frameIdx, frameSize)
		frameIdx++
		binary.LittleEndian.PutUint32(buf[0:4], c.next)
		binary.LittleEndian.PutUint16(buf[4:6], fecTypeData)
		binary.LittleEndian.PutUint16(buf[6:8], uint16(bodyLen))
		copy(buf[fecHeaderSizePlus2:], p)
		c.next = (c.next + 1) % c.paws

		if cap(c.shardCache[c.shardCount]) < bodyLen {
			c.shardCache[c.shardCount] = make([]byte, bodyLen)
		}
		shardBuf := c.shardCache[c.shardCount][:bodyLen]
		copy(shardBuf, buf[FECHeaderLen:frameSize])
		c.shardCache[c.shardCount] = shardBuf
		c.shardCount++
		if bodyLen > c.maxSize {
			c.maxSize = bodyLen
		}
		c.sendPeer = addr

		c.applyHeaderMask(buf)
		frames = append(frames, buf)
		c.StatsDataPackets.Add(1)

		now := time.Now().UnixMilli()
		if c.shardCount == c.dataShards {
			if c.tsLatestPacket > 0 && now-c.tsLatestPacket < maxFECEncodeLatency {
				for i := 0; i < c.dataShards; i++ {
					shard := c.shardCache[i]
					slen := len(shard)
					if cap(shard) < c.maxSize {
						padded := make([]byte, c.maxSize)
						copy(padded, shard)
						c.shardCache[i] = padded
					} else {
						c.shardCache[i] = shard[:c.maxSize]
						clear(c.shardCache[i][slen:c.maxSize])
					}
					c.encodeCache[i] = c.shardCache[i][:c.maxSize]
				}
				for i := c.dataShards; i < c.totalShards; i++ {
					if cap(c.shardCache[i]) < c.maxSize {
						c.shardCache[i] = make([]byte, c.maxSize)
					} else {
						c.shardCache[i] = c.shardCache[i][:c.maxSize]
						clear(c.shardCache[i])
					}
					c.encodeCache[i] = c.shardCache[i][:c.maxSize]
				}

				if err := c.codec.Encode(c.encodeCache); err == nil {
					parityFrameSize := FECHeaderLen + c.maxSize
					for i := c.dataShards; i < c.totalShards; i++ {
						pbuf := c.getBatchFrame(frameIdx, parityFrameSize)
						frameIdx++
						binary.LittleEndian.PutUint32(pbuf[0:4], c.next)
						binary.LittleEndian.PutUint16(pbuf[4:6], fecTypeParity)
						copy(pbuf[FECHeaderLen:], c.shardCache[i][:c.maxSize])
						c.next = (c.next + 1) % c.paws
						c.applyHeaderMask(pbuf)
						frames = append(frames, pbuf)
						c.StatsParityPackets.Add(1)
					}
				} else {
					c.next = (c.next + uint32(c.parityShards)) % c.paws
				}
			} else {
				c.next = (c.next + uint32(c.parityShards)) % c.paws
			}
			c.shardCount = 0
			c.maxSize = 0
		}
		c.tsLatestPacket = now
	}
	c.batchFrameSlices = frames
	return frames, nil
}

// WriteBatch emits a batch of datagrams through FEC and, when the underlying
// carrier supports it, sends all resulting FEC frames in one batched call.
func (c *FECPacketConn) WriteBatch(bufs [][]byte, addr net.Addr) (int, error) {
	bw, ok := c.below.(PacketBatchConn)
	if !ok {
		sent := 0
		for _, p := range bufs {
			if _, err := c.WriteTo(p, addr); err != nil {
				return sent, err
			}
			sent++
		}
		return sent, nil
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	frames, err := c.encodeBatchLocked(bufs, addr)
	if err != nil {
		return 0, err
	}
	if len(frames) == 0 {
		return len(bufs), nil
	}
	if _, err := bw.WriteBatch(frames, addr); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// ReadBatch decodes a batch of carrier frames. It mirrors ReadFrom semantics:
// data packets and newly recovered packets are delivered as they become
// available, with no added latency and no wait for a full batch.
func (c *FECPacketConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	outN := len(bufs)
	if len(sizes) < outN {
		outN = len(sizes)
	}
	if len(froms) < outN {
		outN = len(froms)
	}
	if outN == 0 {
		return 0, nil
	}
	br, ok := c.below.(PacketBatchConn)
	if !ok {
		k, addr, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = k
		froms[0] = addr
		return 1, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	out := 0
	for out < outN {
		k, addr, ok := c.popPending(bufs[out])
		if !ok {
			break
		}
		sizes[out] = k
		froms[out] = addr
		out++
	}
	if out == outN {
		return out, nil
	}

	if len(c.batchRawBufs) < fecBatchReadWidth {
		c.batchRawBufs = make([][]byte, fecBatchReadWidth)
		for i := range c.batchRawBufs {
			c.batchRawBufs[i] = make([]byte, 65535)
		}
		c.batchRawSizes = make([]int, fecBatchReadWidth)
		c.batchRawFroms = make([]net.Addr, fecBatchReadWidth)
	}

	for out < outN && !c.closed.Load() {
		got, err := br.ReadBatch(c.batchRawBufs, c.batchRawSizes, c.batchRawFroms)
		if err != nil {
			if out > 0 {
				return out, nil
			}
			return 0, err
		}
		for i := 0; i < got && out < outN; i++ {
			raw := c.batchRawBufs[i][:c.batchRawSizes[i]]
			addr := c.batchRawFroms[i]
			if len(raw) < FECHeaderLen {
				continue
			}
			c.applyHeaderMask(raw) // XOR is its own inverse
			flag := binary.LittleEndian.Uint16(raw[4:6])
			if flag != fecTypeData && flag != fecTypeParity {
				if out < outN {
					sizes[out] = copy(bufs[out], raw)
					froms[out] = addr
					out++
				} else {
					c.queuePending(append([]byte(nil), raw...), addr)
				}
				continue
			}
			seqid := binary.LittleEndian.Uint32(raw[:4])
			if seqid >= c.paws {
				continue
			}
			payload, deliver := c.absorb(raw, addr)
			if deliver && len(payload) > 0 {
				if out < outN {
					sizes[out] = copy(bufs[out], payload)
					froms[out] = addr
					out++
				} else {
					c.queuePending(append([]byte(nil), payload...), addr)
				}
			}
			for out < outN {
				k, a, ok := c.popPending(bufs[out])
				if !ok {
					break
				}
				sizes[out] = k
				froms[out] = a
				out++
			}
		}
		if out > 0 {
			return out, nil
		}
	}
	return out, nil
}
