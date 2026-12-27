package transport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync/atomic"
	"time"
)

// ENet 1.3.18 wire-format UDP carrier (ported from WaterWall's EnetClient / EnetServer design).
//
// Wire layout per packet (unmodified ENet 1.3.18 ProtocolHeader + SendReliable command):
//   [0..1] peerID | 0x4000 (ENET_PROTOCOL_HEADER_FLAG_SENT_TIME)
//   [2..3] sentTime (16-bit millisecond timestamp)
//   [4]    command = 0x86 (ENET_PROTOCOL_COMMAND_SEND_RELIABLE=6 | ENET_PROTOCOL_COMMAND_FLAG_ACKNOWLEDGE=0x80)
//   [5]    channelID = 0x00
//   [6..7] reliableSequenceNumber (big-endian uint16)
//   [8..9] dataLength (big-endian uint16)
//   [10..] payload

const (
	enetHeaderLen         = 10
	enetFlagSentTime      = 0x4000
	enetCmdSendReliable   = 0x86
	enetPeerIDMask        = 0x0FFF
)

type enetPacketConn struct {
	net.PacketConn
	peerTag  uint16
	isServer bool
	seq      atomic.Uint32
	batch    wrapperBatchBuffers
}

// NewENetPacketConn wraps a net.PacketConn in unmodified ENet 1.3.18 reliable-command framing.
func NewENetPacketConn(pc net.PacketConn, password string, isServer bool) net.PacketConn {
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write([]byte("archnet-enet-1318-peer"))
	sum := mac.Sum(nil)
	peerTag := binary.BigEndian.Uint16(sum[:2]) & enetPeerIDMask
	return &enetPacketConn{
		PacketConn: pc,
		peerTag:    peerTag,
		isServer:   isServer,
	}
}

func (c *enetPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s := uint16(c.seq.Add(1))
	nowMs := uint16(time.Now().UnixMilli() & 0xFFFF)

	frame := make([]byte, enetHeaderLen+len(p))
	binary.BigEndian.PutUint16(frame[0:2], enetFlagSentTime|c.peerTag)
	binary.BigEndian.PutUint16(frame[2:4], nowMs)
	frame[4] = enetCmdSendReliable
	frame[5] = 0x00 // channel 0
	binary.BigEndian.PutUint16(frame[6:8], s)
	binary.BigEndian.PutUint16(frame[8:10], uint16(len(p)))
	copy(frame[enetHeaderLen:], p)

	if _, err := c.PacketConn.WriteTo(frame, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *enetPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := rawPacketBufPool.Get().(*[]byte)
	defer rawPacketBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		if n < enetHeaderLen {
			continue
		}
		hdrWord := binary.BigEndian.Uint16(buf[0:2])
		if (hdrWord&enetFlagSentTime) == 0 || (hdrWord&enetPeerIDMask) != c.peerTag {
			continue
		}
		if buf[4] != enetCmdSendReliable {
			continue
		}
		dataLen := int(binary.BigEndian.Uint16(buf[8:10]))
		if dataLen <= 0 || enetHeaderLen+dataLen > n {
			continue
		}
		copied := copy(p, buf[enetHeaderLen:enetHeaderLen+dataLen])
		return copied, addr, nil
	}
}

// ListenENetCarrier starts an ENet 1.3.18-framed UDP packet carrier listener with KCP/FEC.
func ListenENetCarrier(addr, password string, port int, settings ...KCPSettings) (*UDPCarrierListener, *net.UDPConn, error) {
	s := DefaultKCPSettings(true)
	if len(settings) > 0 {
		s = settings[0]
	}
	if s.MTU > 1340 {
		s.MTU = 1340
	}
	uAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, nil, err
	}
	uConn, err := net.ListenUDP("udp4", uAddr)
	if err != nil {
		return nil, nil, err
	}
	_ = uConn.SetReadBuffer(8 * 1024 * 1024)
	_ = uConn.SetWriteBuffer(8 * 1024 * 1024)
	wrapped := NewENetPacketConn(uConn, password, true)
	return newPacketCarrierListenerWithSettings(wrapped, password, s), uConn, nil
}

// DialENetCarrier dials an ENet 1.3.18-framed UDP packet carrier session with KCP/FEC.
func DialENetCarrier(ctx context.Context, addr, password string, port int, settings ...KCPSettings) (net.Conn, error) {
	s := DefaultKCPSettings(true)
	if len(settings) > 0 {
		s = settings[0]
	}
	if s.MTU > 1340 {
		s.MTU = 1340
	}
	rAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	uConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	_ = uConn.SetReadBuffer(8 * 1024 * 1024)
	_ = uConn.SetWriteBuffer(8 * 1024 * 1024)
	wrapped := NewENetPacketConn(uConn, password, false)
	return dialPacketCarrierWithSettings(ctx, wrapped, rAddr, password, s)
}
