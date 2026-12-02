package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	RouteProtoTCP       byte = 0x01
	RouteProtoUDP       byte = 0x02
	RouteProtoUDPGaming byte = 0x03 // Low-latency gaming UDP with QoS + zero-alloc buffer pooling
	RouteProtoTUN       byte = 0x04 // Layer-3 TUN IP packet stream
	RouteProtoProbe     byte = 0xFF

	MaxUDPFrameSize = 65505

	activationMinPadding = 64
	activationMaxPadding = 512
)

var clientIPTagMagic = [4]byte{'A', 'R', 'C', 'I'}

func normalizeClientIPBytes(ip net.IP) []byte {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		out := make([]byte, 4)
		copy(out, v4)
		return out
	}
	if v6 := ip.To16(); v6 != nil {
		out := make([]byte, 16)
		copy(out, v6)
		return out
	}
	return nil
}

func clientIPTagChecksum(addrLen byte, ipBytes []byte) byte {
	csum := byte(0xA5) ^ clientIPTagMagic[0] ^ clientIPTagMagic[1] ^ clientIPTagMagic[2] ^ clientIPTagMagic[3] ^ addrLen
	for _, b := range ipBytes {
		csum ^= b
	}
	return csum
}

// EncodeClientIPHint encodes a client IP into a compact self-verifying tag:
// [4B "ARCI"][1B addrLen (4|16)][addrBytes][1B checksum].
func EncodeClientIPHint(ip net.IP) []byte {
	ipBytes := normalizeClientIPBytes(ip)
	if len(ipBytes) != 4 && len(ipBytes) != 16 {
		return nil
	}
	out := make([]byte, 6+len(ipBytes))
	copy(out[0:4], clientIPTagMagic[:])
	out[4] = byte(len(ipBytes))
	copy(out[5:5+len(ipBytes)], ipBytes)
	out[5+len(ipBytes)] = clientIPTagChecksum(byte(len(ipBytes)), ipBytes)
	return out
}

// DecodeClientIPHint extracts a client IP encoded at the start of padding/hint bytes.
func DecodeClientIPHint(buf []byte) (string, bool) {
	if len(buf) < 10 {
		return "", false
	}
	if buf[0] != clientIPTagMagic[0] || buf[1] != clientIPTagMagic[1] || buf[2] != clientIPTagMagic[2] || buf[3] != clientIPTagMagic[3] {
		return "", false
	}
	addrLen := int(buf[4])
	if (addrLen != 4 && addrLen != 16) || len(buf) < 6+addrLen {
		return "", false
	}
	ipBytes := buf[5 : 5+addrLen]
	if buf[5+addrLen] != clientIPTagChecksum(byte(addrLen), ipBytes) {
		return "", false
	}
	ip := net.IP(ipBytes)
	if ip == nil || ip.IsUnspecified() {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), true
	}
	return ip.String(), true
}

// WriteRoutingHeader writes a TLS 1.3 ApplicationData (0x17 0x03 0x03) record containing
// the 3-byte routing header [Proto, TargetPort_Hi, TargetPort_Lo] followed by variable-length
// CSPRNG padding (64..512 bytes), matching WaterWall ReverseServer's variable-size activation.
// An optional real client IP may be passed and embedded inside the padding for Exit telemetry/limiters;
// legacy Exit nodes ignore the padding bytes cleanly.
func WriteRoutingHeader(w io.Writer, proto byte, targetPort uint16, clientIP ...net.IP) error {
	var randLenBuf [2]byte
	_, _ = rand.Read(randLenBuf[:])
	padSpan := activationMaxPadding - activationMinPadding + 1
	padLen := activationMinPadding + (int(binary.BigEndian.Uint16(randLenBuf[:])) % padSpan)

	var hint []byte
	if len(clientIP) > 0 && clientIP[0] != nil {
		hint = EncodeClientIPHint(clientIP[0])
	}
	if len(hint) > padLen {
		padLen = len(hint)
	}

	recLen := 3 + padLen
	frame := make([]byte, 5+recLen)
	frame[0] = 0x17
	frame[1] = 0x03
	frame[2] = 0x03
	binary.BigEndian.PutUint16(frame[3:5], uint16(recLen))
	frame[5] = proto
	binary.BigEndian.PutUint16(frame[6:8], targetPort)
	_, _ = rand.Read(frame[8:])
	if len(hint) > 0 {
		copy(frame[8:8+len(hint)], hint)
	}

	_, err := w.Write(frame)
	return err
}

// ReadRoutingHeader reads either a TLS 1.3 framed variable-size activation record
// or a legacy 3-byte routing header from stream.
func ReadRoutingHeader(r io.Reader) (proto byte, targetPort uint16, err error) {
	proto, targetPort, _, err = ReadRoutingHeaderWithClientIP(r)
	return proto, targetPort, err
}

// ReadRoutingHeaderWithClientIP reads the routing activation header and extracts any
// embedded real client IP hint from the activation padding.
func ReadRoutingHeaderWithClientIP(r io.Reader) (proto byte, targetPort uint16, clientIP string, err error) {
	var first3 [3]byte
	if _, err := io.ReadFull(r, first3[:]); err != nil {
		return 0, 0, "", err
	}

	// TLS 1.3 ApplicationData framed variable-length activation record
	if first3[0] == 0x17 && first3[1] == 0x03 && first3[2] == 0x03 {
		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return 0, 0, "", err
		}
		recLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if recLen < 3 || recLen > 4096 {
			return 0, 0, "", fmt.Errorf("invalid routing activation record length: %d", recLen)
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, 0, "", err
		}
		if len(body) > 3 {
			if ip, ok := DecodeClientIPHint(body[3:]); ok {
				clientIP = ip
			}
		}
		return body[0], binary.BigEndian.Uint16(body[1:3]), clientIP, nil
	}

	// Legacy raw 3-byte header fallback
	return first3[0], binary.BigEndian.Uint16(first3[1:3]), "", nil
}
