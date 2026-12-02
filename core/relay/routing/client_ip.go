package routing

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/archnets/node/core/relay/protocol"
)

const (
	// L3ClientHintPort is bound ONLY on the internal antun TUN local IP on Exit
	// so Entry can inform Exit of the real external client IP for L3DirectUDP flows.
	L3ClientHintPort = 49998
)

type relayClientEntry struct {
	clientIP  string
	expiresAt int64
}

var (
	relayClientMu  sync.RWMutex
	relayClientMap = make(map[int]relayClientEntry) // local ephemeral port on Exit -> real client IP
)

// RegisterRelayClientEndpoint maps an Exit local forwarder ephemeral port to the real client IP.
func RegisterRelayClientEndpoint(localPort int, clientIP string) {
	if localPort <= 0 || clientIP == "" {
		return
	}
	clean := normalizeRelayClientIP(clientIP)
	if clean == "" {
		return
	}
	relayClientMu.Lock()
	relayClientMap[localPort] = relayClientEntry{
		clientIP:  clean,
		expiresAt: time.Now().Add(15 * time.Minute).Unix(),
	}
	relayClientMu.Unlock()
}

// UnregisterRelayClientEndpoint removes a local forwarder ephemeral port mapping.
func UnregisterRelayClientEndpoint(localPort int) {
	if localPort <= 0 {
		return
	}
	relayClientMu.Lock()
	delete(relayClientMap, localPort)
	relayClientMu.Unlock()
}

// LookupRelayClientEndpoint returns the real client IP mapped to a local forwarder ephemeral port.
func LookupRelayClientEndpoint(localPort int) string {
	if localPort <= 0 {
		return ""
	}
	now := time.Now().Unix()
	relayClientMu.RLock()
	entry, ok := relayClientMap[localPort]
	relayClientMu.RUnlock()
	if !ok || entry.expiresAt < now {
		return ""
	}
	return entry.clientIP
}

func isInternalRelayHopIP(raw string) bool {
	ip := net.ParseIP(normalizeRelayClientIP(raw))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// Relay L3 TUN point-to-point subnets (10.10.x.x - 10.29.x.x)
	return v4[0] == 10 && v4[1] >= 10 && v4[1] <= 29
}

// ResolveRelayClientIP replaces an internal relay hop IP (127.0.0.1 or 10.10.x.1)
// with the real external client IP when a local forwarder port mapping exists.
func ResolveRelayClientIP(remoteIP string, remotePort int) string {
	clean := normalizeRelayClientIP(remoteIP)
	if clean == "" {
		return ""
	}
	if remotePort > 0 && isInternalRelayHopIP(clean) {
		if realIP := LookupRelayClientEndpoint(remotePort); realIP != "" {
			return realIP
		}
	}
	return clean
}

func normalizeRelayClientIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimPrefix(s, "::ffff:")
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return s
}

// SendL3ClientHint notifies Exit's internal TUN hint listener of the real client IP for a local TUN ephemeral port.
func SendL3ClientHint(tunLocalIP, tunPeerIP string, localPort int, clientIP net.IP) {
	if tunPeerIP == "" || localPort <= 0 || clientIP == nil {
		return
	}
	tag := protocol.EncodeClientIPHint(clientIP)
	if len(tag) == 0 {
		return
	}
	pkt := make([]byte, 2+len(tag))
	binary.BigEndian.PutUint16(pkt[0:2], uint16(localPort))
	copy(pkt[2:], tag)

	var laddr *net.UDPAddr
	if ip := net.ParseIP(tunLocalIP); ip != nil {
		laddr = &net.UDPAddr{IP: ip, Port: 0}
	}
	raddr := &net.UDPAddr{IP: net.ParseIP(tunPeerIP), Port: L3ClientHintPort}
	if raddr.IP == nil {
		return
	}
	conn, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return
	}
	_, _ = conn.Write(pkt)
	_ = conn.Close()
}

// StartL3ClientHintListener listens strictly on the internal antun TUN local IP for L3 client IP hints.
func StartL3ClientHintListener(ctx context.Context, tunLocalIP string) {
	ip := net.ParseIP(tunLocalIP)
	if ip == nil {
		return
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: L3ClientHintPort})
	if err != nil {
		return
	}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	go func() {
		defer conn.Close()
		buf := make([]byte, 256)
		for {
			n, _, rErr := conn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 12 {
				continue
			}
			srcPort := int(binary.BigEndian.Uint16(buf[0:2]))
			if srcPort <= 0 {
				continue
			}
			if realIP, ok := protocol.DecodeClientIPHint(buf[2:n]); ok {
				RegisterRelayClientEndpoint(srcPort, realIP)
			}
		}
	}()
}
