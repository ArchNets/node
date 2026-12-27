package transport

import "strings"

// TransportSpec defines the capabilities and default parameters for a relay/L3 transport.
type TransportSpec struct {
	ID                string
	Label             string
	IsQuic            bool
	IsPacket          bool
	IsMux             bool
	IsL3              bool
	NeedsSNI          bool
	NeedsTLSServerCfg bool
	NoCarrierPort     bool
	DefaultHalfDuplex bool
	DefaultFisher     bool
}

var transportCatalog = []TransportSpec{
	{ID: "stealth", Label: "Stealth (Noise NNpsk0)", DefaultHalfDuplex: true},
	{ID: "scrap", Label: "Scrap (HTTP POST Upload + Nginx Decoy)", IsMux: true},
	{ID: "sudoku", Label: "Sudoku (Printable ASCII Mask + Stealth)", IsMux: true},
	{ID: "rtmp", Label: "RTMP (Live Video Stream + Stealth)", IsMux: true},
	{ID: "rtmps", Label: "RTMPS (TLS 1.3 Live Video + Stealth)", IsMux: true, NeedsTLSServerCfg: true},
	{ID: "enet", Label: "ENet (Game UDP 1.3.18 + KCP)", IsPacket: true, IsMux: true},
	{ID: "tcpmux", Label: "TCPMux (Multiplexed TCP)", IsMux: true},
	{ID: "tcp", Label: "Raw TCP", DefaultHalfDuplex: true},
	{ID: "ws-reverse", Label: "WebSocket (Nginx Decoy)", DefaultHalfDuplex: true},
	{ID: "wsmux", Label: "WSMux (Multiplexed WS)", IsMux: true},
	{ID: "wss-reverse", Label: "WSS (TLS 1.3 + Decoy)", NeedsTLSServerCfg: true, DefaultHalfDuplex: true},
	{ID: "wssmux", Label: "WSSMux (Multiplexed WSS)", IsMux: true, NeedsTLSServerCfg: true},
	{ID: "quic-reverse", Label: "QUIC (UDP Streams)", IsQuic: true},
	{ID: "quic", Label: "QUIC (UDP Streams)", IsQuic: true},
	{ID: "kcp", Label: "KCP (UDP + FEC)", IsPacket: true, IsMux: true},
	{ID: "udp", Label: "UDP Datagram Pool", IsPacket: true, IsMux: true},
	{ID: "pck", Label: "PCK (Stateless Packet TCP)", IsPacket: true, IsMux: true},
	{ID: "xdi", Label: "XDI (ICMP Echo Tunnel)", IsPacket: true, IsMux: true, NoCarrierPort: true},
	{ID: "tls-reverse", Label: "TLS 1.3", NeedsTLSServerCfg: true, DefaultHalfDuplex: true},
	{ID: "reverse-reality", Label: "Reality (TLS 1.3 Camouflage)", NeedsSNI: true, DefaultHalfDuplex: true, DefaultFisher: true},
	{ID: "l3-udp", Label: "L3 TUN • UDP Datagram", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-quic", Label: "L3 TUN • QUIC Datagram", IsQuic: true, IsL3: true},
	{ID: "l3-pck", Label: "L3 TUN • PCK (Stateless Packet)", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-xdi", Label: "L3 TUN • XDI (ICMP Echo)", IsPacket: true, IsMux: true, IsL3: true, NoCarrierPort: true},
	{ID: "l3-sni", Label: "L3 TUN • SNI Spoofed Packet", IsPacket: true, IsMux: true, IsL3: true, NeedsSNI: true},
	{ID: "l3-bip", Label: "L3 TUN • BIP (Protocol 58 Raw)", IsPacket: true, IsMux: true, IsL3: true, NoCarrierPort: true},
	{ID: "l3-ipip", Label: "L3 TUN • IPIP (Protocol 4 Raw)", IsPacket: true, IsMux: true, IsL3: true, NoCarrierPort: true},
	{ID: "l3-gre", Label: "L3 TUN • GRE (Protocol 47 Raw)", IsPacket: true, IsMux: true, IsL3: true, NoCarrierPort: true},
	{ID: "l3-fou-gre", Label: "L3 TUN • FOU GRE (Kernel UDP)", IsL3: true, DefaultHalfDuplex: false},
	{ID: "l3-6to4", Label: "L3 TUN • 6to4 SIT IPIP6", IsL3: true, DefaultHalfDuplex: false},
	{ID: "l3-6to4-gre", Label: "L3 TUN • 6to4 SIT IP6GRE", IsL3: true, DefaultHalfDuplex: false},
	{ID: "l3-dtls", Label: "L3 TUN • DTLS 1.3 Camouflage", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-enet", Label: "L3 TUN • ENet Game UDP", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-quic-v1", Label: "L3 TUN • QUIC v1 Short Header", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-rudp-fec", Label: "L3 TUN • RUDP 2+1 XOR FEC", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-dnscrypt", Label: "L3 TUN • DNSCrypt Response", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-wg-stealth", Label: "L3 TUN • WG Stealth Header", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-ntp", Label: "L3 TUN • NTPv4 Server Lookalike", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-openvpn-dco", Label: "L3 TUN • OpenVPN DCO Lookalike", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-srtp", Label: "L3 TUN • SRTP Media Stream", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-turn", Label: "L3 TUN • TURN/STUN Media Lookalike", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-rustdesk", Label: "L3 TUN • RustDesk Rendezvous Lookalike", IsPacket: true, IsMux: true, IsL3: true},
	{ID: "l3-tcp", Label: "L3 TUN • Reliable TCP Stream", IsL3: true, DefaultHalfDuplex: true},
	{ID: "spoof", Label: "IP Spoofing Carrier", IsPacket: true, IsMux: true, IsL3: true},
}

// GetTransportSpec returns the TransportSpec for a given transport ID (falling back to reverse-reality).
func GetTransportSpec(id string) TransportSpec {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, spec := range transportCatalog {
		if spec.ID == norm {
			return spec
		}
	}
	return TransportSpec{
		ID:                "reverse-reality",
		Label:             "Reality (TLS 1.3 Camouflage)",
		DefaultHalfDuplex: true,
		DefaultFisher:     true,
	}
}

// IsPortFreeTransport reports whether the given transport operates purely at the raw IP layer
// without requiring a Layer 4 TCP or UDP carrier port.
func IsPortFreeTransport(id string) bool {
	return GetTransportSpec(id).NoCarrierPort
}

// AllRelayDriverMethods returns all tunnel method strings handled by RelayDriver.
func AllRelayDriverMethods() []string {
	methods := make([]string, 0, len(transportCatalog)+3)
	for _, spec := range transportCatalog {
		methods = append(methods, spec.ID)
	}
	methods = append(methods, "relay", "waterwall", "")
	return methods
}
