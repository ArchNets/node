package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

// FlexString handles JSON values that can be either numbers or strings.
type FlexString string

func (fs *FlexString) UnmarshalJSON(data []byte) error {
	if string(data) == "null" || len(data) == 0 {
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*fs = FlexString(s)
		return nil
	}
	var i int64
	if err := json.Unmarshal(data, &i); err != nil {
		return err
	}
	*fs = FlexString(strconv.FormatInt(i, 10))
	return nil
}

func (fs FlexString) String() string {
	return string(fs)
}

type ServerConfigResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data *Data  `json:"data"`
}

type Data struct {
	TrafficReportThreshold int               `json:"traffic_report_threshold"`
	PushInterval           int               `json:"push_interval"`
	PullInterval           int               `json:"pull_interval"`
	IPStrategy             string            `json:"ip_strategy"`
	DNS                    *[]DNSItem        `json:"dns"`
	Block                  *[]string         `json:"block"`
	Outbound               *[]Outbound       `json:"outbound"`
	Routing                *[]RoutingRule    `json:"routing"`
	Balancers              *[]Balancer       `json:"balancers"`
	Observatory            *Observatory      `json:"observatory"`
	BurstObservatory       *BurstObservatory `json:"burst_observatory"`
	StatsPolicy            *StatsPolicy      `json:"stats_policy"`
	Protocols              *[]Protocol       `json:"protocols"`
	Total                  int               `json:"total"`

	// Connectivity-check bypass. Absent in older panels, so both stay zero-valued
	// and the feature is off unless the panel opts in.
	BypassConnectivityChecks bool      `json:"bypass_connectivity_checks,omitempty"`
	ConnectivityCheckDomains *[]string `json:"connectivity_check_domains,omitempty"`
}

type DNSItem struct {
	Proto   string   `json:"proto"`
	Address string   `json:"address"`
	Domains []string `json:"domains"`
}

type Outbound struct {
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	Address          string   `json:"address"`
	Port             int      `json:"port"`
	Password         string   `json:"password"`
	Transport        string   `json:"transport,omitempty"`
	Host             string   `json:"host,omitempty"`
	Path             string   `json:"path,omitempty"`
	XhttpMode        string   `json:"xhttp_mode,omitempty"`
	ServiceName      string   `json:"service_name,omitempty"`
	TCPHeaderType    string   `json:"tcp_header_type,omitempty"`
	TCPHeaderHost    []string `json:"tcp_header_host,omitempty"`
	TCPHeaderPath    string   `json:"tcp_header_path,omitempty"`
	Security         string   `json:"security,omitempty"`
	SNI              string   `json:"sni,omitempty"`
	AllowInsecure    bool     `json:"allow_insecure,omitempty"`
	Fingerprint      string   `json:"fingerprint,omitempty"`
	RealityPublicKey string   `json:"reality_public_key,omitempty"`
	RealityShortId   string   `json:"reality_short_id,omitempty"`
	RealitySpiderX   string   `json:"reality_spider_x,omitempty"`
	Flow             string   `json:"flow,omitempty"`
	Cipher           string   `json:"cipher,omitempty"`
	User             string   `json:"user,omitempty"`
	Encryption       string   `json:"encryption,omitempty"` // VLESS encryption: "none", "mlkem768x25519plus", etc.

	// WireGuard outbound extensions
	WireguardPrivateKey    string `json:"wireguard_private_key,omitempty"`
	WireguardAddress       string `json:"wireguard_address,omitempty"`
	WireguardMTU           int    `json:"wireguard_mtu,omitempty"`
	WireguardPeerPublicKey string `json:"wireguard_peer_public_key,omitempty"`
	WireguardPeerEndpoint  string `json:"wireguard_peer_endpoint,omitempty"`
	WireguardReserved      string `json:"wireguard_reserved,omitempty"`

	// WireguardPeerPresharedKey maps to peers[].preSharedKey on the Xray wireguard
	// outbound. It is peer-level and optional; omitted from the config when empty.
	WireguardPeerPresharedKey string `json:"wireguard_peer_preshared_key,omitempty"`

	// DomainStrategy is the panel-selected per-outbound domain resolution strategy.
	// wireguard outbounds map it to settings.domainStrategy (Force* family only);
	// every other protocol maps it to streamSettings.sockopt.domainStrategy, which
	// also accepts the AsIs / Use* families. Empty means "not configured" and the
	// node keeps its previous behaviour.
	DomainStrategy string `json:"domain_strategy,omitempty"`

	DialerProxy   string `json:"dialer_proxy,omitempty"`
	EchConfigList string `json:"ech_config_list,omitempty"`
}

type Balancer struct {
	Tag         string   `json:"tag"`
	Selector    []string `json:"selector"`
	Strategy    string   `json:"strategy,omitempty"`
	FallbackTag string   `json:"fallback_tag,omitempty"`
}

type Observatory struct {
	SubjectSelector   []string `json:"subject_selector"`
	ProbeURL          string   `json:"probe_url,omitempty"`
	ProbeInterval     string   `json:"probe_interval,omitempty"`
	EnableConcurrency bool     `json:"enable_concurrency,omitempty"`
}

type BurstObservatory struct {
	SubjectSelector []string    `json:"subject_selector"`
	PingConfig      *PingConfig `json:"ping_config,omitempty"`
}

type PingConfig struct {
	Destination  string `json:"destination,omitempty"`
	Connectivity string `json:"connectivity,omitempty"`
	Interval     string `json:"interval,omitempty"`
	Timeout      string `json:"timeout,omitempty"`
	Sampling     int    `json:"sampling,omitempty"`
}

type RoutingRule struct {
	InboundTags []string `json:"inbound_tags,omitempty"`
	OutboundTag string   `json:"outbound_tag,omitempty"`
	BalancerTag string   `json:"balancer_tag,omitempty"`
	Network     string   `json:"network,omitempty"`
	Domain      []string `json:"domain,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Port        string   `json:"port,omitempty"`
	SourceIP    []string `json:"source_ip,omitempty"`
	SourcePort  string   `json:"source_port,omitempty"`
	Protocol    []string `json:"protocol,omitempty"`
	User        []string `json:"user,omitempty"`
	Attrs       string   `json:"attrs,omitempty"`
}

type StatsPolicy struct {
	InboundUplink    bool `json:"inbound_uplink"`
	InboundDownlink  bool `json:"inbound_downlink"`
	OutboundUplink   bool `json:"outbound_uplink"`
	OutboundDownlink bool `json:"outbound_downlink"`
}

type Sockopt struct {
	Mark                 int      `json:"mark"`
	TCPFastOpen          bool     `json:"tcp_fast_open"`
	TCPKeepAliveInterval int      `json:"tcp_keep_alive_interval"`
	TCPKeepAliveIdle     int      `json:"tcp_keep_alive_idle"`
	TCPMaxSeg            int      `json:"tcp_max_seg"`
	TCPUserTimeout       int      `json:"tcp_user_timeout"`
	TCPWindowClamp       int      `json:"tcp_window_clamp"`
	Mptcp                bool     `json:"mptcp"`
	Penetrate            bool     `json:"penetrate"`
	V6Only               bool     `json:"v6_only"`
	DomainStrategy       string   `json:"domain_strategy"`
	TCPCongestion        string   `json:"tcp_congestion"`
	TProxy               string   `json:"tproxy"`
	DialerProxy          string   `json:"dialer_proxy"`
	InterfaceName        string   `json:"interface_name"`
	TrustedXForwardedFor []string `json:"trustedXForwardedFor"`
	AddressPortStrategy  string   `json:"address_port_strategy"`
	HappyEyeballs        bool     `json:"happy_eyeballs"`
	CustomSockopt        string   `json:"custom_sockopt"`
}

type RealityLimitFallback struct {
	AfterBytes       uint64 `json:"after_bytes"`
	BytesPerSec      uint64 `json:"bytes_per_sec"`
	BurstBytesPerSec uint64 `json:"burst_bytes_per_sec"`
}

type Protocol struct {
	// Entry-pool capacity control, pushed by the panel (doc/entry-pools-plan.md §8).
	// All four are zero-valued when the server is not part of an entry pool, which keeps the
	// previous behaviour exactly: no cap, no shaping.
	MaxClients       int  `json:"max_clients,omitempty"`
	FairShareEnabled bool `json:"fair_share_enabled,omitempty"`
	BandwidthMbps    int  `json:"bandwidth_mbps,omitempty"`
	FairShareMinMbps int  `json:"fair_share_min_mbps,omitempty"`
	// CapacityGroup ties all inbounds of one server together so the cap and the fair share apply
	// to the box, not to each inbound separately. Empty = every inbound is its own group.
	CapacityGroup string `json:"capacity_group,omitempty"`

	Type                         string               `json:"type"`
	Port                         int                  `json:"port"`
	ListenIP                     string               `json:"listen_ip"` // Listen IP (default: 0.0.0.0, use 127.0.0.1 for reverse proxy)
	Enable                       bool                 `json:"enable"`
	Security                     string               `json:"security"`
	SNI                          string               `json:"sni"`
	AllowInsecure                bool                 `json:"allow_insecure"`
	Fingerprint                  string               `json:"fingerprint"`
	Alpn                         []string             `json:"alpn"`
	RealityServerAddr            string               `json:"reality_server_addr"`
	RealityServerPort            int                  `json:"reality_server_port"`
	RealityPrivateKey            string               `json:"reality_private_key"`
	RealityPublicKey             string               `json:"reality_public_key"`
	RealityShortID               string               `json:"reality_short_id"`
	RealityShortIds              []string             `json:"reality_short_ids"`
	RealitySpiderX               string               `json:"reality_spider_x"`
	RealityShow                  bool                 `json:"reality_show"`
	RealityXver                  uint64               `json:"reality_xver"`
	RealityServerNames           []string             `json:"reality_server_names"`
	RealityMinClientVer          string               `json:"reality_min_client_ver"`
	RealityMaxClientVer          string               `json:"reality_max_client_ver"`
	RealityMaxTimeDiff           uint64               `json:"reality_max_time_diff"`
	RealityMldsa65Seed           string               `json:"reality_mldsa65_seed"`
	RealityMldsa65Verify         string               `json:"reality_mldsa65_verify"`
	RealityMasterKeyLog          string               `json:"reality_master_key_log"`
	RealityLimitFallbackUpload   RealityLimitFallback `json:"reality_limit_fallback_upload"`
	RealityLimitFallbackDownload RealityLimitFallback `json:"reality_limit_fallback_download"`
	Transport                    string               `json:"transport"`
	Host                         string               `json:"host"`
	Path                         string               `json:"path"`
	ServiceName                  string               `json:"service_name"`
	Cipher                       string               `json:"cipher"`
	ServerKey                    string               `json:"server_key"`
	Flow                         string               `json:"flow"`
	HopPorts                     string               `json:"hop_ports"`
	HopInterval                  int                  `json:"hop_interval"`
	ObfsPassword                 string               `json:"obfs_password"`
	DisableSNI                   bool                 `json:"disable_sni"`
	ReduceRTT                    bool                 `json:"reduce_rtt"`
	UDPRelayMode                 string               `json:"udp_relay_mode"`
	CongestionController         string               `json:"congestion_controller"`
	Multiplex                    string               `json:"multiplex"`
	PaddingScheme                string               `json:"padding_scheme"`
	UpMbps                       int                  `json:"up_mbps"`
	DownMbps                     int                  `json:"down_mbps"`
	Obfs                         string               `json:"obfs"`
	ObfsHost                     string               `json:"obfs_host"`
	ObfsPath                     string               `json:"obfs_path"`
	XHTTPMode                    string               `json:"xhttp_mode"`
	XHTTPExtra                   string               `json:"xhttp_extra"`
	Encryption                   string               `json:"encryption"`
	EncryptionMode               string               `json:"encryption_mode"`
	EncryptionRTT                string               `json:"encryption_rtt"`
	EncryptionTicket             string               `json:"encryption_ticket"`
	EncryptionServerPadding      string               `json:"encryption_server_padding"`
	EncryptionPrivateKey         string               `json:"encryption_private_key"`
	EncryptionClientPadding      string               `json:"encryption_client_padding"`
	EncryptionPassword           string               `json:"encryption_password"`
	CertMode                     string               `json:"cert_mode"`
	CertDNSProvider              string               `json:"cert_dns_provider"`
	CertDNSProviderId            int64                `json:"cert_dns_provider_id,omitempty"`
	CertDNSEnv                   string               `json:"cert_dns_env"`
	CertFile                     string               `json:"cert_file"`
	KeyFile                      string               `json:"key_file"`
	EchServerKeys                string               `json:"ech_server_keys,omitempty"`
	EchConfigList                string               `json:"ech_config_list,omitempty"`
	AcceptProxyProtocol          bool                 `json:"accept_proxy_protocol"`

	// Shared static credentials (used by SOCKS/HTTP if configured)
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`

	// TCP HTTP Header obfuscation (for VMess/VLESS with tcp transport)
	TCPHeaderType    string            `json:"tcp_header_type"` // "none" or "http"
	TCPHeaderHost    []string          `json:"tcp_header_host"` // Host header values (e.g., ["www.digikala.com", "example.com"])
	TCPHeaderPath    string            `json:"tcp_header_path"` // Request path (e.g., "/incredible-offers")
	TCPHeaderMethod  string            `json:"tcp_header_method"`
	TCPHeaderHeaders map[string]string `json:"tcp_header_headers"`
	Sockopt          Sockopt           `json:"sockopt"`

	// SSH-specific fields
	SSHHostKeyPath string `json:"ssh_host_key_path"` // Path to SSH host key file
	SSHBanner      string `json:"ssh_banner"`        // Custom SSH banner message
	SSHUdpgwAddr   string `json:"ssh_udpgw_addr"`    // Local addr to intercept as native udpgw (default "127.0.0.1:7300")

	// ShadowTLS-specific fields
	ShadowTLSVersion     int    `json:"shadowtls_version"`                // 1, 2 or 3
	ShadowTLSHandshake   string `json:"shadowtls_handshake"`              // Handshake server (e.g., www.google.com:443)
	ShadowTLSStrictMode  bool   `json:"shadowtls_strict_mode"`            // Require TLS 1.3
	ShadowsocksPort      int    `json:"shadowsocks_port"`                 // Local Shadowsocks port to forward to
	ShadowsocksMethod    string `json:"shadowsocks_method,omitempty"`     // Cipher/method sent by panel
	ShadowsocksServerKey string `json:"shadowsocks_server_key,omitempty"` // Server PSK for 2022 ciphers
	ShadowsocksListen    string `json:"shadowsocks_listen,omitempty"`     // default "127.0.0.1"
	ShadowsocksNetwork   string `json:"shadowsocks_network,omitempty"`    // default "tcp"
	ShadowsocksExternal  bool   `json:"shadowsocks_external,omitempty"`   // true = do NOT auto-provision

	// WireGuard-specific fields
	WireguardInterface  string `json:"wireguard_interface"`   // Interface name (e.g., wg0)
	WireguardPrivateKey string `json:"wireguard_private_key"` // Server private key (auto-generated)
	WireguardPublicKey  string `json:"wireguard_public_key"`  // Server public key (auto-generated)
	WireguardAddress    string `json:"wireguard_address"`     // Server IP and subnet (e.g., 10.0.0.1/24)
	WireguardMTU        int    `json:"wireguard_mtu"`         // MTU size (default: 1420)
	WireguardDNS        string `json:"wireguard_dns"`         // DNS servers (e.g., 1.1.1.1,8.8.8.8)

	// AmneziaWG-specific fields
	AmneziaJc                     int        `json:"amnezia_jc"`
	AmneziaJmin                   int        `json:"amnezia_jmin"`
	AmneziaJmax                   int        `json:"amnezia_jmax"`
	AmneziaS1                     int        `json:"amnezia_s1"`
	AmneziaS2                     int        `json:"amnezia_s2"`
	AmneziaS3                     int        `json:"amnezia_s3"`
	AmneziaS4                     int        `json:"amnezia_s4"`
	AmneziaH1                     FlexString `json:"amnezia_h1"`
	AmneziaH2                     FlexString `json:"amnezia_h2"`
	AmneziaH3                     FlexString `json:"amnezia_h3"`
	AmneziaH4                     FlexString `json:"amnezia_h4"`
	AmneziaI1                     FlexString `json:"amnezia_i1"`
	AmneziaI2                     FlexString `json:"amnezia_i2"`
	AmneziaI3                     FlexString `json:"amnezia_i3"`
	AmneziaI4                     FlexString `json:"amnezia_i4"`
	AmneziaI5                     FlexString `json:"amnezia_i5"`
	AmneziaHeaderProtectionKey    FlexString `json:"amnezia_header_protection_key"`
	AmneziaContentPaddingAddition FlexString `json:"amnezia_content_padding_addition"`
	AmneziaRekeyAfterTime         FlexString `json:"amnezia_rekey_after_time"`
	AmneziaRekeyTimeout           FlexString `json:"amnezia_rekey_timeout"`
	AmneziaRejectAfterTime        FlexString `json:"amnezia_reject_after_time"`
	AmneziaKeepaliveTimeout       FlexString `json:"amnezia_keepalive_timeout"`
	AmneziaMaxHandshakeAttempts   FlexString `json:"amnezia_max_handshake_attempts"`
	AmneziaRandomTrailers         bool       `json:"amnezia_random_trailers"`
	AmneziaDisableCookies         bool       `json:"amnezia_disable_cookies"`

	// IPsec/IKEv2/L2TP fields
	IPsecPSK         string `json:"ipsec_psk"`          // Pre-Shared Key for IPsec
	L2TPSharedSecret string `json:"l2tp_shared_secret"` // L2TP shared secret
	IPsecAuthMethod  string `json:"ipsec_auth_method"`  // Authentication method: eap-mschapv2, psk
	IPsecDNS         string `json:"ipsec_dns"`          // DNS servers for VPN clients (e.g. "8.8.8.8,1.1.1.1")
	IPsecSubnet      string `json:"ipsec_subnet"`       // IP pool subnet (e.g. "10.10.0.0/16")
	IPsecMTU         int    `json:"ipsec_mtu"`          // MTU for L2TP PPP links (default: 1400)

	// Per-inbound TPROXY fields (provided by backend)
	EnableTProxy        bool   `json:"enable_tproxy"`
	TProxySubnet        string `json:"tproxy_subnet"`
	TProxyPort          int    `json:"tproxy_port"`
	TProxyBypassUDP     bool   `json:"tproxy_bypass_udp"`
	DropICMPUnreachable bool   `json:"drop_icmp_unreachable"`

	// OpenVPN-specific fields
	OpenVPNSubnet     string `json:"openvpn_subnet"`
	OpenVPNProto      string `json:"openvpn_proto"`      // Transport: "both", "udp", or "tcp" (default: both)
	OpenVPNTCPPort    int    `json:"openvpn_tcp_port"`   // Secondary TCP port for dual mode (defaults to Port if 0)
	OpenVPNTlsCrypt   string `json:"openvpn_tls_crypt"`  // tls-crypt static key content (from admin panel)
	OpenVPNTunMTU     int    `json:"openvpn_tun_mtu"`    // Tunnel MTU (default: 1320)
	OpenVPNTCPMSS     int    `json:"openvpn_tcpmss"`     // TCP MSS clamp (default: 1240)
	OpenVPNSndbuf     int    `json:"openvpn_sndbuf"`     // Socket send buffer in bytes (0 = OS autotune)
	OpenVPNRcvbuf     int    `json:"openvpn_rcvbuf"`     // Socket receive buffer in bytes (0 = OS autotune)
	OpenVPNTxQueueLen int    `json:"openvpn_txqueuelen"` // TX queue length (default: 1000)

	// MTProto (Telegram proxy) fields
	MTProtoFakeTLSDomain string `json:"mtproto_fake_tls_domain"` // FakeTLS fronting hostname (SNI)
	MTProtoAdTag         string `json:"mtproto_ad_tag"`          // @MTProxybot sponsored-channel ad tag (32 hex chars)
	MTProtoPublicIP      string `json:"mtproto_public_ip"`       // Public IP advertised to Telegram middle proxies (optional)
	MTProtoRegisterKey   string `json:"mtproto_register_key"`    // Stable 32-hex key registered with @MTProxybot
}

func GetServerConfig(c *ClientV2) (*ServerConfigResponse, error) {
	client := c.Client
	path := fmt.Sprintf("/v2/server/%d", c.ServerId)
	r, err := client.
		R().
		SetHeader("If-None-Match", c.ServerConfigEtag).
		SetHeader("Cache-Control", "no-cache, no-store").
		SetHeader("Pragma", "no-cache").
		ForceContentType("application/json").
		Get(path)

	// Prioritize error checking to avoid processing invalid responses
	if err != nil {
		return nil, fmt.Errorf("failed to access %s: %v", client.BaseURL+path, err.Error())
	}
	if r == nil {
		return nil, fmt.Errorf("server returned empty response")
	}

	// Check HTTP status code
	if r.StatusCode() == 304 {
		return nil, nil
	}
	if r.StatusCode() >= 400 {
		body := r.Body()
		return nil, fmt.Errorf("failed to access %s: %s", client.BaseURL+path, string(body))
	}

	// Only check hash on successful response
	hash := sha256.Sum256(r.Body())
	newBodyHash := hex.EncodeToString(hash[:])
	if c.responseBodyHash == newBodyHash {
		return nil, nil
	}
	c.responseBodyHash = newBodyHash
	c.ServerConfigEtag = r.Header().Get("ETag")

	// Remember the hash of the raw outbound array so the panel can verify when the
	// node has applied the current outbound config (see MarkAppliedOutboundHash).
	var rawOutbound struct {
		Data struct {
			Outbound json.RawMessage `json:"outbound"`
		} `json:"data"`
	}
	if err := json.Unmarshal(r.Body(), &rawOutbound); err == nil && len(rawOutbound.Data.Outbound) > 0 {
		outboundHash := sha256.Sum256(rawOutbound.Data.Outbound)
		setPendingAppliedOutboundHash(hex.EncodeToString(outboundHash[:]))
	}

	defer func() {
		if r.RawBody() != nil {
			r.RawBody().Close()
		}
	}()

	resp := &ServerConfigResponse{}
	err = json.Unmarshal(r.Body(), resp)
	if err != nil {
		return nil, fmt.Errorf("failed to decode response body: %s", err)
	}
	if resp.Data == nil {
		return nil, fmt.Errorf("server configuration data is empty")
	}
	if resp.Data.Protocols == nil {
		emptyList := make([]Protocol, 0)
		resp.Data.Protocols = &emptyList
	}
	return resp, nil
}
