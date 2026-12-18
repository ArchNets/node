package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

var (
	sharedMultiMu   sync.Mutex
	sharedListeners = make(map[int]*CarrierPortDemuxer)
)

// DemuxTarget holds registration info for a tunnel engine attached to a shared carrier port.
type DemuxTarget struct {
	TunnelID       int
	EntryServerIP  string
	EntryServerIPs []string
	ExitServerIP   string
	ExitServerIPs  []string
	FloatingIPs    []string
	Transport      string
	Password       string
	SNI            string
	OriginIP       string
	WSPath         string
	TargetFwd      int64
	Handler        func(net.Conn)
	UserFwdFn      func(net.Conn, uint16)
}

func (t *DemuxTarget) matchesPeerIP(peerIP string) bool {
	if peerIP == "" {
		return false
	}
	candidates := make([]string, 0, 2+len(t.EntryServerIPs)+len(t.ExitServerIPs)+len(t.FloatingIPs))
	candidates = append(candidates, t.EntryServerIP, t.ExitServerIP)
	candidates = append(candidates, t.EntryServerIPs...)
	candidates = append(candidates, t.ExitServerIPs...)
	candidates = append(candidates, t.FloatingIPs...)
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == peerIP {
			return true
		}
	}
	return false
}

// CarrierPortDemuxer manages a single master OS listener on a given port (e.g. 443)
// and multiplexes incoming carrier connections across multiple registered tunnel engines.
type CarrierPortDemuxer struct {
	port    int
	ln      net.Listener
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.RWMutex
	targets map[int]*DemuxTarget // tunnelID -> target
	logger  *log.Entry
}

func newCarrierPortDemuxer(ctx context.Context, listenIP string, port int, logger *log.Entry) (*CarrierPortDemuxer, error) {
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr := net.JoinHostPort(listenIP, strconv.Itoa(port))
	cCtx, cancel := context.WithCancel(ctx)

	ln, err := transport.ListenTCP(cCtx, addr)
	if err != nil {
		if transport.ReclaimPortIfOrphanedNode(port) {
			time.Sleep(300 * time.Millisecond)
			ln, err = transport.ListenTCP(cCtx, addr)
		}
	}
	if err != nil {
		cancel()
		return nil, transport.FormatPortConflictError(port, err)
	}

	d := &CarrierPortDemuxer{
		port:    port,
		ln:      ln,
		ctx:     cCtx,
		cancel:  cancel,
		targets: make(map[int]*DemuxTarget),
		logger:  logger.WithField("sharedCarrierPort", port),
	}

	d.logger.WithField("addr", addr).Info("[Relay] Shared Carrier Port Master Listener started")
	d.wg.Add(1)
	go d.acceptLoop()

	return d, nil
}

func (d *CarrierPortDemuxer) addTarget(t *DemuxTarget) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.targets[t.TunnelID] = t
	d.logger.WithFields(log.Fields{
		"tunnelID":     t.TunnelID,
		"exitServerIP": t.ExitServerIP,
		"totalTunnels": len(d.targets),
	}).Info("[Relay] Registered tunnel with shared carrier port demultiplexer")
}

func (d *CarrierPortDemuxer) removeTarget(tunnelID int) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.targets, tunnelID)
	count := len(d.targets)
	d.logger.WithFields(log.Fields{
		"tunnelID":     tunnelID,
		"totalTunnels": count,
	}).Info("[Relay] Unregistered tunnel from shared carrier port demultiplexer")
	return count
}

func (d *CarrierPortDemuxer) close() {
	d.cancel()
	_ = d.ln.Close()
	d.wg.Wait()
}

func (d *CarrierPortDemuxer) acceptLoop() {
	defer d.wg.Done()
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-d.ctx.Done():
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		go d.dispatchConnection(conn)
	}
}

func extractPeerIPv4(remoteAddr net.Addr) string {
	if remoteAddr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	if parsed := net.ParseIP(host); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			return v4.String()
		}
		return parsed.String()
	}
	return host
}

func (d *CarrierPortDemuxer) dispatchConnection(conn net.Conn) {
	peerIP := extractPeerIPv4(conn.RemoteAddr())

	d.mu.RLock()
	// Fast path: if only one tunnel is registered on this port, dispatch directly with zero overhead
	if len(d.targets) == 1 {
		for _, target := range d.targets {
			d.mu.RUnlock()
			target.Handler(conn)
			return
		}
	}

	// ─── Tier 1: L4 Fast Path (Instant Peer IP Match across multiple tunnels) ─
	// In under 1 microsecond without reading any payload bytes:
	for _, target := range d.targets {
		if target.Handler != nil && target.matchesPeerIP(peerIP) {
			d.mu.RUnlock()
			target.Handler(conn)
			return
		}
	}

	// Capture deterministic sorted targets snapshot for Tier 2 inspection
	snapshot := make([]*DemuxTarget, 0, len(d.targets))
	for _, t := range d.targets {
		snapshot = append(snapshot, t)
	}
	d.mu.RUnlock()
	sort.Slice(snapshot, func(i, j int) bool {
		return snapshot[i].TunnelID < snapshot[j].TunnelID
	})

	// ─── Tier 2: L7 Deep Inspection (For Dynamic / Floating IPs) ───────────
	transport.TuneTCPConn(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var hdr [5]byte
	nHdr, err := io.ReadFull(conn, hdr[:])
	if err != nil {
		_ = conn.Close()
		return
	}

	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	var captured []byte

	// 1. Check if TLS Record (0x16 Handshake)
	if hdr[0] == 0x16 && recLen >= 42 && recLen <= 16384 {
		body := make([]byte, recLen)
		nBody, bErr := io.ReadFull(conn, body)
		if bErr != nil {
			_ = conn.Close()
			return
		}
		captured = make([]byte, 5+recLen)
		copy(captured[0:5], hdr[:])
		copy(captured[5:], body[:nBody])

		// TLS ClientHello inspection: body[0] == 0x01 (ClientHello)
		if body[0] == 0x01 && len(body) >= 38 {
			// 1. SessionID-based demuxing across shared carrier port (reverse-reality, tls-reverse, wss-reverse, wssmux)
			// Enables multiple TLS-based tunnels on the same port with identical SNI to demux accurately
			sid := transport.ExtractSessionIDFromClientHello(body)
			if len(sid) == 32 {
				for _, target := range snapshot {
					isTLS := target.Handler != nil && (target.Transport == "reverse-reality" ||
						target.Transport == "tls-reverse" ||
						target.Transport == "wss-reverse" ||
						target.Transport == "wssmux" ||
						target.Transport == "rtmps" ||
						target.Transport == "")
					if isTLS {
						effSNI := target.SNI
						if target.Transport != "reverse-reality" && target.Transport != "" {
							effSNI = transport.CleanCustomTLSSNI(target.SNI)
						}
						expectedToken, err := transport.DeriveRealitySessionID(target.Password, effSNI)
						if err == nil && bytes.Equal(sid, expectedToken[:]) {
							_ = conn.SetDeadline(time.Time{})
							pConn := transport.NewPrefixConn(conn, captured)
							target.Handler(pConn)
							return
						}
						if effSNI != target.SNI {
							if origToken, oErr := transport.DeriveRealitySessionID(target.Password, target.SNI); oErr == nil && bytes.Equal(sid, origToken[:]) {
								_ = conn.SetDeadline(time.Time{})
								pConn := transport.NewPrefixConn(conn, captured)
								target.Handler(pConn)
								return
							}
						}
					}
				}
			}

			// 2. SNI-based demuxing across shared carrier port (tls-reverse, wss-reverse, or distinct Reality SNIs)
			sni := transport.ExtractSNIFromClientHello(body)
			if sni != "" {
				for _, target := range snapshot {
					isTLS := target.Handler != nil && (target.Transport == "reverse-reality" ||
						target.Transport == "tls-reverse" ||
						target.Transport == "wss-reverse" ||
						target.Transport == "wssmux" ||
						target.Transport == "rtmps" ||
						target.Transport == "")
					if isTLS && (strings.EqualFold(target.SNI, sni) || (target.Transport != "reverse-reality" && strings.EqualFold(transport.CleanCustomTLSSNI(target.SNI), sni))) {
						_ = conn.SetDeadline(time.Time{})
						pConn := transport.NewPrefixConn(conn, captured)
						target.Handler(pConn)
						return
					}
				}
			}

			// 3. Token-based fallback demuxing for standalone Reality
			token := body[6:38]
			for _, target := range snapshot {
				if target.Handler != nil && (target.Transport == "reverse-reality" || target.Transport == "") {
					key, keyErr := transport.DeriveRealityKey(target.Password, target.SNI)
					if keyErr == nil && transport.VerifyRealityToken(key, token, transport.RealityMagic) {
						_ = conn.SetDeadline(time.Time{})
						pConn := transport.NewPrefixConn(conn, captured)
						target.Handler(pConn)
						return
					}
				}
			}
		}
	} else {
		// Not TLS (could be Stealth NNpsk0, HTTP/WebSocket: "GET /...", "POST", Socks, etc.)
		captured = make([]byte, nHdr)
		copy(captured, hdr[:nHdr])

		peekBuf := make([]byte, 1024)
		nPeek, _ := conn.Read(peekBuf)
		var fullCaptured []byte
		if nPeek > 0 {
			fullCaptured = append(captured, peekBuf[:nPeek]...)
		} else {
			fullCaptured = captured
		}

		// If this looks like an HTTP request whose headers were fragmented across TCP segments,
		// accumulate up to 4096 bytes until "\r\n\r\n" arrives so WS token/path headers are never truncated.
		if len(fullCaptured) >= 4 {
			prefix4 := string(fullCaptured[:4])
			isHTTP := prefix4 == "GET " || prefix4 == "POST" || prefix4 == "HEAD" || prefix4 == "OPTI" || prefix4 == "PUT "
			if isHTTP && !bytes.Contains(fullCaptured, []byte("\r\n\r\n")) {
				_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
				for len(fullCaptured) < 4096 && !bytes.Contains(fullCaptured, []byte("\r\n\r\n")) {
					more, rErr := conn.Read(peekBuf)
					if more > 0 {
						fullCaptured = append(fullCaptured, peekBuf[:more]...)
					}
					if rErr != nil {
						break
					}
				}
			}
		}

		// 1. Check for Stealth carrier match
		for _, target := range snapshot {
			if target.Handler != nil && target.Transport == "stealth" {
				if transport.VerifyStealthInitiator(target.Password, fullCaptured) {
					_ = conn.SetDeadline(time.Time{})
					pConn := transport.NewPrefixConn(conn, fullCaptured)
					target.Handler(pConn)
					return
				}
			}
		}

		// 1d. Check for RTMP C0+C1 handshake match
		if transport.VerifyRTMPInitiator(fullCaptured) {
			for _, target := range snapshot {
				if target.Handler != nil && target.Transport == "rtmp" {
					_ = conn.SetDeadline(time.Time{})
					pConn := transport.NewPrefixConn(conn, fullCaptured)
					target.Handler(pConn)
					return
				}
			}
		}

		// 1b. Check for Sudoku printable-ASCII carrier match
		for _, target := range snapshot {
			if target.Handler != nil && target.Transport == "sudoku" {
				if transport.VerifySudokuInitiator(target.Password, fullCaptured) {
					_ = conn.SetDeadline(time.Time{})
					pConn := transport.NewPrefixConn(conn, fullCaptured)
					target.Handler(pConn)
					return
				}
			}
		}

		// 1c. Check for Scrap HTTP/1.1 chunked POST carrier match
		if bytes.HasPrefix(fullCaptured, []byte("POST ")) {
			for _, target := range snapshot {
				if target.Handler != nil && target.Transport == "scrap" {
					if transport.VerifyScrapInitiator(target.Password, fullCaptured) {
						_ = conn.SetDeadline(time.Time{})
						pConn := transport.NewPrefixConn(conn, fullCaptured)
						target.Handler(pConn)
						return
					}
				}
			}
		}

		// 2. Check for Raw TCP / TCPMux / L3-TCP carrier token match
		if len(fullCaptured) >= 32 {
			for _, target := range snapshot {
				if target.Handler != nil && (target.Transport == "tcp" || target.Transport == "tcpmux" || target.Transport == "l3-tcp") {
					if transport.VerifyTCPInitiator(target.Password, fullCaptured) {
						_ = conn.SetDeadline(time.Time{})
						pConn := transport.NewPrefixConn(conn, fullCaptured)
						target.Handler(pConn)
						return
					}
				}
			}
		}

		// 3. Check for WebSocket Upgrade match (by token or path)
		if len(fullCaptured) > len(hdr) {
			reqStr := string(fullCaptured)
			if strings.Contains(reqStr, "Upgrade: websocket") || strings.Contains(reqStr, "X-Requested-With:") {
				for _, target := range snapshot {
					if target.Handler != nil && (target.Transport == "ws-reverse" || target.Transport == "wsmux") {
						if transport.VerifyWSInitiator(target.Password, reqStr) {
							_ = conn.SetDeadline(time.Time{})
							pConn := transport.NewPrefixConn(conn, fullCaptured)
							target.Handler(pConn)
							return
						}
						if target.WSPath != "" && strings.Contains(reqStr, target.WSPath) {
							_ = conn.SetDeadline(time.Time{})
							pConn := transport.NewPrefixConn(conn, fullCaptured)
							target.Handler(pConn)
							return
						}
					}
				}
			}
		}
		captured = fullCaptured
	}

	_ = conn.SetDeadline(time.Time{})
	prefixConn := transport.NewPrefixConn(conn, captured)

	// ─── Fallback: User Forwarder or Camouflage Deflection ─────────────────
	// Prefer a tunnel registered on this carrier port first, then cross-tunnel fallback forwarders on the same port.
	for _, target := range snapshot {
		if target.Handler != nil && target.TargetFwd > 0 && target.UserFwdFn != nil {
			target.UserFwdFn(prefixConn, uint16(target.TargetFwd))
			return
		}
	}
	for _, target := range snapshot {
		if target.Handler == nil && target.TargetFwd > 0 && target.UserFwdFn != nil {
			target.UserFwdFn(prefixConn, uint16(target.TargetFwd))
			return
		}
	}

	// Active DPI Probe / unknown scanner: splice to first camouflage origin
	originAddr := ""
	for _, target := range snapshot {
		if target.OriginIP != "" {
			originAddr = target.OriginIP
			break
		}
		if target.SNI != "" {
			if resolved, rErr := telemetry.ResolveOriginIP(target.SNI, ""); rErr == nil {
				originAddr = resolved
				break
			}
		}
	}
	if originAddr != "" {
		go transport.SpliceToOrigin(prefixConn, originAddr)
	} else {
		_ = prefixConn.Close()
	}
}

// RegisterSharedCarrier attaches a tunnel engine to a shared carrier port master listener.
func RegisterSharedCarrier(ctx context.Context, listenIP string, cfg Config, handler func(net.Conn), userFwdFn func(net.Conn, uint16)) error {
	sharedMultiMu.Lock()
	defer sharedMultiMu.Unlock()

	demuxer, exists := sharedListeners[cfg.CarrierPort]
	if !exists {
		var err error
		demuxer, err = newCarrierPortDemuxer(ctx, listenIP, cfg.CarrierPort, cfg.Logger)
		if err != nil {
			return err
		}
		sharedListeners[cfg.CarrierPort] = demuxer
	}

	var targetFwd int64
	for _, rule := range cfg.Forwarders {
		pairs := routing.ExpandPortRange(rule)
		proto := strings.ToLower(strings.TrimSpace(rule.Protocol))
		for _, pair := range pairs {
			if pair[0] == cfg.CarrierPort && (proto == "tcp" || proto == "tcp,udp" || proto == "both") {
				targetFwd = int64(pair[1])
				break
			}
		}
	}

	target := &DemuxTarget{
		TunnelID:       cfg.TunnelID,
		EntryServerIP:  cfg.EntryServerIP,
		EntryServerIPs: cfg.EntryServerIPs,
		ExitServerIP:   cfg.ExitServerIP,
		ExitServerIPs:  cfg.ExitServerIPs,
		FloatingIPs:    cfg.FloatingIPs,
		Transport:      cfg.Transport,
		Password:       cfg.Password,
		SNI:            cfg.SNI,
		OriginIP:       cfg.OriginIP,
		WSPath:         cfg.WSPath,
		TargetFwd:      targetFwd,
		Handler:        handler,
		UserFwdFn:      userFwdFn,
	}

	demuxer.addTarget(target)
	return nil
}

// RegisterSharedFallbackUserForwarder attaches a non-carrier TCP user forwarder to an existing
// shared carrier listener (e.g. when another tunnel already holds port 443 for its carrier).
// UpdateSharedCarrierPeers hot-updates a registered tunnel's peer allowlist without restarting
// the shared carrier listener. Safe to call for tunnel IDs registered or not yet registered.
func UpdateSharedCarrierPeers(tunnelID int, entryIP string, entryIPs []string, exitIP string, exitIPs []string) {
	sharedMultiMu.Lock()
	defer sharedMultiMu.Unlock()
	for _, demuxer := range sharedListeners {
		demuxer.mu.Lock()
		if target, ok := demuxer.targets[tunnelID]; ok {
			target.EntryServerIP = entryIP
			target.EntryServerIPs = append([]string(nil), entryIPs...)
			target.ExitServerIP = exitIP
			target.ExitServerIPs = append([]string(nil), exitIPs...)
		}
		demuxer.mu.Unlock()
	}
}

func RegisterSharedFallbackUserForwarder(listenPort, tunnelID, targetPort int, userFwdFn func(net.Conn, uint16)) bool {
	sharedMultiMu.Lock()
	defer sharedMultiMu.Unlock()

	demuxer, exists := sharedListeners[listenPort]
	if !exists || userFwdFn == nil || targetPort <= 0 {
		return false
	}
	// Negative key keeps fallback-only registrations distinct from carrier registrations for the same tunnelID
	key := -tunnelID
	if tunnelID <= 0 {
		key = -1000000 - listenPort
	}
	demuxer.addTarget(&DemuxTarget{
		TunnelID:  key,
		TargetFwd: int64(targetPort),
		UserFwdFn: userFwdFn,
	})
	return true
}

// UnregisterSharedFallbackUserForwarder detaches a fallback TCP user forwarder from a shared carrier listener.
func UnregisterSharedFallbackUserForwarder(listenPort, tunnelID int) {
	sharedMultiMu.Lock()
	defer sharedMultiMu.Unlock()

	demuxer, exists := sharedListeners[listenPort]
	if !exists {
		return
	}
	key := -tunnelID
	if tunnelID <= 0 {
		key = -1000000 - listenPort
	}
	if remaining := demuxer.removeTarget(key); remaining == 0 {
		demuxer.close()
		delete(sharedListeners, listenPort)
	}
}

// UnregisterSharedCarrier removes a tunnel engine from a shared carrier port.
// If no tunnels remain on that port, the master listener is cleanly closed.
func UnregisterSharedCarrier(tunnelID, carrierPort int) {
	sharedMultiMu.Lock()
	defer sharedMultiMu.Unlock()

	demuxer, exists := sharedListeners[carrierPort]
	if !exists {
		return
	}

	remaining := demuxer.removeTarget(tunnelID)
	if remaining == 0 {
		demuxer.close()
		delete(sharedListeners, carrierPort)
	}
}
