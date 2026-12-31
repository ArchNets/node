package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

// Config configures a Native Go Relay Engine instance for either Entry (Iran) or Exit (Kharej).
type Config struct {
	TunnelID            int
	Role                string   // "entry" or "exit"
	Direction           string   // "reverse" (default) or "direct"
	Preset              string   // "turbo" (default), "balance", "aggressive"
	Transport           string   // "reverse-reality", "tls-reverse", etc.
	CarrierPort         int      // Default: 443
	ListenIP            string   // Default: "0.0.0.0"
	DialSourceIP        string   // Optional source IP to bind when dialing (e.g. multi-IP server)
	EntryServerIP       string   // Entry public IP (dialed by Exit)
	EntryServerIPs      []string // Optional Entry pool member IPs / allowlist / dial targets
	ExitServerIP        string   // Optional Exit public IP (whitelist on Entry)
	ExitServerIPs       []string // Optional Exit pool member IP allowlist / dial targets
	TargetIP            string   // Default: "127.0.0.1" on Exit
	SNI                 string   // Camouflage SNI domain
	OriginIP            string   // Resolved camouflage origin IP
	Password            string   // Shared authentication secret
	UseHalfDuplex       bool     // Default: true
	UseFisher           bool     // Default: true
	FisherConnections   int      // Default: 3
	UseStripe           bool     // Multi-flow ConnectionStripe modifier (stripes stream across N parallel connections)
	StripeConnections   int      // Number of parallel Stripe lanes (2-16, default 4)
	Encryption          string   // Inner payload mode for stream carriers: "", "stealth", "xor", "none"
	DownloadTransport   string   // Optional asymmetric HalfDuplex download transport (e.g. "reverse-reality" paired with Upload "rtmp")
	DownloadCarrierPort int      // Optional asymmetric HalfDuplex download carrier port (defaults to 443 when DownloadTransport is set)
	MinHeldConnections  int      // Default: 8
	FloatingIPs         []string
	EnableProbe         bool
	ProbeIntervalMin    int
	CertMode            string
	CertFile            string
	KeyFile             string
	TCPNoDelay          *bool
	PCKFlags            []string
	EdgeIP              string
	WSPath              string
	SimpleAuth          bool
	KCPDataShards       int
	KCPParityShards     int
	KCPMTU              int
	KCPProfile          string
	KCPDatagram         bool
	KCPFECDisabled      bool
	KCPIntervalMs       int
	KCPResend           int
	KCPNoDelay          int
	KCPNoCongestion     int
	KCPSndWnd           int
	KCPRcvWnd           int
	L3LocalIP           string
	L3PeerIP            string
	L3Iface             string
	L3MTU               int
	L3PrivatePort       int
	SpoofSrcIP          string
	SpoofSrcPool        []string
	SpoofPeerSrcIP      string
	SpoofProfile        string
	SpoofUplink         string
	SpoofDownlink       string
	SpoofFakeTLS        bool
	SpoofTTLJitter      bool
	SpoofRandomDSCP     bool
	SpoofPortMin        int
	SpoofPortMax        int
	SpoofPadding        bool
	SpoofPaddingMax     int
	SpoofShufflePort    bool
	SpoofInterface      string
	Forwarders          []routing.ForwarderRule
	PoolManaged         bool
	Draining            bool
	Logger              *log.Entry
	OnProbeSample       func(tunnelID int, sample *telemetry.BandwidthSample)
	OnPoolActive        func(tunnelID int)
	ReverseStreamSink   func(stream net.Conn)
	OnBenchmarkCoord    func(tunnelID int, stream net.Conn)
}

type pooledStream struct {
	conn      net.Conn
	createdAt time.Time
}

type idleStreamEntry struct {
	createdAt time.Time
	maxAge    time.Duration
}

// Engine is the L4 reverse tunnel & zero-copy relay engine in pure Go.
const carrierShardCount = 4

type udpForwarderEntry struct {
	conn   *net.UDPConn
	cancel context.CancelFunc
}

type Engine struct {
	cfg               Config
	Stats             *telemetry.Stats
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	mu                sync.Mutex
	poolMu            sync.RWMutex
	carrierLn         net.Listener
	quicLn            *quic.Listener
	quicUDPConn       *net.UDPConn
	udpCarrierLn      *transport.UDPCarrierListener
	activeQuicShards  [carrierShardCount]*quic.Conn
	quicShardMu       [carrierShardCount]sync.Mutex
	quicShardRR       atomic.Uint64
	activeMuxShards   [carrierShardCount]*transport.MuxSession
	muxShardMu        [carrierShardCount]sync.Mutex
	muxShardRR        atomic.Uint64
	acceptedMuxSess   sync.Map // *transport.MuxSession -> struct{}{}
	acceptedQuicConn  sync.Map // *quic.Conn -> struct{}{}
	tcpForwarderMap   sync.Map // string (ip:port) -> net.Listener
	sharedFallbackMu  sync.Mutex
	sharedFallbacks   map[int]string // listenPort -> listenKey
	sharedDownPort    int
	udpForwarderMap   sync.Map // string (ip:port) -> *udpForwarderEntry
	l3TunDev          *transport.L3TUNDevice
	l3RawConn         net.PacketConn
	l3PeerAddr        atomic.Pointer[net.UDPAddr]
	tcpListeners      []net.Listener
	udpListeners      []*net.UDPConn
	hdMatcher         *transport.HalfDuplexMatcher
	stripeAsm         *transport.StripeAssembler
	tlsServerCfg      *tls.Config
	idlePoolMu        sync.Mutex
	idlePool          []pooledStream
	idlePoolMax       int
	idlePoolAvailCh   chan struct{}
	replenishCh       chan struct{}
	idleWaiters       atomic.Int64
	idleStreams       sync.Map // Tracks net.Conn -> struct{}{} currently waiting for routing header on Exit
	activeStreams     sync.Map
	alive             atomic.Bool
	lastDialLog       atomic.Int64
	carrierFwd        atomic.Int64
	l3DuplexGen       atomic.Uint64
	forwarderRules    atomic.Pointer[[]routing.ForwarderRule]
	kcpDatagram       *transport.KCPDatagramChannel
	kcpUDPEntryFlows  sync.Map
	kcpUDPClientFlows sync.Map
	kcpUDPExitFlows   sync.Map
	logger            *log.Entry
}

// NewEngine initializes a new Relay Engine instance.
func NewEngine(cfg Config) *Engine {
	if cfg.Transport == "" {
		cfg.Transport = "reverse-reality"
	}
	if cfg.Direction == "" {
		cfg.Direction = "reverse"
	}
	if cfg.Password == "" {
		cfg.Password = "archnet-default-secret"
	}
	if cfg.Preset == "" {
		cfg.Preset = "turbo"
	}
	switch strings.ToLower(cfg.Preset) {
	case "balance":
		if cfg.MinHeldConnections <= 0 {
			cfg.MinHeldConnections = 4
		}
		if cfg.FisherConnections <= 0 {
			cfg.FisherConnections = 2
		}
	case "aggressive":
		if cfg.MinHeldConnections <= 0 {
			cfg.MinHeldConnections = 16
		}
		if cfg.FisherConnections <= 0 {
			cfg.FisherConnections = 4
		}
	default: // "turbo"
		if cfg.MinHeldConnections <= 0 {
			cfg.MinHeldConnections = 8
		}
		if cfg.FisherConnections <= 0 {
			cfg.FisherConnections = 3
		}
	}
	if cfg.ProbeIntervalMin <= 0 {
		cfg.ProbeIntervalMin = 30
	}
	if cfg.CarrierPort <= 0 {
		cfg.CarrierPort = 443
	}
	if cfg.Logger == nil {
		cfg.Logger = log.WithField("tunnel_id", cfg.TunnelID)
	}

	ctx, cancel := context.WithCancel(context.Background())
	poolCap := cfg.MinHeldConnections * 4
	if poolCap < 64 {
		poolCap = 64
	}

	fwdSlice := make([]routing.ForwarderRule, len(cfg.Forwarders))
	copy(fwdSlice, cfg.Forwarders)

	eng := &Engine{
		cfg:             cfg,
		Stats:           telemetry.NewStats(),
		ctx:             ctx,
		cancel:          cancel,
		idlePool:        make([]pooledStream, 0, poolCap),
		idlePoolMax:     poolCap,
		idlePoolAvailCh: make(chan struct{}, 1),
		replenishCh:     make(chan struct{}, 64),
		logger:          cfg.Logger,
	}
	eng.forwarderRules.Store(&fwdSlice)
	return eng
}

// Start launches the relay engine according to its role ("entry" or "exit").
func (e *Engine) Start() error {
	e.alive.Store(true)

	if transport.GetTransportSpec(e.cfg.Transport).IsL3 {
		mtu := e.cfg.L3MTU
		if mtu <= 0 {
			mtu = transport.GetConfiguredMTU()
		}
		dataShards := e.cfg.KCPDataShards
		parityShards := e.cfg.KCPParityShards
		if dataShards == 0 && parityShards == 0 && e.cfg.Transport != "l3-rudp-fec" {
			for _, f := range e.cfg.Forwarders {
				if f.GamingMode {
					dataShards = 10
					parityShards = 3
					break
				}
			}
		}
		if dataShards < 0 || parityShards < 0 {
			dataShards = 0
			parityShards = 0
		}
		if dataShards > 0 && parityShards > 0 && mtu > 1312 {
			mtu -= transport.FECOverhead
		}
		var tunDev *transport.L3TUNDevice
		var err error
		if e.cfg.Transport == "l3-fou-gre" || e.cfg.Transport == "l3-6to4" || e.cfg.Transport == "l3-6to4-gre" {
			peerIPStr := e.cfg.ExitServerIP
			if e.cfg.Role == "exit" {
				peerIPStr = e.cfg.EntryServerIP
			}
			localIPStr := e.cfg.ListenIP
			if localIPStr == "" || localIPStr == "0.0.0.0" {
				if parsedPeer := net.ParseIP(peerIPStr); parsedPeer != nil {
					localIPStr = transport.DiscoverLocalIPv4For(parsedPeer).String()
				}
			}
			if e.cfg.Transport == "l3-fou-gre" {
				tunDev, err = transport.OpenKernelFOUGRELink(e.cfg.TunnelID, e.cfg.Role, localIPStr, peerIPStr, e.cfg.CarrierPort, mtu, e.cfg.L3Iface, e.cfg.L3LocalIP, e.cfg.L3PeerIP)
			} else {
				useGRE := e.cfg.Transport == "l3-6to4-gre"
				tunDev, err = transport.OpenKernel6to4Link(e.cfg.TunnelID, e.cfg.Role, localIPStr, peerIPStr, e.cfg.CarrierPort, mtu, e.cfg.L3Iface, e.cfg.L3LocalIP, e.cfg.L3PeerIP, useGRE)
			}
		} else if isBatchedL3UDPTransport(e.cfg.Transport) {
			tunDev, err = transport.OpenL3TUNWithSubnetBatch(e.cfg.TunnelID, e.cfg.Role, e.cfg.Password, mtu, e.cfg.L3Iface, e.cfg.L3LocalIP, e.cfg.L3PeerIP)
		} else {
			tunDev, err = transport.OpenL3TUNWithSubnet(e.cfg.TunnelID, e.cfg.Role, e.cfg.Password, mtu, e.cfg.L3Iface, e.cfg.L3LocalIP, e.cfg.L3PeerIP)
		}
		if err == nil && tunDev != nil {
			e.mu.Lock()
			e.l3TunDev = tunDev
			e.mu.Unlock()
			label := "Layer-3 TUN interface (GRE + ChaCha20-Poly1305)"
			if e.cfg.Transport == "l3-fou-gre" {
				label = fmt.Sprintf("Native Kernel FOU GRE Link (UDP port %d)", e.cfg.CarrierPort)
			} else if e.cfg.Transport == "l3-6to4" {
				label = "Native Kernel 6to4 SIT Link (IPIP6 over SIT)"
			} else if e.cfg.Transport == "l3-6to4-gre" {
				label = "Native Kernel 6to4-GRE SIT Link (IP6GRE over SIT)"
			}
			e.logger.WithFields(log.Fields{
				"iface":   tunDev.Name(),
				"localIP": tunDev.LocalIP(),
				"peerIP":  tunDev.PeerIP(),
			}).Infof("[Relay] %s brought up", label)
			if e.isPacketTransport() {
				if pErr := e.startL3RawPump(); pErr != nil {
					e.logger.WithField("err", pErr).Warn("[Relay] Failed to open L3 raw packet pump")
				}
			}
			if e.cfg.Role == "exit" {
				routing.StartL3ClientHintListener(e.ctx, tunDev.LocalIP())
			}
		} else {
			e.logger.WithField("err", err).Debug("[Relay] Layer-3 TUN device skipped (running unprivileged or in sandbox)")
		}
	}

	if e.cfg.Role == "entry" {
		if err := e.startEntry(); err != nil {
			e.alive.Store(false)
			if e.l3RawConn != nil {
				_ = e.l3RawConn.Close()
				e.l3RawConn = nil
			}
			if e.l3TunDev != nil {
				_ = e.l3TunDev.Close()
				e.l3TunDev = nil
			}
			e.cancel()
			return err
		}
	} else if e.cfg.Role == "exit" {
		if err := e.startExit(); err != nil {
			e.alive.Store(false)
			if e.l3RawConn != nil {
				_ = e.l3RawConn.Close()
				e.l3RawConn = nil
			}
			if e.l3TunDev != nil {
				_ = e.l3TunDev.Close()
				e.l3TunDev = nil
			}
			e.cancel()
			return err
		}
	} else {
		e.alive.Store(false)
		if e.l3RawConn != nil {
			_ = e.l3RawConn.Close()
			e.l3RawConn = nil
		}
		if e.l3TunDev != nil {
			_ = e.l3TunDev.Close()
			e.l3TunDev = nil
		}
		e.cancel()
		return fmt.Errorf("unknown relay engine role: %q", e.cfg.Role)
	}

	if e.l3TunDev != nil && e.cfg.Role == "entry" && !e.isPacketTransport() && !e.isL3DirectTUNMode() && e.cfg.TunnelID < 1000 {
		e.wg.Add(1)
		go e.l3StreamInitiatorLoop()
	}

	e.wg.Add(1)
	go e.telemetryLoop()

	return nil
}

// CarrierAddr returns the bound carrier listener address on Entry.
func (e *Engine) CarrierAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.carrierLn != nil {
		return e.carrierLn.Addr().String()
	}
	if e.cfg.CarrierPort > 0 {
		return net.JoinHostPort(e.cfg.ListenIP, strconv.Itoa(e.cfg.CarrierPort))
	}
	return ""
}

// IsAlive reports whether the engine is active.
func (e *Engine) IsAlive() bool {
	return e.alive.Load()
}

// Config returns the engine's configuration.
func (e *Engine) Config() Config {
	e.poolMu.RLock()
	cfg := e.cfg
	e.poolMu.RUnlock()
	if p := e.forwarderRules.Load(); p != nil {
		cfg.Forwarders = *p
	}
	return cfg
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func (e *Engine) poolSnapshot() (entryIP string, entryIPs []string, exitIP string, exitIPs []string, floating []string, draining bool, poolManaged bool) {
	e.poolMu.RLock()
	defer e.poolMu.RUnlock()
	return e.cfg.EntryServerIP, cloneStringSlice(e.cfg.EntryServerIPs), e.cfg.ExitServerIP,
		cloneStringSlice(e.cfg.ExitServerIPs), cloneStringSlice(e.cfg.FloatingIPs), e.cfg.Draining, e.cfg.PoolManaged
}

func (e *Engine) isDraining() bool {
	e.poolMu.RLock()
	defer e.poolMu.RUnlock()
	return e.cfg.Draining
}

// UpdatePoolMembers hot-updates the active pool peer set and drain state without restarting the
// engine or dropping active streams. Removed peers are unregistered from shared-carrier matching
// immediately and idle pooled streams from removed peers are closed.
func (e *Engine) UpdatePoolMembers(entryIP string, entryIPs []string, exitIP string, exitIPs []string, draining bool) {
	e.poolMu.Lock()
	prevPoolManaged := e.cfg.PoolManaged
	e.cfg.EntryServerIP = entryIP
	e.cfg.EntryServerIPs = cloneStringSlice(entryIPs)
	e.cfg.ExitServerIP = exitIP
	e.cfg.ExitServerIPs = cloneStringSlice(exitIPs)
	e.cfg.Draining = draining
	e.poolMu.Unlock()

	UpdateSharedCarrierPeers(e.cfg.TunnelID, entryIP, entryIPs, exitIP, exitIPs)
	if prevPoolManaged {
		e.drainIdleStreamsNotAllowed()
	}
	if !draining {
		e.triggerReplenish()
	}
}

func remoteHostFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	if parsed := net.ParseIP(host); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			host = v4.String()
		}
	}
	return host
}

func (e *Engine) isHostAllowed(host string) bool {
	if host == "127.0.0.1" || host == "::1" || host == "localhost" {
		return true
	}
	entryIP, entryIPs, exitIP, exitIPs, floating, _, poolManaged := e.poolSnapshot()
	expectedIPs := make([]string, 0, 2+len(entryIPs)+len(exitIPs)+len(floating))
	if e.isDirect() {
		expectedIPs = append(expectedIPs, entryIP)
		expectedIPs = append(expectedIPs, entryIPs...)
	} else {
		expectedIPs = append(expectedIPs, exitIP)
		expectedIPs = append(expectedIPs, exitIPs...)
	}
	expectedIPs = append(expectedIPs, floating...)
	hasExpected := false
	for _, ip := range expectedIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		hasExpected = true
		if ip == host {
			return true
		}
	}
	if !hasExpected {
		return !poolManaged
	}
	return false
}

func (e *Engine) drainIdleStreamsNotAllowed() {
	var removed []net.Conn
	e.idlePoolMu.Lock()
	kept := e.idlePool[:0]
	for _, item := range e.idlePool {
		if item.conn != nil && !e.isHostAllowed(remoteHostFromAddr(item.conn.RemoteAddr())) {
			removed = append(removed, item.conn)
			continue
		}
		kept = append(kept, item)
	}
	for i := len(kept); i < len(e.idlePool); i++ {
		e.idlePool[i] = pooledStream{}
	}
	e.idlePool = kept
	e.Stats.PoolIdleConnections.Store(int64(len(e.idlePool)))
	e.idlePoolMu.Unlock()
	for _, c := range removed {
		_ = c.Close()
	}
}

func (e *Engine) isDirect() bool {
	return strings.ToLower(e.cfg.Direction) == "direct"
}

// ApplyServerMTU live-updates running L3 TUN interfaces that inherit the server-wide MTU
// (i.e. tunnels without an explicit per-tunnel l3_mtu). Explicit l3_mtu tunnels are left untouched.
func (e *Engine) ApplyServerMTU(baseMTU int) {
	if baseMTU <= 0 {
		return
	}
	e.mu.Lock()
	tunDev := e.l3TunDev
	explicit := e.cfg.L3MTU > 0
	e.mu.Unlock()
	if tunDev == nil || explicit {
		return
	}
	mtu := baseMTU
	if e.cfg.KCPDataShards > 0 && e.cfg.KCPParityShards > 0 && mtu > 1312 {
		mtu -= transport.FECOverhead
	}
	if err := tunDev.SetMTU(mtu); err != nil {
		e.logger.WithFields(log.Fields{"iface": tunDev.Name(), "mtu": mtu, "err": err}).Warn("[Relay] Failed to apply updated server MTU to L3 TUN")
		return
	}
	e.logger.WithFields(log.Fields{"iface": tunDev.Name(), "mtu": mtu}).Info("[Relay] Applied updated server MTU to L3 TUN")
}

// Close gracefully stops all listeners, pooled connections, and active streams.
func (e *Engine) Close() error {
	e.alive.Store(false)
	e.cancel()

	// 1. Explicitly notify and close accepted server sessions (QUIC and Mux) so
	// remote dialers (Kharej) immediately receive the close and redial without waiting.
	e.acceptedQuicConn.Range(func(key, _ any) bool {
		if qc, ok := key.(*quic.Conn); ok && qc != nil {
			_ = qc.CloseWithError(0, "engine closed")
		}
		e.acceptedQuicConn.Delete(key)
		return true
	})
	e.acceptedMuxSess.Range(func(key, _ any) bool {
		if ms, ok := key.(*transport.MuxSession); ok && ms != nil {
			_ = ms.Close()
		}
		e.acceptedMuxSess.Delete(key)
		return true
	})

	UnregisterSharedCarrier(e.cfg.TunnelID, e.cfg.CarrierPort)
	if e.sharedDownPort > 0 {
		UnregisterSharedCarrier(e.cfg.TunnelID*1000+1, e.sharedDownPort)
	}
	e.sharedFallbackMu.Lock()
	for port := range e.sharedFallbacks {
		UnregisterSharedFallbackUserForwarder(port, e.cfg.TunnelID)
	}
	e.sharedFallbacks = nil
	e.sharedFallbackMu.Unlock()

	for i := 0; i < carrierShardCount; i++ {
		e.quicShardMu[i].Lock()
		if e.activeQuicShards[i] != nil {
			_ = e.activeQuicShards[i].CloseWithError(0, "engine closed")
			e.activeQuicShards[i] = nil
		}
		e.quicShardMu[i].Unlock()

		e.muxShardMu[i].Lock()
		if e.activeMuxShards[i] != nil {
			_ = e.activeMuxShards[i].Close()
			e.activeMuxShards[i] = nil
		}
		e.muxShardMu[i].Unlock()
	}

	e.mu.Lock()
	if e.carrierLn != nil {
		_ = e.carrierLn.Close()
	}
	if e.quicLn != nil {
		_ = e.quicLn.Close()
	}
	if e.quicUDPConn != nil {
		_ = e.quicUDPConn.Close()
	}
	if e.udpCarrierLn != nil {
		_ = e.udpCarrierLn.Close()
	}
	if e.l3RawConn != nil {
		_ = e.l3RawConn.Close()
		e.l3RawConn = nil
	}
	if e.l3TunDev != nil {
		_ = e.l3TunDev.Close()
		e.l3TunDev = nil
	}
	for _, ln := range e.tcpListeners {
		_ = ln.Close()
	}
	e.tcpListeners = nil
	for _, uln := range e.udpListeners {
		_ = uln.Close()
	}
	e.udpListeners = nil
	e.tcpForwarderMap.Range(func(key, val any) bool {
		if ln, ok := val.(net.Listener); ok {
			_ = ln.Close()
		}
		e.tcpForwarderMap.Delete(key)
		return true
	})
	e.cleanupKCPDatagram()
	e.udpForwarderMap.Range(func(key, val any) bool {
		if entry, ok := val.(*udpForwarderEntry); ok && entry != nil {
			if entry.cancel != nil {
				entry.cancel()
			}
			if entry.conn != nil {
				_ = entry.conn.Close()
			}
		} else if uln, ok := val.(*net.UDPConn); ok && uln != nil {
			_ = uln.Close()
		}
		e.udpForwarderMap.Delete(key)
		return true
	})
	if e.hdMatcher != nil {
		e.hdMatcher.Close()
	}
	e.mu.Unlock()

	e.idlePoolMu.Lock()
	drainedCount := int64(len(e.idlePool))
	for i, item := range e.idlePool {
		_ = item.conn.Close()
		e.idlePool[i] = pooledStream{}
	}
	e.idlePool = e.idlePool[:0]
	e.idlePoolMu.Unlock()
	if drainedCount > 0 {
		e.Stats.PoolIdleConnections.Add(-drainedCount)
	}

	e.activeStreams.Range(func(key, _ any) bool {
		if c, ok := key.(net.Conn); ok {
			_ = c.Close()
		}
		e.activeStreams.Delete(key)
		return true
	})

	e.idleStreams.Range(func(key, _ any) bool {
		if c, ok := key.(net.Conn); ok {
			_ = c.Close()
		}
		e.idleStreams.Delete(key)
		return true
	})

	// Bounded wait: never block the process shutdown if an OS socket read hangs
	waitCh := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(waitCh)
	}()
	select {
	case <-waitCh:
	case <-time.After(1 * time.Second):
		e.logger.Warn("[Relay] Engine Close WaitGroup timed out after 1s; proceeding with teardown")
	}

	return nil
}

func (e *Engine) startEntry() error {
	listenIP := e.cfg.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}

	if e.isDirect() {
		if e.cfg.ExitServerIP == "" && len(e.cfg.ExitServerIPs) == 0 && !e.cfg.PoolManaged {
			return fmt.Errorf("direct relay engine on entry requires ExitServerIP or ExitServerIPs")
		}
		if err := e.startKCPDatagramDialer(); err != nil {
			return err
		}
		e.wg.Add(1)
		go e.exitPoolLoop()
		e.triggerReplenish()
	} else {
		if err := e.startCarrierListener(listenIP); err != nil {
			return err
		}
	}

	isTCPCarrier := !e.isDirect() && !e.isQuicTransport() && !e.isPacketTransport() && !e.isL3DirectTUNMode()
	for _, rule := range e.cfg.Forwarders {
		pairs := routing.ExpandPortRange(rule)
		proto := strings.ToLower(strings.TrimSpace(rule.Protocol))
		for _, pair := range pairs {
			lPort, tPort := pair[0], pair[1]
			if isTCPCarrier && lPort == e.cfg.CarrierPort && (proto == "tcp" || proto == "tcp,udp" || proto == "both") {
				e.carrierFwd.Store(int64(tPort))
				e.logger.WithFields(log.Fields{
					"carrierPort": lPort,
					"targetPort":  tPort,
				}).Info("[Relay] Sharing carrier port with user forwarder (single-port multiplexing)")
			} else if proto == "tcp" || proto == "tcp,udp" || proto == "both" {
				if err := e.startTCPForwarderListener(rule.ListenIP, lPort, tPort); err != nil {
					e.logger.WithFields(log.Fields{"port": lPort, "err": err}).Warn("Failed to start TCP forwarder listener")
				}
			}
			if proto == "udp" || proto == "tcp,udp" || proto == "both" {
				if !e.isDirect() && (e.isQuicTransport() || e.isPacketTransport()) && lPort == e.cfg.CarrierPort {
					e.logger.WithFields(log.Fields{
						"carrierPort": lPort,
						"transport":   e.cfg.Transport,
					}).Warn("[Relay] User UDP forwarder matches UDP carrier port; skipped duplicate socket bind on entry")
					continue
				}
				ruleCopy := rule
				if err := e.startUDPForwarderListener(rule.ListenIP, lPort, tPort, &ruleCopy); err != nil {
					e.logger.WithFields(log.Fields{"port": lPort, "err": err}).Warn("Failed to start UDP forwarder listener")
				}
			}
		}
	}

	return nil
}

// isBatchedL3UDPTransport reports whether this direct-TUN UDP transport has a
// batch-capable framing wrapper and should use the VNET_HDR TUN + GSO/recvmmsg
// fast path. Stream/pool transports and ICMP/raw-IP carriers are excluded.
func isBatchedL3UDPTransport(tr string) bool {
	switch tr {
	case "l3-udp", "l3-dtls", "l3-quic-v1", "l3-enet", "l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp", "l3-turn", "l3-rustdesk":
		return true
	}
	return false
}

func (e *Engine) isQuicTransport() bool {
	return transport.GetTransportSpec(e.cfg.Transport).IsQuic
}

func (e *Engine) isPacketTransport() bool {
	return transport.GetTransportSpec(e.cfg.Transport).IsPacket
}

func (e *Engine) isMuxTransport() bool {
	return transport.GetTransportSpec(e.cfg.Transport).IsMux
}

func (e *Engine) muxProfile() string {
	if e.cfg.Transport == "kcp" {
		return e.cfg.KCPProfile
	}
	return ""
}

func (e *Engine) kcpSettings() transport.KCPSettings {
	useFEC := e.cfg.Transport == "kcp"
	s := transport.DefaultKCPSettings(useFEC)
	if strings.EqualFold(strings.TrimSpace(e.cfg.KCPProfile), transport.KCPProfileGaming) {
		s = transport.GamingKCPSettings()
	} else {
		switch strings.ToLower(e.cfg.Preset) {
		case "balance":
			s.SndWnd = 256
			s.RcvWnd = 256
		case "aggressive":
			s.SndWnd = 2048
			s.RcvWnd = 2048
		}
	}
	if e.cfg.KCPDataShards < 0 || e.cfg.KCPParityShards < 0 {
		s.DataShards = 0
		s.ParityShards = 0
	} else if e.cfg.KCPDataShards > 0 && e.cfg.KCPParityShards > 0 {
		s.DataShards = e.cfg.KCPDataShards
		s.ParityShards = e.cfg.KCPParityShards
	}
	if e.cfg.KCPFECDisabled {
		s.DataShards = 0
		s.ParityShards = 0
	}
	if e.cfg.KCPMTU >= 576 && e.cfg.KCPMTU <= 1450 {
		s.MTU = e.cfg.KCPMTU
	}
	if e.cfg.KCPIntervalMs >= 1 && e.cfg.KCPIntervalMs <= 1000 {
		s.Interval = e.cfg.KCPIntervalMs
	}
	if e.cfg.KCPResend > 0 && e.cfg.KCPResend <= 10 {
		s.Resend = e.cfg.KCPResend
	}
	if e.cfg.KCPNoDelay == 1 {
		s.NoDelay = 1
	} else if e.cfg.KCPNoDelay < 0 {
		s.NoDelay = 0
	}
	if e.cfg.KCPNoCongestion == 1 {
		s.NoCongestion = 1
	} else if e.cfg.KCPNoCongestion < 0 {
		s.NoCongestion = 0
	}
	if e.cfg.KCPSndWnd >= 16 && e.cfg.KCPSndWnd <= 65535 {
		s.SndWnd = e.cfg.KCPSndWnd
	}
	if e.cfg.KCPRcvWnd >= 16 && e.cfg.KCPRcvWnd <= 65535 {
		s.RcvWnd = e.cfg.KCPRcvWnd
	}
	return s
}

func (e *Engine) isL3DirectTUNMode() bool {
	return e.l3TunDev != nil && ((e.isPacketTransport() && e.l3RawConn != nil) || e.cfg.Transport == "l3-fou-gre" || e.cfg.Transport == "l3-6to4" || e.cfg.Transport == "l3-6to4-gre")
}

func (e *Engine) startL3RawPump() error {
	spoofOpts := transport.SpoofOptions{
		SrcIP:       e.cfg.SpoofSrcIP,
		SrcPool:     e.cfg.SpoofSrcPool,
		PeerSrcIP:   e.cfg.SpoofPeerSrcIP,
		Profile:     e.cfg.SpoofProfile,
		Uplink:      e.cfg.SpoofUplink,
		Downlink:    e.cfg.SpoofDownlink,
		FakeTLS:     e.cfg.SpoofFakeTLS,
		TTLJitter:   e.cfg.SpoofTTLJitter,
		RandomDSCP:  e.cfg.SpoofRandomDSCP,
		ShufflePort: e.cfg.SpoofShufflePort,
		PortMin:     uint16(e.cfg.SpoofPortMin),
		PortMax:     uint16(e.cfg.SpoofPortMax),
		Padding:     e.cfg.SpoofPadding,
		PaddingMax:  uint8(e.cfg.SpoofPaddingMax),
		Interface:   e.cfg.SpoofInterface,
	}
	isServer := e.cfg.Role == "entry"
	var rawConn net.PacketConn
	var err error
	isMultiUDP := e.cfg.Transport == "l3-udp" && e.cfg.UseStripe && e.cfg.StripeConnections > 1
	if isMultiUDP {
		rawConn, err = transport.OpenMultiL3UDPCarrier(e.cfg.ListenIP, e.cfg.CarrierPort, e.cfg.StripeConnections, isServer)
	} else {
		rawConn, err = transport.OpenL3RawCarrier(e.cfg.Transport, e.cfg.ListenIP, e.cfg.Password, e.cfg.CarrierPort, isServer, spoofOpts)
	}
	if err != nil {
		return err
	}

	dataShards := e.cfg.KCPDataShards
	parityShards := e.cfg.KCPParityShards
	if dataShards == 0 && parityShards == 0 && e.cfg.Transport != "l3-rudp-fec" {
		for _, f := range e.cfg.Forwarders {
			if f.GamingMode {
				dataShards = 10
				parityShards = 3
				break
			}
		}
	}
	if dataShards < 0 || parityShards < 0 {
		dataShards = 0
		parityShards = 0
	}
	if dataShards > 0 && parityShards > 0 {
		var fecConn net.PacketConn
		var fErr error
		if isMultiUDP {
			fecConn, fErr = transport.NewMultiFECPacketConn(rawConn, dataShards, parityShards, e.cfg.Password)
		} else {
			fecConn, fErr = transport.NewFECPacketConnWithSecret(rawConn, dataShards, parityShards, e.cfg.Password)
		}
		if fErr == nil {
			rawConn = fecConn
			e.logger.WithFields(log.Fields{
				"dataShards":   dataShards,
				"parityShards": parityShards,
				"transport":    e.cfg.Transport,
				"multiCarrier": isMultiUDP,
			}).Info("[Relay] Stateless UDPspeeder Reed-Solomon FEC decorator active on L3 carrier")
		}
	}

	e.mu.Lock()
	e.l3RawConn = rawConn
	e.mu.Unlock()

	peerIPStr := e.cfg.ExitServerIP
	if e.cfg.Role == "exit" {
		peerIPStr = e.cfg.EntryServerIP
	}
	if peerIPStr == "" && len(e.cfg.FloatingIPs) > 0 {
		peerIPStr = strings.TrimSpace(e.cfg.FloatingIPs[0])
	}
	if e.cfg.Role == "exit" {
		if parsedPeer := net.ParseIP(peerIPStr); parsedPeer != nil {
			e.l3PeerAddr.Store(&net.UDPAddr{IP: parsedPeer, Port: e.cfg.CarrierPort})
		}
	}

	if e.cfg.Role == "exit" {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			// Send immediate initial keepalive to punch NAT and register with Entry
			if dst := e.l3PeerAddr.Load(); dst != nil && rawConn != nil {
				_, _ = rawConn.WriteTo([]byte{0x00}, dst)
			}
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-e.ctx.Done():
					return
				case <-ticker.C:
					if dst := e.l3PeerAddr.Load(); dst != nil && rawConn != nil {
						_, _ = rawConn.WriteTo([]byte{0x00}, dst)
					}
				}
			}
		}()
	}

	e.l3TunDev.SetSender(func(wire []byte) error {
		dst := e.l3PeerAddr.Load()
		if dst == nil {
			return errors.New("l3: peer public IP not yet known")
		}
		e.Stats.AddUpload(int64(len(wire)))
		_, wErr := rawConn.WriteTo(wire, dst)
		return wErr
	})

	if bw, ok := rawConn.(transport.PacketBatchConn); ok && e.l3TunDev != nil && e.l3TunDev.BatchEnabled() {
		e.l3TunDev.SetBatchSender(func(frames [][]byte) error {
			dst := e.l3PeerAddr.Load()
			if dst == nil {
				return errors.New("l3: peer public IP not yet known")
			}
			total := 0
			for _, f := range frames {
				total += len(f)
			}
			if _, wErr := bw.WriteBatch(frames, dst); wErr != nil {
				return wErr
			}
			e.Stats.AddUpload(int64(total))
			return nil
		})
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if br, ok := rawConn.(transport.PacketBatchConn); ok && e.l3TunDev != nil && e.l3TunDev.BatchEnabled() {
			const batchN = 32
			bufs := make([][]byte, batchN)
			for i := range bufs {
				bufs[i] = make([]byte, 4096)
			}
			sizes := make([]int, batchN)
			froms := make([]net.Addr, batchN)
			frames := make([][]byte, 0, batchN)
			for {
				n, rErr := br.ReadBatch(bufs, sizes, froms)
				if rErr != nil {
					if !e.alive.Load() || errors.Is(rErr, net.ErrClosed) {
						return
					}
					time.Sleep(5 * time.Millisecond)
					continue
				}
				if n <= 0 {
					continue
				}
				frames = frames[:0]
				total := 0
				var lastFrom net.Addr
				for i := 0; i < n; i++ {
					if sizes[i] <= 1 {
						if froms[i] != nil {
							e.maybeStoreL3PeerAddr(froms[i])
						}
						continue
					}
					frames = append(frames, bufs[i][:sizes[i]])
					total += sizes[i]
					if froms[i] != nil {
						lastFrom = froms[i]
					}
				}
				if len(frames) == 0 {
					continue
				}
				if err := e.l3TunDev.InjectWireBatch(frames); err == nil {
					e.Stats.AddDownload(int64(total))
					if lastFrom != nil {
						e.maybeStoreL3PeerAddr(lastFrom)
					}
				}
			}
		}
		buf := make([]byte, 65535)
		for {
			n, from, rErr := rawConn.ReadFrom(buf)
			if rErr != nil {
				if !e.alive.Load() || errors.Is(rErr, net.ErrClosed) {
					return
				}
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if n <= 1 {
				// Keepalive packet (used to punch NAT holes and learn peer address)
				e.maybeStoreL3PeerAddr(from)
				continue
			}
			if e.l3TunDev != nil {
				if err := e.l3TunDev.InjectWirePacket(buf[:n]); err == nil {
					e.Stats.AddDownload(int64(n))
					e.maybeStoreL3PeerAddr(from)
				}
			}
		}
	}()
	return nil
}

func (e *Engine) maybeStoreL3PeerAddr(from net.Addr) {
	if from == nil || (e.cfg.Role != "entry" && e.l3PeerAddr.Load() != nil) {
		return
	}
	switch a := from.(type) {
	case *net.UDPAddr:
		if a != nil && a.IP != nil {
			e.l3PeerAddr.Store(a)
		}
	case *net.IPAddr:
		if a != nil && a.IP != nil {
			e.l3PeerAddr.Store(&net.UDPAddr{IP: a.IP, Port: e.cfg.CarrierPort})
		}
	default:
		s := from.String()
		if host, portStr, err := net.SplitHostPort(s); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				p := e.cfg.CarrierPort
				if parsedPort, pErr := strconv.Atoi(portStr); pErr == nil && parsedPort > 0 {
					p = parsedPort
				}
				e.l3PeerAddr.Store(&net.UDPAddr{IP: ip, Port: p})
			}
		} else if ip := net.ParseIP(s); ip != nil {
			e.l3PeerAddr.Store(&net.UDPAddr{IP: ip, Port: e.cfg.CarrierPort})
		}
	}
}

func (e *Engine) l3PrivatePort() int {
	if e.cfg.L3PrivatePort > 0 && e.cfg.L3PrivatePort <= 65535 {
		return e.cfg.L3PrivatePort
	}
	return 1234
}

func (e *Engine) startCarrierListener(listenIP string) error {
	if e.isL3DirectTUNMode() {
		tunLocalIP := strings.Split(e.l3TunDev.LocalIP(), "/")[0]
		privAddr := net.JoinHostPort(tunLocalIP, strconv.Itoa(e.l3PrivatePort()))
		ln, err := net.Listen("tcp", privAddr)
		if err != nil {
			return fmt.Errorf("listen L3 private carrier on %s: %w", privAddr, err)
		}
		e.mu.Lock()
		e.carrierLn = ln
		e.mu.Unlock()
		e.logger.WithFields(log.Fields{
			"privateAddr": privAddr,
			"iface":       e.l3TunDev.Name(),
			"transport":   e.cfg.Transport,
		}).Info("[Relay] L3 TUN private carrier listener active")
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				go func(raw net.Conn) {
					action, inspected, iErr := transport.InspectTCPTraffic(raw, e.cfg.Password, false)
					if iErr != nil || action != transport.ActionReverseCarrier {
						_ = raw.Close()
						return
					}
					if e.isDirect() {
						e.wg.Add(1)
						go e.serveExitStream(inspected)
					} else {
						e.pushIdleStream(inspected)
					}
				}(c)
			}
		}()
		return nil
	}

	spec := transport.GetTransportSpec(e.cfg.Transport)
	downSpec := transport.GetTransportSpec(e.cfg.DownloadTransport)
	if spec.NeedsTLSServerCfg || (e.hasAsymmetricSplit() && downSpec.NeedsTLSServerCfg) {
		tlsCfg, err := transport.BuildRelayTLSConfig(e.cfg.SNI, e.cfg.CertMode, e.cfg.CertFile, e.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("build relay tls config: %w", err)
		}
		e.tlsServerCfg = tlsCfg
	}

	if (e.cfg.UseHalfDuplex && !e.cfg.UseStripe && !e.isQuicTransport() && !e.isMuxTransport()) || e.hasAsymmetricSplit() {
		e.hdMatcher = transport.NewHalfDuplexMatcher()
	}

	carrierAddr := net.JoinHostPort(listenIP, strconv.Itoa(e.cfg.CarrierPort))

	if e.isQuicTransport() {
		qLn, udpConn, err := transport.ListenQuicCarrier(carrierAddr, e.cfg.SNI, e.cfg.CertMode, e.cfg.CertFile, e.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("listen quic carrier on %s: %w", carrierAddr, err)
		}
		e.mu.Lock()
		e.quicLn = qLn
		e.quicUDPConn = udpConn
		e.mu.Unlock()
		e.logger.WithFields(log.Fields{
			"carrierPort": e.cfg.CarrierPort,
			"sni":         e.cfg.SNI,
			"transport":   e.cfg.Transport,
		}).Info("[Relay] QUIC carrier listener started successfully")
		e.wg.Add(1)
		go e.quicAcceptLoop(qLn)
		return nil
	}

	if e.isPacketTransport() {
		var uLn *transport.UDPCarrierListener
		var uConn *net.UDPConn
		var err error
		kcpCfg := e.kcpSettings()
		if e.cfg.Transport == "kcp" && e.kcpDatagramEnabled() {
			uLnDg, dgSide, dgErr := transport.ListenKCPDatagramCarrier(carrierAddr, e.cfg.Password, kcpCfg)
			if dgErr != nil {
				return fmt.Errorf("listen kcp datagram carrier on %s: %w", carrierAddr, dgErr)
			}
			e.mu.Lock()
			e.udpCarrierLn = uLnDg
			e.mu.Unlock()
			if chErr := e.startKCPDatagramListener(dgSide); chErr != nil {
				_ = uLnDg.Close()
				return fmt.Errorf("init kcp datagram fast path: %w", chErr)
			}
			e.logger.WithFields(log.Fields{
				"carrierPort": e.cfg.CarrierPort,
				"transport":   e.cfg.Transport,
			}).Info("[Relay] KCP carrier listener started successfully")
			e.wg.Add(1)
			go e.packetCarrierAcceptLoop(uLnDg)
			return nil
		}
		switch e.cfg.Transport {
		case "xdi", "l3-xdi":
			uLn, uConn, err = transport.ListenXDICarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "pck", "l3-pck", "l3-sni":
			uLn, uConn, err = transport.ListenPCKCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-bip":
			uLn, uConn, err = transport.ListenBIPCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-ipip":
			uLn, uConn, err = transport.ListenIPIPCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-gre":
			uLn, uConn, err = transport.ListenGRECarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-dtls":
			uLn, uConn, err = transport.ListenDTLSCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "enet", "l3-enet":
			uLn, uConn, err = transport.ListenENetCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-quic-v1":
			uLn, uConn, err = transport.ListenQUICv1Carrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-rudp-fec":
			uLn, uConn, err = transport.ListenRUDPFECCarrier(carrierAddr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp":
			uLn, uConn, err = transport.ListenUDPCarrierWithSettings(carrierAddr, e.cfg.Password, kcpCfg)
		case "spoof":
			spoofOpts := transport.SpoofOptions{
				SrcIP:       e.cfg.SpoofSrcIP,
				SrcPool:     e.cfg.SpoofSrcPool,
				PeerSrcIP:   e.cfg.SpoofPeerSrcIP,
				Profile:     e.cfg.SpoofProfile,
				Uplink:      e.cfg.SpoofUplink,
				Downlink:    e.cfg.SpoofDownlink,
				FakeTLS:     e.cfg.SpoofFakeTLS,
				TTLJitter:   e.cfg.SpoofTTLJitter,
				RandomDSCP:  e.cfg.SpoofRandomDSCP,
				ShufflePort: e.cfg.SpoofShufflePort,
				PortMin:     uint16(e.cfg.SpoofPortMin),
				PortMax:     uint16(e.cfg.SpoofPortMax),
				Padding:     e.cfg.SpoofPadding,
				PaddingMax:  uint8(e.cfg.SpoofPaddingMax),
				Interface:   e.cfg.SpoofInterface,
			}
			uLn, uConn, err = transport.ListenSpoofCarrier(carrierAddr, e.cfg.Password, spoofOpts, e.cfg.CarrierPort)
		default:
			uLn, uConn, err = transport.ListenUDPCarrierWithSettings(carrierAddr, e.cfg.Password, e.kcpSettings())
		}
		if err != nil {
			return fmt.Errorf("listen packet carrier (%s) on %s: %w", e.cfg.Transport, carrierAddr, err)
		}
		e.mu.Lock()
		e.udpCarrierLn = uLn
		e.quicUDPConn = uConn
		e.mu.Unlock()
		e.logger.WithFields(log.Fields{
			"carrierPort": e.cfg.CarrierPort,
			"transport":   e.cfg.Transport,
		}).Info("[Relay] Packet/Datagram carrier listener started successfully")
		e.wg.Add(1)
		go e.packetCarrierAcceptLoop(uLn)
		return nil
	}

	err := RegisterSharedCarrier(
		e.ctx,
		listenIP,
		e.cfg,
		e.handleIncomingCarrier,
		func(c net.Conn, targetPort uint16) {
			go routing.HandleEntryTCPClient(c, targetPort, e.claimTrackedReverseStream, e.Stats, e.findForwarderRuleFor(e.cfg.CarrierPort, targetPort))
		},
	)
	if err != nil {
		return err
	}

	e.logger.WithFields(log.Fields{
		"carrierPort": e.cfg.CarrierPort,
		"sni":         e.cfg.SNI,
		"transport":   e.cfg.Transport,
	}).Info("[Relay] Shared Carrier port demultiplexer active")

	if e.hasAsymmetricSplit() {
		downPort := e.effectiveDownloadPort()
		if downPort != e.cfg.CarrierPort {
			downCfg := e.cfg
			downCfg.TunnelID = e.cfg.TunnelID*1000 + 1
			downCfg.Transport = e.cfg.DownloadTransport
			downCfg.CarrierPort = downPort
			if dErr := RegisterSharedCarrier(
				e.ctx,
				listenIP,
				downCfg,
				func(c net.Conn) {
					e.handleIncomingCarrierForTransport(c, e.cfg.DownloadTransport, downPort, false)
				},
				nil,
			); dErr != nil {
				return fmt.Errorf("register asymmetric download carrier on %d: %w", downPort, dErr)
			}
			e.mu.Lock()
			e.sharedDownPort = downPort
			e.mu.Unlock()
			e.logger.WithFields(log.Fields{
				"downloadPort":      downPort,
				"downloadTransport": e.cfg.DownloadTransport,
			}).Info("[Relay] Asymmetric HalfDuplex download listener active")
		}
	}

	return nil
}

func (e *Engine) hasAsymmetricSplit() bool {
	return e.cfg.DownloadTransport != "" &&
		!e.isPacketTransport() &&
		!e.isQuicTransport() &&
		!e.isL3DirectTUNMode() &&
		(e.cfg.DownloadTransport != e.cfg.Transport || e.effectiveDownloadPort() != e.cfg.CarrierPort)
}

func (e *Engine) effectiveDownloadPort() int {
	if e.cfg.DownloadCarrierPort > 0 {
		return e.cfg.DownloadCarrierPort
	}
	return 443
}

func (e *Engine) quicAcceptLoop(ln *quic.Listener) {
	defer e.wg.Done()
	for {
		qConn, err := ln.Accept(e.ctx)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !e.alive.Load() {
				return
			}
			select {
			case <-e.ctx.Done():
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		e.acceptedQuicConn.Store(qConn, struct{}{})
		go func(conn *quic.Conn) {
			defer e.acceptedQuicConn.Delete(conn)
			for {
				stream, err := conn.AcceptStream(e.ctx)
				if err != nil {
					return
				}
				streamConn, err := transport.AcceptQuicCarrierStream(stream, conn, e.cfg.SNI, e.cfg.Password)
				if err != nil {
					continue
				}
				if e.isDirect() {
					e.wg.Add(1)
					go e.serveExitStream(streamConn)
				} else {
					e.pushIdleStream(streamConn)
				}
			}
		}(qConn)
	}
}

func (e *Engine) packetCarrierAcceptLoop(ln *transport.UDPCarrierListener) {
	defer e.wg.Done()
	for {
		sessConn, err := ln.Accept(e.ctx)
		if err != nil {
			return
		}
		go e.serveMuxSession(sessConn)
	}
}

func (e *Engine) bindL3TUNDuplex(conn net.Conn) {}

func (e *Engine) l3StreamInitiatorLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.ctx.Done():
			return
		default:
		}
		for e.Stats.PoolIdleConnections.Load() < 2 {
			select {
			case <-e.ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
		stream, err := e.ClaimReverseStream(5 * time.Second)
		if err != nil {
			select {
			case <-e.ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}
		_ = stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if err := routing.WriteRoutingHeader(stream, routing.RouteProtoTUN, 0); err != nil {
			_ = stream.Close()
			continue
		}
		_ = stream.SetWriteDeadline(time.Time{})
		e.runL3StreamDuplex(stream)
	}
}

func (e *Engine) runL3StreamDuplex(conn net.Conn) {
	e.mu.Lock()
	tunDev := e.l3TunDev
	e.mu.Unlock()
	if tunDev == nil {
		_ = conn.Close()
		return
	}
	transport.TuneTCPConn(conn)
	e.activeStreams.Store(conn, struct{}{})
	defer func() {
		_ = conn.Close()
		e.activeStreams.Delete(conn)
	}()

	gen := e.l3DuplexGen.Add(1)
	var writeMu sync.Mutex
	frameBuf := make([]byte, 65538)
	tunDev.SetSender(func(wire []byte) error {
		if e.l3DuplexGen.Load() != gen {
			return net.ErrClosed
		}
		if len(wire) > 65535 {
			return errors.New("l3-stream: packet exceeds max frame size")
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		binary.BigEndian.PutUint16(frameBuf[:2], uint16(len(wire)))
		copy(frameBuf[2:], wire)
		e.Stats.AddUpload(int64(len(wire)))
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := conn.Write(frameBuf[:2+len(wire)])
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			// Close immediately on partial/timed-out frame write so stream framing never desyncs
			_ = conn.Close()
		}
		return err
	})

	// Background in-band keepalive ticker so stateful firewalls never drop idle TCP NAT state
	heartbeatDone := make(chan struct{})
	defer close(heartbeatDone)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		var pingFrame [2]byte // 0x00 0x00 represents keepalive ping
		for {
			select {
			case <-heartbeatDone:
				return
			case <-ticker.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, hErr := conn.Write(pingFrame[:])
				_ = conn.SetWriteDeadline(time.Time{})
				writeMu.Unlock()
				if hErr != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	var lenBuf [2]byte
	wireBuf := make([]byte, 65536)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if pktLen == 0 {
			// In-band heartbeat ping received, continue to maintain active session
			continue
		}
		if pktLen > 65535 {
			return
		}
		if _, err := io.ReadFull(conn, wireBuf[:pktLen]); err != nil {
			return
		}
		e.Stats.AddDownload(int64(pktLen))
		_ = tunDev.InjectWirePacket(wireBuf[:pktLen])
	}
}

func (e *Engine) serveMuxSession(rawConn net.Conn) {
	e.bindL3TUNDuplex(rawConn)
	muxSess := transport.NewMuxSessionWithConfig(rawConn, false, transport.SmuxConfigForProfile(e.muxProfile()))
	e.acceptedMuxSess.Store(muxSess, struct{}{})
	defer func() {
		e.acceptedMuxSess.Delete(muxSess)
		_ = muxSess.Close()
	}()
	for {
		stream, err := muxSess.AcceptStream()
		if err != nil {
			return
		}
		if !e.alive.Load() {
			_ = stream.Close()
			return
		}
		if e.isDirect() {
			e.wg.Add(1)
			go e.serveExitStream(stream)
		} else {
			e.pushIdleStream(stream)
		}
	}
}

func (e *Engine) entryAcceptLoop(ln net.Listener) {
	defer e.wg.Done()
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !e.alive.Load() {
				return
			}
			select {
			case <-e.ctx.Done():
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		go e.handleIncomingCarrier(rawConn)
	}
}

func (e *Engine) handleIncomingCarrier(rawConn net.Conn) {
	e.handleIncomingCarrierForTransport(rawConn, e.cfg.Transport, e.cfg.CarrierPort, true)
}

func (e *Engine) handleIncomingCarrierForTransport(rawConn net.Conn, tr string, listenPort int, allowUserFwd bool) {
	isDirect := e.isDirect()
	targetFwd := e.carrierFwd.Load()
	hasUserFwd := allowUserFwd && targetFwd > 0 && !isDirect
	var carrierConn net.Conn

	switch tr {
	case "tls-reverse":
		action, inspectedConn, err := transport.InspectTLSReverseTraffic(rawConn, e.tlsServerCfg, e.cfg.SNI, e.cfg.Password, hasUserFwd)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "wss-reverse", "wssmux":
		if e.tlsServerCfg == nil {
			_ = rawConn.Close()
			return
		}
		var hdr [5]byte
		_ = rawConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		nHdr, err := io.ReadFull(rawConn, hdr[:])
		if err != nil {
			if hasUserFwd && nHdr > 0 {
				_ = rawConn.SetReadDeadline(time.Time{})
				go routing.HandleEntryTCPClient(transport.NewPrefixConn(rawConn, hdr[:nHdr]), uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			} else {
				_ = rawConn.Close()
			}
			return
		}
		if hdr[0] != 0x16 {
			if hasUserFwd {
				_ = rawConn.SetReadDeadline(time.Time{})
				go routing.HandleEntryTCPClient(transport.NewPrefixConn(rawConn, hdr[:nHdr]), uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			} else {
				_ = rawConn.Close()
			}
			return
		}
		prefixed := transport.NewPrefixConn(rawConn, hdr[:nHdr])
		tlsConn := tls.Server(prefixed, e.tlsServerCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return
		}
		_ = tlsConn.SetDeadline(time.Time{})
		action, inspectedConn, err := transport.InspectWSTraffic(tlsConn, e.cfg.SNI, e.cfg.Password, false)
		if err != nil || action != transport.ActionReverseCarrier {
			return
		}
		carrierConn = inspectedConn

	case "ws-reverse", "wsmux":
		action, inspectedConn, err := transport.InspectWSTraffic(rawConn, e.cfg.SNI, e.cfg.Password, hasUserFwd)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "tcp", "tcpmux", "l3-tcp":
		action, inspectedConn, err := transport.InspectTCPTraffic(rawConn, e.cfg.Password, hasUserFwd)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "stealth":
		action, inspectedConn, err := transport.InspectStealthTraffic(rawConn, e.cfg.Password, hasUserFwd)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "scrap":
		action, inspectedConn, err := transport.InspectScrapTraffic(rawConn, e.cfg.Password, hasUserFwd, e.cfg.Encryption)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "sudoku":
		action, inspectedConn, err := transport.InspectSudokuTraffic(rawConn, e.cfg.Password, hasUserFwd, e.cfg.Encryption)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "rtmp":
		action, inspectedConn, err := transport.InspectRTMPTraffic(rawConn, nil, e.cfg.SNI, e.cfg.Password, hasUserFwd, e.cfg.Encryption)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	case "rtmps":
		if e.tlsServerCfg == nil {
			_ = rawConn.Close()
			return
		}
		action, inspectedConn, err := transport.InspectRTMPTraffic(rawConn, e.tlsServerCfg, e.cfg.SNI, e.cfg.Password, hasUserFwd, e.cfg.Encryption)
		if err != nil || action != transport.ActionReverseCarrier {
			if action == transport.ActionUserClient && inspectedConn != nil {
				go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			}
			return
		}
		carrierConn = inspectedConn

	default: // "reverse-reality"
		originAddr := e.cfg.OriginIP
		if originAddr == "" && e.cfg.SNI != "" {
			if resolved, err := telemetry.ResolveOriginIP(e.cfg.SNI, ""); err == nil {
				originAddr = resolved
			}
		}
		action, inspectedConn, err := transport.InspectRealityTraffic(rawConn, e.cfg.SNI, e.cfg.Password, originAddr, hasUserFwd)
		if err != nil {
			return
		}
		switch action {
		case transport.ActionReverseCarrier:
			carrierConn = inspectedConn

		case transport.ActionUserClient:
			go routing.HandleEntryTCPClient(inspectedConn, uint16(targetFwd), e.claimTrackedReverseStream, e.Stats)
			return

		case transport.ActionDPIProbe:
			if inspectedConn != nil {
				go transport.SpliceToOrigin(inspectedConn, originAddr)
			}
			return
		}
	}

	isUploadLeg := !e.hasAsymmetricSplit() || listenPort == e.cfg.CarrierPort
	if e.cfg.UseStripe && isUploadLeg && !e.isPacketTransport() && !e.isQuicTransport() && !e.isL3DirectTUNMode() {
		if e.stripeAsm == nil {
			e.mu.Lock()
			if e.stripeAsm == nil {
				e.stripeAsm = transport.NewStripeAssembler()
			}
			e.mu.Unlock()
		}
		sc, err := e.stripeAsm.AcceptAuthenticatedLane(carrierConn)
		if err != nil {
			_ = carrierConn.Close()
			return
		}
		if sc == nil {
			return // Waiting for remaining Stripe lanes of this session
		}
		carrierConn = sc
	}

	if e.isMuxTransport() && !e.hasAsymmetricSplit() {
		e.serveMuxSession(carrierConn)
		return
	}

	var stream net.Conn
	if ((e.cfg.UseHalfDuplex && !e.cfg.UseStripe) || e.hasAsymmetricSplit()) && e.hdMatcher != nil {
		hdConn, err := e.hdMatcher.AcceptHalf(carrierConn)
		if err != nil || hdConn == nil {
			return
		}
		if e.isMuxTransport() {
			e.serveMuxSession(hdConn)
			return
		}
		stream = hdConn
	} else {
		stream = carrierConn
	}

	if isDirect {
		e.wg.Add(1)
		go e.serveExitStream(stream)
	} else {
		e.pushIdleStream(stream)
	}
}

type trackedStreamConn struct {
	net.Conn
	engine    *Engine
	closeOnce sync.Once
}

func (t *trackedStreamConn) Close() error {
	var err error
	t.closeOnce.Do(func() {
		if t.engine != nil {
			t.engine.activeStreams.Delete(t)
		}
		err = t.Conn.Close()
	})
	return err
}

func (t *trackedStreamConn) UnderlyingConn() net.Conn {
	return t.Conn
}

func (t *trackedStreamConn) ReadTCPConn() *net.TCPConn {
	if tc, ok := t.Conn.(*net.TCPConn); ok {
		return tc
	}
	if u, ok := t.Conn.(interface{ ReadTCPConn() *net.TCPConn }); ok {
		return u.ReadTCPConn()
	}
	return nil
}

func (t *trackedStreamConn) WriteTCPConn() *net.TCPConn {
	if tc, ok := t.Conn.(*net.TCPConn); ok {
		return tc
	}
	if u, ok := t.Conn.(interface{ WriteTCPConn() *net.TCPConn }); ok {
		return u.WriteTCPConn()
	}
	return nil
}

func (t *trackedStreamConn) DrainPrefixTo(w io.Writer) (int64, error) {
	if drainer, ok := t.Conn.(interface {
		DrainPrefixTo(io.Writer) (int64, error)
	}); ok {
		return drainer.DrainPrefixTo(w)
	}
	return 0, nil
}

func (t *trackedStreamConn) CloseWrite() error {
	if tc, ok := t.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	if hc, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return t.Close()
}

func (t *trackedStreamConn) CloseRead() error {
	if tc, ok := t.Conn.(*net.TCPConn); ok {
		return tc.CloseRead()
	}
	if hc, ok := t.Conn.(interface{ CloseRead() error }); ok {
		return hc.CloseRead()
	}
	return t.Close()
}

func (t *trackedStreamConn) IsAlive() bool {
	return transport.IsStreamAlive(t.Conn)
}

// AcceptReverseStream lets an extra Entry worker feed authenticated reverse/direct streams into
// the primary engine's shared idle pool (single forwarder listener set).
func (e *Engine) AcceptReverseStream(stream net.Conn) {
	e.pushIdleStream(stream)
}

func (e *Engine) pushIdleStream(stream net.Conn) {
	if e.cfg.ReverseStreamSink != nil {
		e.cfg.ReverseStreamSink(stream)
		return
	}
	select {
	case <-e.ctx.Done():
		_ = stream.Close()
		return
	default:
	}

	item := pooledStream{
		conn:      stream,
		createdAt: time.Now(),
	}

	e.idlePoolMu.Lock()
	var evicted net.Conn
	if len(e.idlePool) >= e.idlePoolMax {
		evicted = e.idlePool[0].conn
		copy(e.idlePool, e.idlePool[1:])
		e.idlePool[len(e.idlePool)-1] = item
	} else {
		e.idlePool = append(e.idlePool, item)
	}
	idleCount := int64(len(e.idlePool))
	e.Stats.PoolIdleConnections.Store(idleCount)
	e.idlePoolMu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}

	if idleCount == 1 {
		e.logger.WithFields(log.Fields{
			"carrierPort": e.cfg.CarrierPort,
			"remote":      stream.RemoteAddr().String(),
		}).Info("[Relay] Entry reverse carrier pool active: authenticated reverse socket received")
		if e.cfg.OnPoolActive != nil {
			go e.cfg.OnPoolActive(e.cfg.TunnelID)
		}
	}

	select {
	case e.idlePoolAvailCh <- struct{}{}:
	default:
	}
}

func (e *Engine) sweepEntryIdlePool() {
	now := time.Now()
	var dead []net.Conn

	e.idlePoolMu.Lock()
	if len(e.idlePool) == 0 {
		e.idlePoolMu.Unlock()
		return
	}
	kept := e.idlePool[:0]
	for _, item := range e.idlePool {
		if now.Sub(item.createdAt) > 30*time.Minute || !transport.IsStreamAlive(item.conn) {
			dead = append(dead, item.conn)
			continue
		}
		kept = append(kept, item)
	}
	// Clear trailing references for GC
	for i := len(kept); i < len(e.idlePool); i++ {
		e.idlePool[i] = pooledStream{}
	}
	e.idlePool = kept
	e.Stats.PoolIdleConnections.Store(int64(len(e.idlePool)))
	e.idlePoolMu.Unlock()

	for _, c := range dead {
		_ = c.Close()
	}
	if len(dead) > 0 && e.isDirect() {
		e.triggerReplenish()
	}
}

// ClaimReverseStream claims the warmest (most recently added, LIFO) connection from the idle pool.
func (e *Engine) ClaimReverseStream(timeout time.Duration) (net.Conn, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		var (
			item    pooledStream
			gotItem bool
			more    bool
		)
		e.idlePoolMu.Lock()
		n := len(e.idlePool)
		if n > 0 {
			item = e.idlePool[n-1]
			e.idlePool[n-1] = pooledStream{}
			e.idlePool = e.idlePool[:n-1]
			more = n-1 > 0
			gotItem = true
			e.Stats.PoolIdleConnections.Store(int64(n - 1))
		}
		e.idlePoolMu.Unlock()

		if gotItem {
			if more {
				select {
				case e.idlePoolAvailCh <- struct{}{}:
				default:
				}
			}
			if time.Since(item.createdAt) > 30*time.Minute || !transport.IsStreamAlive(item.conn) {
				_ = item.conn.Close()
				continue
			}
			if e.isDirect() {
				e.triggerReplenish()
			}
			return item.conn, nil
		}

		select {
		case <-e.ctx.Done():
			return nil, e.ctx.Err()
		case <-timer.C:
			return nil, fmt.Errorf("timeout waiting for reverse pool connection")
		case <-e.idlePoolAvailCh:
		}
	}
}

func (e *Engine) claimTrackedReverseStream(timeout time.Duration) (net.Conn, error) {
	conn, err := e.ClaimReverseStream(timeout)
	if err != nil {
		return nil, err
	}
	tc := &trackedStreamConn{
		Conn:   conn,
		engine: e,
	}
	e.activeStreams.Store(tc, struct{}{})
	return tc, nil
}

func forwarderListenKey(listenIP string, listenPort int) string {
	ip := strings.TrimSpace(listenIP)
	if ip == "" {
		ip = "0.0.0.0"
	}
	return net.JoinHostPort(ip, strconv.Itoa(listenPort))
}

func (e *Engine) startTCPForwarderListener(listenIP string, listenPort, targetPort int) error {
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	mapKey := forwarderListenKey(listenIP, listenPort)
	if (listenIP == "" || listenIP == "0.0.0.0") && RegisterSharedFallbackUserForwarder(listenPort, e.cfg.TunnelID, targetPort, func(c net.Conn, tPort uint16) {
		go routing.HandleEntryTCPClient(c, tPort, e.claimTrackedReverseStream, e.Stats, e.findForwarderRuleFor(listenPort, tPort))
	}) {
		e.sharedFallbackMu.Lock()
		if e.sharedFallbacks == nil {
			e.sharedFallbacks = make(map[int]string)
		}
		e.sharedFallbacks[listenPort] = mapKey
		e.sharedFallbackMu.Unlock()
		e.logger.WithFields(log.Fields{
			"listenPort": listenPort,
			"targetPort": targetPort,
		}).Info("[Relay] Attached TCP forwarder as fallback on existing shared carrier listener")
		return nil
	}

	addr := net.JoinHostPort(listenIP, strconv.Itoa(listenPort))
	ln, err := transport.ListenTCP(e.ctx, addr)
	if err != nil {
		if transport.ReclaimPortIfOrphanedNode(listenPort) {
			e.logger.WithField("port", listenPort).Warn("Terminated orphaned node process holding forwarder port, retrying bind...")
			time.Sleep(300 * time.Millisecond)
			ln, err = transport.ListenTCP(e.ctx, addr)
		}
	}
	if err != nil {
		conflictErr := transport.FormatPortConflictError(listenPort, err)
		e.logger.WithFields(log.Fields{
			"port": listenPort,
			"addr": addr,
			"err":  conflictErr,
		}).Error("TCP forwarder bind failed. Port is already in use!")
		return conflictErr
	}

	e.tcpForwarderMap.Store(mapKey, ln)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() {
			_ = ln.Close()
			e.tcpForwarderMap.Delete(mapKey)
		}()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || !e.alive.Load() {
					return
				}
				select {
				case <-e.ctx.Done():
					return
				default:
					time.Sleep(5 * time.Millisecond)
					continue
				}
			}
			transport.TuneTCPConn(clientConn)
			go routing.HandleEntryTCPClient(clientConn, uint16(targetPort), e.claimTrackedReverseStream, e.Stats, e.findForwarderRuleFor(listenPort, uint16(targetPort)))
		}
	}()
	return nil
}

func (e *Engine) findForwarderRule(targetPort uint16) *routing.ForwarderRule {
	return e.findForwarderRuleFor(0, targetPort)
}

// findForwarderRuleFor resolves the forwarder rule for a stream. listenPort is 0 when unknown
// (Exit side only sees the target port from the routing header). Exact listen->target pairs win;
// otherwise the most restrictive matching rule is chosen. Carrier-shared listeners are never gated.
func (e *Engine) findForwarderRuleFor(listenPort int, targetPort uint16) *routing.ForwarderRule {
	rulesPtr := e.forwarderRules.Load()
	if rulesPtr == nil {
		return nil
	}
	rules := *rulesPtr

	var candidate *routing.ForwarderRule
	for i := range rules {
		r := &rules[i]
		for _, p := range routing.ExpandPortRange(*r) {
			lPort, tPort := p[0], p[1]
			if tPort != int(targetPort) {
				continue
			}
			if listenPort > 0 && lPort != listenPort {
				continue
			}
			if lPort == e.cfg.CarrierPort {
				if listenPort > 0 {
					return nil // exact carrier-shared listener: never gate
				}
				continue
			}
			if listenPort > 0 {
				return r // exact pair match
			}
			if candidate == nil || flowRestrictiveness(r) > flowRestrictiveness(candidate) {
				candidate = r
			}
		}
	}
	return candidate
}

func flowRestrictiveness(r *routing.ForwarderRule) int {
	if r.FlowMode == "" || r.FlowMode == "bidirectional" {
		return 0
	}
	if r.Strict {
		return 2
	}
	return 1
}

func (e *Engine) startUDPForwarderListener(listenIP string, listenPort, targetPort int, rule *routing.ForwarderRule) error {
	gamingMode := false
	if rule != nil {
		gamingMode = rule.GamingMode
		if rule.FlowMode != "" && rule.FlowMode != "bidirectional" {
			e.logger.WithFields(log.Fields{
				"port":     listenPort,
				"flowMode": rule.FlowMode,
			}).Warn("[Relay] UDP forwarder configured with non-bidirectional flow mode; two-way protocols like WireGuard/OpenVPN require bidirectional")
		}
	}
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(listenIP, strconv.Itoa(listenPort)))
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		if transport.ReclaimPortIfOrphanedNode(listenPort) || transport.ReclaimIdleIPsecPort(listenPort) {
			e.logger.WithField("port", listenPort).Warn("Reclaimed idle/orphaned process holding UDP forwarder port, retrying bind...")
			time.Sleep(300 * time.Millisecond)
			udpConn, err = net.ListenUDP("udp", udpAddr)
		}
	}
	if err != nil {
		conflictErr := transport.FormatPortConflictError(listenPort, err)
		e.logger.WithFields(log.Fields{
			"port": listenPort,
			"addr": udpAddr.String(),
			"err":  conflictErr,
		}).Error("UDP forwarder bind failed. Port is already in use!")
		return conflictErr
	}

	fwdCtx, fwdCancel := context.WithCancel(e.ctx)
	mapKey := forwarderListenKey(listenIP, listenPort)
	e.udpForwarderMap.Store(mapKey, &udpForwarderEntry{
		conn:   udpConn,
		cancel: fwdCancel,
	})

	if e.cfg.Transport == "kcp" && e.kcpDatagramEnabled() && e.getKCPDatagram() != nil && (rule == nil || rule.FlowMode == "" || rule.FlowMode == "bidirectional") {
		e.startKCPUDPForwarder(fwdCtx, udpConn, listenIP, listenPort, targetPort, rule)
		return nil
	}

	if e.isL3DirectTUNMode() && e.l3TunDev != nil {
		tunLocalIP := strings.Split(e.l3TunDev.LocalIP(), "/")[0]
		tunPeerIP := e.l3TunDev.PeerIP()
		e.logger.WithFields(log.Fields{
			"listenPort": listenPort,
			"targetPort": targetPort,
			"tunPeer":    tunPeerIP,
			"gaming":     gamingMode,
		}).Info("[Relay] Routing UDP forwarder directly over L3 TUN interface (zero reverse pool contention)")
		routing.StartL3DirectUDPForwarder(fwdCtx, udpConn, tunLocalIP, tunPeerIP, targetPort, e.Stats, gamingMode, rule)
		return nil
	}

	routing.StartUDPListenerLoop(fwdCtx, udpConn, targetPort, e.claimTrackedReverseStream, e.Stats, gamingMode, rule)
	return nil
}

// UpdateForwarders updates active forwarder listeners in-place without restarting carrier listeners or pools.
func (e *Engine) UpdateForwarders(newRules []routing.ForwarderRule) error {
	if !e.alive.Load() {
		return errors.New("cannot update forwarders on stopped engine")
	}

	fwdSlice := make([]routing.ForwarderRule, len(newRules))
	copy(fwdSlice, newRules)
	e.forwarderRules.Store(&fwdSlice)

	// Reverse-mode Exit engines do not bind local forwarder listeners; they only need
	// updated forwarderRules for target-port FlowGate/GamingMode lookups.
	if e.cfg.Role != "entry" && !e.isDirect() {
		return nil
	}

	desiredTCP := make(map[string]struct {
		listenPort int
		targetPort int
		listenIP   string
	})
	desiredUDP := make(map[string]struct {
		listenPort int
		targetPort int
		rule       routing.ForwarderRule
		listenIP   string
	})

	isTCPCarrier := !e.isDirect() && !e.isQuicTransport() && !e.isPacketTransport()
	var carrierSharedFwd int64
	for _, rule := range newRules {
		pairs := routing.ExpandPortRange(rule)
		for _, pair := range pairs {
			lPort := pair[0]
			tPort := pair[1]
			key := forwarderListenKey(rule.ListenIP, lPort)
			proto := strings.ToLower(rule.Protocol)
			if isTCPCarrier && lPort == e.cfg.CarrierPort && (proto == "tcp" || proto == "tcp,udp" || proto == "both" || proto == "") {
				carrierSharedFwd = int64(tPort)
				e.logger.WithFields(log.Fields{
					"carrierPort": lPort,
					"targetPort":  tPort,
				}).Info("[Relay] Sharing carrier port with user forwarder (single-port multiplexing)")
				continue
			}
			if proto == "tcp" || proto == "tcp,udp" || proto == "both" || proto == "" {
				desiredTCP[key] = struct {
					listenPort int
					targetPort int
					listenIP   string
				}{
					listenPort: lPort,
					targetPort: tPort,
					listenIP:   rule.ListenIP,
				}
			}
			if proto == "udp" || proto == "tcp,udp" || proto == "both" {
				if !e.isDirect() && (e.isQuicTransport() || e.isPacketTransport()) && lPort == e.cfg.CarrierPort {
					continue
				}
				desiredUDP[key] = struct {
					listenPort int
					targetPort int
					rule       routing.ForwarderRule
					listenIP   string
				}{
					listenPort: lPort,
					targetPort: tPort,
					rule:       rule,
					listenIP:   rule.ListenIP,
				}
			}
		}
	}
	e.carrierFwd.Store(carrierSharedFwd)

	// 1. Reconcile TCP listeners (including fallback registrations on shared carrier ports)
	e.sharedFallbackMu.Lock()
	for port, listenKey := range e.sharedFallbacks {
		if _, exists := desiredTCP[listenKey]; !exists {
			UnregisterSharedFallbackUserForwarder(port, e.cfg.TunnelID)
			delete(e.sharedFallbacks, port)
		}
	}
	e.sharedFallbackMu.Unlock()
	e.tcpForwarderMap.Range(func(key, val any) bool {
		listenKey, _ := key.(string)
		ln := val.(net.Listener)
		if _, exists := desiredTCP[listenKey]; !exists {
			e.logger.WithField("addr", listenKey).Info("[Relay] Closing removed TCP forwarder listener")
			_ = ln.Close()
			e.tcpForwarderMap.Delete(listenKey)
		}
		return true
	})
	for listenKey, cfg := range desiredTCP {
		_, hasDirect := e.tcpForwarderMap.Load(listenKey)
		e.sharedFallbackMu.Lock()
		_, hasFallback := e.sharedFallbacks[cfg.listenPort]
		e.sharedFallbackMu.Unlock()
		if !hasDirect && !hasFallback {
			e.logger.WithFields(log.Fields{"addr": listenKey, "targetPort": cfg.targetPort}).Info("[Relay] Binding new TCP forwarder listener")
			_ = e.startTCPForwarderListener(cfg.listenIP, cfg.listenPort, cfg.targetPort)
		}
	}

	// 2. Reconcile UDP listeners
	e.udpForwarderMap.Range(func(key, val any) bool {
		listenKey, _ := key.(string)
		if _, exists := desiredUDP[listenKey]; !exists {
			e.logger.WithField("addr", listenKey).Info("[Relay] Closing removed UDP forwarder listener")
			if entry, ok := val.(*udpForwarderEntry); ok && entry != nil {
				if entry.cancel != nil {
					entry.cancel()
				}
				if entry.conn != nil {
					_ = entry.conn.Close()
				}
			} else if uConn, ok := val.(*net.UDPConn); ok && uConn != nil {
				_ = uConn.Close()
			}
			e.udpForwarderMap.Delete(listenKey)
		}
		return true
	})
	for listenKey, cfg := range desiredUDP {
		if _, exists := e.udpForwarderMap.Load(listenKey); !exists {
			e.logger.WithFields(log.Fields{"addr": listenKey, "targetPort": cfg.targetPort, "gaming": cfg.rule.GamingMode}).Info("[Relay] Binding new UDP forwarder listener")
			ruleCopy := cfg.rule
			_ = e.startUDPForwarderListener(cfg.listenIP, cfg.listenPort, cfg.targetPort, &ruleCopy)
		}
	}

	return nil
}

func (e *Engine) startExit() error {
	listenIP := e.cfg.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}

	if e.isDirect() {
		return e.startCarrierListener(listenIP)
	}

	if e.cfg.EntryServerIP == "" && len(e.cfg.EntryServerIPs) == 0 && len(e.cfg.FloatingIPs) == 0 && !e.cfg.PoolManaged {
		return fmt.Errorf("exit relay engine requires EntryServerIP or EntryServerIPs")
	}

	if err := e.startKCPDatagramDialer(); err != nil {
		return err
	}
	e.wg.Add(1)
	go e.exitPoolLoop()
	e.triggerReplenish()
	return nil
}

func (e *Engine) triggerReplenish() {
	select {
	case e.replenishCh <- struct{}{}:
	default:
	}
}

func (e *Engine) logDialFailure(err error) {
	if e.cfg.TunnelID >= 1000 {
		return // Suppress benchmark candidate dial errors while waiting for Entry to open port
	}
	now := time.Now().Unix()
	last := e.lastDialLog.Load()
	if now-last >= 10 {
		if e.lastDialLog.CompareAndSwap(last, now) {
			if e.isL3DirectTUNMode() {
				e.logger.WithFields(log.Fields{
					"tunPeer":   net.JoinHostPort(e.l3TunDev.PeerIP(), strconv.Itoa(e.l3PrivatePort())),
					"transport": e.cfg.Transport,
					"entryIP":   e.cfg.EntryServerIP,
					"err":       err,
				}).Warn("[Relay] Exit node waiting for L3 TUN private IP response (check raw protocol connectivity)")
				return
			}
			e.logger.WithFields(log.Fields{
				"carrierPort": e.cfg.CarrierPort,
				"entryIP":     e.cfg.EntryServerIP,
				"err":         err,
			}).Warn("[Relay] Exit node failed to connect to entry carrier port (check firewall or port conflict on entry)")
		}
	}
}

func (e *Engine) exitPoolLoop() {
	defer e.wg.Done()
	tickDuration := 100 * time.Millisecond
	if e.cfg.TunnelID >= 1000 {
		// Benchmark sandbox instances: fast 100ms ticker so probe phases never starve
		tickDuration = 100 * time.Millisecond
	}
	ticker := time.NewTicker(tickDuration)
	defer ticker.Stop()

	var dialingCount atomic.Int64
	var failStreak atomic.Int64
	var lastFailUnixNano atomic.Int64
	lastAgeSweep := time.Now()

	spawnDial := func() {
		dialingCount.Add(1)
		go func() {
			defer dialingCount.Add(-1)
			stream, err := e.dialCarrierStream()
			if err != nil {
				failStreak.Add(1)
				lastFailUnixNano.Store(time.Now().UnixNano())
				e.logDialFailure(err)
				return
			}
			failStreak.Store(0)
			select {
			case <-e.ctx.Done():
				_ = stream.Close()
				return
			default:
			}
			if !e.alive.Load() {
				_ = stream.Close()
				return
			}
			if e.isDirect() {
				e.pushIdleStream(stream)
			} else {
				e.wg.Add(1)
				go e.serveExitStream(stream)
			}
		}()
	}

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.replenishCh:
		case <-ticker.C:
		}

		// Pool member draining / empty active target set: stop opening new carrier connections.
		// Existing active streams continue to finish naturally.
		if e.isDraining() || len(e.targetDialIPs()) == 0 {
			continue
		}

		// Active stream liveness sweep & staggered anti-throttling rotation:
		// 1. Actively close dead idle reverse connections immediately so replacement dials start promptly.
		// 2. Rotate aged connections gradually (15-25 min jitter, max 2 per 2s sweep) so the whole pool
		//    never expires simultaneously and triggers a thundering-herd SYN burst.
		if !e.isDirect() {
			now := time.Now()
			sweepAge := now.Sub(lastAgeSweep) >= 2*time.Second
			if sweepAge {
				lastAgeSweep = now
			}
			agedClosed := 0
			e.idleStreams.Range(func(key, val any) bool {
				conn, ok := key.(net.Conn)
				if !ok {
					return true
				}
				isDead := !transport.IsStreamAlive(conn)
				isAged := false
				if !isDead && sweepAge && agedClosed < 2 {
					if meta, mOk := val.(idleStreamEntry); mOk && now.Sub(meta.createdAt) > meta.maxAge {
						isAged = true
						agedClosed++
					}
				}
				if isDead || isAged {
					_ = conn.Close()
					e.idleStreams.Delete(key)
				}
				return true
			})
		}

		minHeld := int64(e.cfg.MinHeldConnections)
		liveRules := e.Config().Forwarders
		if minHeld < 16 && len(liveRules) > 0 {
			minHeld = 16
		}
		for _, f := range liveRules {
			if f.GamingMode && minHeld < 24 {
				minHeld = 24
				break
			}
		}
		var current int64
		if e.isDirect() {
			current = e.Stats.PoolIdleConnections.Load() + dialingCount.Load()
		} else {
			current = e.idleWaiters.Load() + dialingCount.Load()
		}
		needed := minHeld - current
		if needed > 0 {
			if e.cfg.TunnelID < 1000 {
				if fails := failStreak.Load(); fails >= 3 {
					shift := fails - 3
					if shift > 3 {
						shift = 3
					}
					backoff := (50 * time.Millisecond) << uint(shift) // 50ms..400ms after >=3 consecutive failures
					if time.Since(time.Unix(0, lastFailUnixNano.Load())) < backoff {
						needed = 0
					}
				}
				maxConcurrentDials := e.exitMaxConcurrentDials()
				inFlight := dialingCount.Load()
				if inFlight >= maxConcurrentDials {
					needed = 0
				} else if needed > maxConcurrentDials-inFlight {
					needed = maxConcurrentDials - inFlight
				}
			}
			for i := int64(0); i < needed; i++ {
				spawnDial()
			}
		}
	}
}

func (e *Engine) exitMaxConcurrentDials() int64 {
	if e.isMuxTransport() {
		return 8
	}
	return 32
}

func (e *Engine) dialCarrierStream() (net.Conn, error) {
	if e.isL3DirectTUNMode() {
		privTarget := net.JoinHostPort(e.l3TunDev.PeerIP(), strconv.Itoa(e.l3PrivatePort()))
		tunLocalIP := strings.Split(e.l3TunDev.LocalIP(), "/")[0]
		rawDial := func() (net.Conn, error) {
			return transport.DialTCPContextWithLocal(e.ctx, tunLocalIP, privTarget, 7*time.Second)
		}
		return transport.DialTCPCarrier(rawDial, e.cfg.Password)
	}
	if e.isQuicTransport() {
		return e.dialQuicCarrier()
	}
	if e.isMuxTransport() {
		return e.dialMuxCarrier()
	}
	if e.hasAsymmetricSplit() {
		return transport.DialAsymmetricHalfDuplexPair(
			e.dialSingleCarrier,
			func() (net.Conn, error) {
				return e.dialStreamTransport(e.cfg.DownloadTransport, e.effectiveDownloadPort(), false)
			},
		)
	}
	if e.cfg.UseHalfDuplex && !e.cfg.UseStripe {
		return transport.DialHalfDuplexPair(e.dialSingleCarrier)
	}
	return e.dialSingleCarrier()
}

func (e *Engine) dialMuxCarrier() (net.Conn, error) {
	idx := int((e.muxShardRR.Add(1) - 1) % carrierShardCount)
	if e.cfg.UseStripe {
		idx = 0 // Stripe already aggregates N parallel carrier connections per session
	}
	e.muxShardMu[idx].Lock()
	defer e.muxShardMu[idx].Unlock()

	muxSess := e.activeMuxShards[idx]
	if muxSess == nil || muxSess.IsClosed() {
		var baseConn net.Conn
		var err error
		if e.hasAsymmetricSplit() {
			baseConn, err = transport.DialAsymmetricHalfDuplexPair(
				e.dialSingleCarrier,
				func() (net.Conn, error) {
					return e.dialStreamTransport(e.cfg.DownloadTransport, e.effectiveDownloadPort(), false)
				},
			)
		} else {
			baseConn, err = e.dialSingleCarrier()
		}
		if err != nil {
			return nil, err
		}
		e.bindL3TUNDuplex(baseConn)
		newSess := transport.NewMuxSessionWithConfig(baseConn, true, transport.SmuxConfigForProfile(e.muxProfile()))
		e.activeMuxShards[idx] = newSess
		muxSess = newSess
	}

	stream, err := muxSess.OpenStream()
	if err != nil {
		_ = muxSess.Close()
		if e.activeMuxShards[idx] == muxSess {
			e.activeMuxShards[idx] = nil
		}
		baseConn, bErr := e.dialSingleCarrier()
		if bErr != nil {
			return nil, bErr
		}
		e.bindL3TUNDuplex(baseConn)
		retrySess := transport.NewMuxSessionWithConfig(baseConn, true, transport.SmuxConfigForProfile(e.muxProfile()))
		e.activeMuxShards[idx] = retrySess
		return retrySess.OpenStream()
	}
	return stream, nil
}

// healthyQuicConn returns any established QUIC carrier connection. QUIC streams
// are multiplexed (up to 4096 per connection), so reusing a healthy session is far
// cheaper than letting a dial land on a shard whose handshake is still retrying on
// a lossy path.
func (e *Engine) healthyQuicConn() *quic.Conn {
	for i := 0; i < carrierShardCount; i++ {
		e.quicShardMu[i].Lock()
		c := e.activeQuicShards[i]
		e.quicShardMu[i].Unlock()
		if c != nil && c.Context().Err() == nil {
			return c
		}
	}
	return nil
}

func (e *Engine) dropQuicConn(qConn *quic.Conn) {
	if qConn == nil {
		return
	}
	for i := 0; i < carrierShardCount; i++ {
		e.quicShardMu[i].Lock()
		if e.activeQuicShards[i] == qConn {
			e.activeQuicShards[i] = nil
		}
		e.quicShardMu[i].Unlock()
	}
	_ = qConn.CloseWithError(0, "quic carrier replaced")
}

func (e *Engine) openQuicStreamOn(qConn *quic.Conn) (net.Conn, error) {
	stream, err := transport.OpenQuicCarrierStream(e.ctx, qConn, e.cfg.SNI, e.cfg.Password)
	if err != nil {
		return nil, err
	}
	return stream, nil
}

func (e *Engine) dialQuicCarrier() (net.Conn, error) {
	candidates := e.targetDialIPs()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no target server IP configured for quic dial")
	}
	addr := net.JoinHostPort(candidates[0], strconv.Itoa(e.cfg.CarrierPort))

	// First try any healthy multiplexed session before dialing a new handshake.
	if qConn := e.healthyQuicConn(); qConn != nil {
		stream, err := e.openQuicStreamOn(qConn)
		if err == nil {
			return stream, nil
		}
		e.dropQuicConn(qConn)
	}

	idx := int((e.quicShardRR.Add(1) - 1) % carrierShardCount)
	e.quicShardMu[idx].Lock()
	qConn := e.activeQuicShards[idx]
	if qConn != nil && qConn.Context().Err() != nil {
		_ = qConn.CloseWithError(0, "quic carrier closed")
		e.activeQuicShards[idx] = nil
		qConn = nil
	}
	if qConn != nil {
		e.quicShardMu[idx].Unlock()
		stream, err := e.openQuicStreamOn(qConn)
		if err == nil {
			return stream, nil
		}
		e.dropQuicConn(qConn)
		return nil, err
	}
	e.quicShardMu[idx].Unlock()

	// Another dial may have established a session while we were deciding; re-check.
	if other := e.healthyQuicConn(); other != nil {
		stream, err := e.openQuicStreamOn(other)
		if err == nil {
			return stream, nil
		}
		e.dropQuicConn(other)
	}

	// Dial without holding the shard lock: QUIC Initial packets can be lost on a
	// lossy path and a single 20 s timeout must not serialize all 32 pool dials.
	newConn, err := transport.DialQuicSession(e.ctx, addr, e.cfg.SNI)
	if err != nil {
		return nil, err
	}
	e.quicShardMu[idx].Lock()
	existing := e.activeQuicShards[idx]
	if existing != nil && existing.Context().Err() == nil {
		e.quicShardMu[idx].Unlock()
		_ = newConn.CloseWithError(0, "duplicate quic session")
		return e.openQuicStreamOn(existing)
	}
	e.activeQuicShards[idx] = newConn
	e.quicShardMu[idx].Unlock()
	stream, err := e.openQuicStreamOn(newConn)
	if err != nil {
		e.dropQuicConn(newConn)
		return nil, err
	}
	return stream, nil
}

func (e *Engine) dialSingleCarrier() (net.Conn, error) {
	candidates := e.targetDialIPs()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no target server IP configured")
	}

	if e.isPacketTransport() {
		addr := net.JoinHostPort(candidates[0], strconv.Itoa(e.cfg.CarrierPort))
		kcpCfg := e.kcpSettings()
		switch e.cfg.Transport {
		case "xdi", "l3-xdi":
			return transport.DialXDICarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "pck", "l3-pck", "l3-sni":
			return transport.DialPCKCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-bip":
			return transport.DialBIPCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-ipip":
			return transport.DialIPIPCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-gre":
			return transport.DialGRECarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort)
		case "l3-dtls":
			return transport.DialDTLSCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "enet", "l3-enet":
			return transport.DialENetCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-quic-v1":
			return transport.DialQUICv1Carrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-rudp-fec":
			return transport.DialRUDPFECCarrier(e.ctx, addr, e.cfg.Password, e.cfg.CarrierPort, kcpCfg)
		case "l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp":
			return transport.DialUDPCarrierWithSettings(e.ctx, addr, e.cfg.Password, kcpCfg)
		case "spoof":
			spoofOpts := transport.SpoofOptions{
				SrcIP:       e.cfg.SpoofSrcIP,
				SrcPool:     e.cfg.SpoofSrcPool,
				PeerSrcIP:   e.cfg.SpoofPeerSrcIP,
				Profile:     e.cfg.SpoofProfile,
				Uplink:      e.cfg.SpoofUplink,
				Downlink:    e.cfg.SpoofDownlink,
				FakeTLS:     e.cfg.SpoofFakeTLS,
				TTLJitter:   e.cfg.SpoofTTLJitter,
				RandomDSCP:  e.cfg.SpoofRandomDSCP,
				ShufflePort: e.cfg.SpoofShufflePort,
				PortMin:     uint16(e.cfg.SpoofPortMin),
				PortMax:     uint16(e.cfg.SpoofPortMax),
				Padding:     e.cfg.SpoofPadding,
				PaddingMax:  uint8(e.cfg.SpoofPaddingMax),
				Interface:   e.cfg.SpoofInterface,
			}
			return transport.DialSpoofCarrier(e.ctx, addr, e.cfg.Password, spoofOpts, e.cfg.CarrierPort)
		default:
			return transport.DialUDPCarrierWithSettings(e.ctx, addr, e.cfg.Password, e.kcpSettings())
		}
	}

	return e.dialStreamTransport(e.cfg.Transport, e.cfg.CarrierPort, e.cfg.UseStripe && !e.isL3DirectTUNMode())
}

func (e *Engine) dialStreamTransport(tr string, port int, stripe bool) (net.Conn, error) {
	candidates := e.targetDialIPs()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no target server IP configured")
	}

	rawDial := func() (net.Conn, error) {
		dialTCP := func(ctx context.Context, idx int) (net.Conn, error) {
			ip := candidates[idx%len(candidates)]
			addr := net.JoinHostPort(ip, strconv.Itoa(port))
			return transport.DialTCPContextWithLocal(ctx, e.cfg.DialSourceIP, addr, 7*time.Second)
		}
		if e.cfg.UseFisher && e.cfg.FisherConnections > 1 {
			fisher := transport.NewFisherDialer(e.cfg.FisherConnections)
			return fisher.DialContext(e.ctx, dialTCP)
		}
		// Rotate across multi-target pools so a dead exit/entry does not pin all dials.
		idx := int(time.Now().UnixNano() % int64(len(candidates)))
		return dialTCP(e.ctx, idx)
	}

	dialBaseStream := func() (net.Conn, error) {
		switch tr {
		case "tls-reverse":
			return transport.DialTLSReverseCarrier(rawDial, e.cfg.SNI, e.cfg.Password)
		case "tcp", "tcpmux", "l3-tcp":
			return transport.DialTCPCarrier(rawDial, e.cfg.Password)
		case "stealth":
			return transport.DialStealthCarrier(rawDial, e.cfg.Password)
		case "scrap":
			return transport.DialScrapCarrier(rawDial, e.cfg.SNI, e.cfg.Password, e.cfg.Encryption)
		case "sudoku":
			return transport.DialSudokuCarrier(rawDial, e.cfg.Password, e.cfg.Encryption)
		case "rtmp":
			return transport.DialRTMPCarrier(rawDial, false, e.cfg.SNI, e.cfg.Password, e.cfg.Encryption)
		case "rtmps":
			return transport.DialRTMPCarrier(rawDial, true, e.cfg.SNI, e.cfg.Password, e.cfg.Encryption)
		case "ws-reverse", "wsmux":
			return transport.DialWSCarrier(rawDial, false, e.cfg.SNI, e.cfg.Password, e.cfg.WSPath)
		case "wss-reverse", "wssmux":
			return transport.DialWSCarrier(rawDial, true, e.cfg.SNI, e.cfg.Password, e.cfg.WSPath)
		default:
			return transport.DialRealityCarrier(rawDial, e.cfg.SNI, e.cfg.Password)
		}
	}

	if stripe {
		return transport.DialStripeCarrier(dialBaseStream, e.cfg.StripeConnections)
	}
	return dialBaseStream()
}

func (e *Engine) targetDialIPs() []string {
	if e.cfg.EdgeIP != "" && (e.cfg.Transport == "ws-reverse" || e.cfg.Transport == "wss-reverse" || e.cfg.Transport == "wsmux" || e.cfg.Transport == "wssmux") {
		return []string{e.cfg.EdgeIP}
	}
	if e.isDirect() {
		_, _, exitIP, exitIPs, _, _, _ := e.poolSnapshot()
		var ips []string
		if exitIP != "" {
			ips = append(ips, exitIP)
		}
		for _, ip := range exitIPs {
			ip = strings.TrimSpace(ip)
			if ip != "" && !containsString(ips, ip) {
				ips = append(ips, ip)
			}
		}
		return ips
	}
	return e.targetEntryIPs()
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (e *Engine) targetEntryIPs() []string {
	entryIP, entryIPs, _, _, floating, _, _ := e.poolSnapshot()
	var ips []string
	if entryIP != "" {
		ips = append(ips, entryIP)
	}
	for _, ip := range entryIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" && !containsString(ips, ip) {
			ips = append(ips, ip)
		}
	}
	for _, fip := range floating {
		trimmed := strings.TrimSpace(fip)
		if trimmed != "" && !containsString(ips, trimmed) {
			ips = append(ips, trimmed)
		}
	}
	return ips
}

// isAllowedCarrierPeer checks whether the connecting peer IP matches the authorized peer server.
// For Reverse mode (Entry listener), it ensures only the Kharej Exit node can authenticate into
// the reverse carrier pool; any other IP (active DPI scanner, probe) is deflected to the decoy origin.
func (e *Engine) isAllowedCarrierPeer(remoteAddr net.Addr) bool {
	if remoteAddr == nil {
		return false
	}
	return e.isHostAllowed(remoteHostFromAddr(remoteAddr))
}

func (e *Engine) serveExitStream(stream net.Conn) {
	defer e.wg.Done()

	now := time.Now()
	maxAge := 15*time.Minute + time.Duration(rand.IntN(600))*time.Second
	e.activeStreams.Store(stream, struct{}{})
	e.idleStreams.Store(stream, idleStreamEntry{createdAt: now, maxAge: maxAge})
	defer e.activeStreams.Delete(stream)
	defer e.idleStreams.Delete(stream)

	e.idleWaiters.Add(1)
	idleCount := e.Stats.PoolIdleConnections.Add(1)
	if idleCount == 1 {
		e.logger.WithFields(log.Fields{
			"carrierPort": e.cfg.CarrierPort,
			"sni":         e.cfg.SNI,
		}).Info("[Relay] Exit reverse carrier connected and warm connections ready in pool")
		if e.cfg.OnPoolActive != nil {
			go e.cfg.OnPoolActive(e.cfg.TunnelID)
		}
	}

	_ = stream.SetDeadline(time.Time{})
	proto, targetPort, clientIP, err := routing.ReadRoutingHeaderWithClientIP(stream)

	e.idleStreams.Delete(stream)
	e.idleWaiters.Add(-1)
	e.Stats.PoolIdleConnections.Add(-1)
	e.triggerReplenish()

	if err != nil {
		_ = stream.Close()
		return
	}

	switch proto {
	case routing.RouteProtoTCP:
		fwdRule := e.findForwarderRule(targetPort)
		targetIP := e.cfg.TargetIP
		if fwdRule != nil && strings.TrimSpace(fwdRule.TargetIP) != "" {
			targetIP = strings.TrimSpace(fwdRule.TargetIP)
		}
		routing.HandleExitTCPForwardWithClientIP(stream, targetIP, targetPort, e.Stats, clientIP, fwdRule)
	case routing.RouteProtoUDP:
		fwdRule := e.findForwarderRule(targetPort)
		targetIP := e.cfg.TargetIP
		if fwdRule != nil && strings.TrimSpace(fwdRule.TargetIP) != "" {
			targetIP = strings.TrimSpace(fwdRule.TargetIP)
		}
		routing.HandleExitUDPForwardWithClientIP(stream, targetIP, targetPort, e.Stats, false, clientIP, fwdRule)
	case routing.RouteProtoUDPGaming:
		fwdRule := e.findForwarderRule(targetPort)
		targetIP := e.cfg.TargetIP
		if fwdRule != nil && strings.TrimSpace(fwdRule.TargetIP) != "" {
			targetIP = strings.TrimSpace(fwdRule.TargetIP)
		}
		routing.HandleExitUDPForwardWithClientIP(stream, targetIP, targetPort, e.Stats, true, clientIP, fwdRule)
	case routing.RouteProtoTUN:
		e.runL3StreamDuplex(stream)
	case routing.RouteProtoProbe:
		var coordCb func(net.Conn)
		if e.cfg.OnBenchmarkCoord != nil {
			coordCb = func(s net.Conn) {
				e.cfg.OnBenchmarkCoord(e.cfg.TunnelID, s)
			}
		}
		telemetry.HandleExitProbeStreamWithCoord(stream, e.Stats, coordCb)
	default:
		_ = stream.Close()
	}
}

func (e *Engine) telemetryLoop() {
	defer e.wg.Done()

	fiveSecTicker := time.NewTicker(5 * time.Second)
	defer fiveSecTicker.Stop()

	poolSweepTicker := time.NewTicker(10 * time.Second)
	defer poolSweepTicker.Stop()

	latencyTicker := time.NewTicker(30 * time.Second)
	defer latencyTicker.Stop()

	initLatencyTimer := time.NewTimer(1500 * time.Millisecond)
	defer initLatencyTimer.Stop()

	probeInterval := time.Duration(e.cfg.ProbeIntervalMin) * time.Minute
	if probeInterval < time.Minute {
		probeInterval = 30 * time.Minute
	}
	probeTicker := time.NewTicker(probeInterval)
	defer probeTicker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-fiveSecTicker.C:
			e.Stats.UpdateRollingThroughput()
		case <-poolSweepTicker.C:
			if e.cfg.Role == "entry" || e.isDirect() {
				e.sweepEntryIdlePool()
			}
		case <-initLatencyTimer.C:
			if e.cfg.Role == "entry" && e.Stats.PoolIdleConnections.Load() > 0 && e.Stats.LatencyMs.Load() == 0 {
				_, _ = telemetry.MeasureLatency(e.ClaimReverseStream, e.Stats)
			}
		case <-latencyTicker.C:
			if e.cfg.Role == "entry" && e.Stats.PoolIdleConnections.Load() > 0 {
				_, _ = telemetry.MeasureLatency(e.ClaimReverseStream, e.Stats)
			}
			if fec, ok := e.l3RawConn.(*transport.FECPacketConn); ok {
				data, parity, rec := fec.Stats()
				if data > 0 || parity > 0 {
					e.logger.WithFields(log.Fields{
						"dataShards":   data,
						"parityShards": parity,
						"recovered":    rec,
						"transport":    e.cfg.Transport,
					}).Warn("[Relay] UDPspeeder Reed-Solomon FEC active on carrier")
				}
			}
		case <-probeTicker.C:
			if e.cfg.Role == "entry" && e.cfg.EnableProbe && e.Stats.PoolIdleConnections.Load() > 0 {
				if sample, err := telemetry.RunBandwidthProbe(e.ClaimReverseStream, e.Stats, 2*time.Second); err == nil && e.cfg.OnProbeSample != nil {
					e.cfg.OnProbeSample(e.cfg.TunnelID, sample)
				}
			}
		}
	}
}
