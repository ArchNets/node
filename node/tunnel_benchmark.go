package node

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/core/relay"
	"github.com/archnets/node/core/relay/protocol"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

type inTunnelCoordInit struct {
	ScanCommand *panel.ScanCommand `json:"scan_command"`
	BasePort    int                `json:"base_port"`
	SinglePort  bool               `json:"single_port"`
}

const (
	SandboxCarrierPort = 58443
	BenchmarkSlotDur   = 4 * time.Second
)

func acquireBenchmarkPortGuard(basePort int, customPort int) {
	if os.Geteuid() != 0 {
		return
	}
	// Whitelist the benchmark coordinator (basePort) and all candidate sandbox ports (basePort..basePort+120)
	if basePort > 0 && basePort <= 65400 {
		pRange := fmt.Sprintf("%d:%d", basePort, basePort+120)
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "tcp", "--dport", pRange, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "udp", "--dport", pRange, "-j", "ACCEPT").Run()
	}
	if customPort > 0 && customPort <= 65535 && (customPort < basePort || customPort > basePort+120) {
		p := strconv.Itoa(customPort)
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "tcp", "--dport", p, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "udp", "--dport", p, "-j", "ACCEPT").Run()
	}
	// Whitelist raw IP protocols (BIP 58, GRE 47, IPIP 4) and benchmark TUN interfaces (antbs*) so UFW never drops them
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "58", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "47", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-p", "4", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "INPUT", "1", "-i", "ant+", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "FORWARD", "1", "-i", "ant+", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-I", "FORWARD", "1", "-o", "ant+", "-j", "ACCEPT").Run()
}

func releaseBenchmarkPortGuard(basePort int, customPort int) {
	if os.Geteuid() != 0 {
		return
	}
	if basePort > 0 && basePort <= 65400 {
		pRange := fmt.Sprintf("%d:%d", basePort, basePort+120)
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "tcp", "--dport", pRange, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "udp", "--dport", pRange, "-j", "ACCEPT").Run()
	}
	if customPort > 0 && customPort <= 65535 && (customPort < basePort || customPort > basePort+120) {
		p := strconv.Itoa(customPort)
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "tcp", "--dport", p, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "udp", "--dport", p, "-j", "ACCEPT").Run()
	}
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "58", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "47", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-p", "4", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "INPUT", "-i", "ant+", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "FORWARD", "-i", "ant+", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-w", "2", "-t", "filter", "-D", "FORWARD", "-o", "ant+", "-j", "ACCEPT").Run()
}

var (
	activeScansMu sync.Mutex
	activeScans   = make(map[int]*scanContext)

	exitSandboxMu sync.Mutex
	exitSandboxes = make(map[int]*exitSandboxState)
)

type scanContext struct {
	cancel context.CancelFunc
	signal string
	mu     sync.Mutex
}

func (s *scanContext) setSignal(sig string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signal = sig
}

func (s *scanContext) getSignal() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signal
}

type exitSandboxState struct {
	cancel  context.CancelFunc
	engines []*relay.Engine
	mu      sync.Mutex
}

// BenchmarkCandidate represents a single SNI or Transport/Method variation to benchmark.
type BenchmarkCandidate struct {
	Index         int
	Direction     string // "reverse" or "direct"
	SNI           string
	OriginIP      string
	Transport     string
	MethodLabel   string
	UseHalfDuplex bool
	UseFisher     bool
}

var (
	reverseBenchmarkTransports = []string{
		"stealth", "scrap", "sudoku", "rtmp", "rtmps", "enet", "tcpmux", "tcp", "ws-reverse", "wsmux",
		"wss-reverse", "wssmux", "quic-reverse", "kcp",
		"pck", "xdi", "tls-reverse", "reverse-reality",
		"l3-tcp", "l3-udp", "l3-quic", "l3-pck", "l3-xdi", "l3-enet",
		"l3-bip", "l3-ipip", "l3-gre", "l3-fou-gre", "l3-6to4", "l3-6to4-gre", "l3-dtls", "l3-quic-v1", "l3-rudp-fec", "l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp", "spoof",
	}
	directBenchmarkTransports = []string{
		"stealth", "scrap", "sudoku", "rtmp", "rtmps", "enet", "tcpmux", "wssmux", "quic-reverse", "kcp",
		"l3-tcp", "l3-udp", "l3-quic", "l3-pck", "l3-xdi", "l3-enet",
		"l3-bip", "l3-ipip", "l3-gre", "l3-fou-gre", "l3-6to4", "l3-6to4-gre", "l3-dtls", "l3-quic-v1", "l3-rudp-fec", "l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp", "spoof",
	}
	// UDP-only benchmark transports (never include ICMP xdi / raw-IP spoof candidates).
	udpBenchmarkTransports = []string{
		"l3-udp", "l3-rudp-fec", "l3-dtls", "l3-quic-v1", "l3-enet", "l3-quic", "l3-pck",
		"l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp",
		"kcp", "pck", "enet", "quic-reverse", "l3-tcp",
	}
	// Strict UDP carriers for the UDP-only / UDP-direct / gaming profiles.
	udpOnlyBenchmarkTransports = []string{
		"l3-quic", "l3-quic-v1", "l3-udp", "l3-dtls", "l3-enet", "l3-rudp-fec",
		"l3-dnscrypt", "l3-wg-stealth", "l3-ntp", "l3-openvpn-dco", "l3-srtp",
		"kcp", "enet", "quic-reverse",
	}
	gamingBenchmarkTransports = []string{
		"l3-quic", "l3-quic-v1", "l3-udp", "l3-dtls", "l3-enet", "l3-rudp-fec",
		"kcp", "pck", "enet", "quic-reverse",
	}
	recommendedReverseTransports = []string{
		"l3-tcp", "l3-quic", "l3-udp", "l3-quic-v1", "l3-enet", "l3-dtls", "l3-rudp-fec",
		"kcp", "pck", "l3-pck", "quic-reverse",
	}
	recommendedDirectTransports = []string{
		"l3-tcp", "l3-quic", "l3-udp", "l3-quic-v1", "l3-enet", "l3-dtls", "l3-rudp-fec",
	}
	allRouteBenchmarkTransports = []struct {
		direction string
		transport string
	}{
		{"reverse", "stealth"},
		{"reverse", "scrap"},
		{"reverse", "sudoku"},
		{"reverse", "rtmp"},
		{"reverse", "rtmps"},
		{"reverse", "enet"},
		{"reverse", "tcpmux"},
		{"reverse", "tcp"},
		{"reverse", "ws-reverse"},
		{"reverse", "wsmux"},
		{"reverse", "wss-reverse"},
		{"reverse", "wssmux"},
		{"reverse", "quic-reverse"},
		{"reverse", "kcp"},
		{"reverse", "pck"},
		{"reverse", "xdi"},
		{"reverse", "tls-reverse"},
		{"reverse", "reverse-reality"},
		// Layer-3 TUN Transports (Reverse: Kharej Dials Iran)
		{"reverse", "l3-tcp"},
		{"reverse", "l3-udp"},
		{"reverse", "l3-quic"},
		{"reverse", "l3-pck"},
		{"reverse", "l3-xdi"},
		{"reverse", "l3-bip"},
		{"reverse", "l3-ipip"},
		{"reverse", "l3-gre"},
		{"reverse", "l3-fou-gre"},
		{"reverse", "l3-6to4"},
		{"reverse", "l3-6to4-gre"},
		{"reverse", "l3-dtls"},
		{"reverse", "l3-enet"},
		{"reverse", "l3-quic-v1"},
		{"reverse", "l3-rudp-fec"},
		{"reverse", "l3-dnscrypt"},
		{"reverse", "l3-wg-stealth"},
		{"reverse", "l3-ntp"},
		{"reverse", "l3-openvpn-dco"},
		{"reverse", "l3-srtp"},
		{"reverse", "spoof"},
		// Direct overlay transports (Iran Dials Kharej)
		{"direct", "stealth"},
		{"direct", "kcp"},
		{"direct", "l3-tcp"},
		{"direct", "l3-fou-gre"},
		{"direct", "l3-6to4"},
		{"direct", "l3-6to4-gre"},
		{"direct", "l3-dtls"},
		{"direct", "l3-enet"},
		{"direct", "l3-quic-v1"},
		{"direct", "l3-rudp-fec"},
		{"direct", "l3-dnscrypt"},
		{"direct", "l3-wg-stealth"},
		{"direct", "l3-ntp"},
		{"direct", "l3-openvpn-dco"},
		{"direct", "l3-srtp"},
	}
)

func buildTransportCandidate(idx int, direction, tr, baseSNI string) BenchmarkCandidate {
	spec := transport.GetTransportSpec(tr)
	prefix := "Reverse • "
	if direction == "direct" {
		prefix = "Direct • "
	}
	label := spec.Label
	if spec.IsL3 && !strings.HasPrefix(label, "L3") {
		label = "L3 TUN • " + label
	}
	sni := ""
	if spec.NeedsSNI {
		sni = baseSNI
	} else if tr == "tls-reverse" || tr == "wss-reverse" || tr == "wssmux" || tr == "rtmps" || tr == "quic-reverse" || tr == "quic" || tr == "l3-quic" {
		sni = transport.CleanCustomTLSSNI(baseSNI)
	}
	return BenchmarkCandidate{
		Index:         idx,
		Direction:     direction,
		SNI:           sni,
		OriginIP:      "",
		Transport:     tr,
		MethodLabel:   prefix + label,
		UseHalfDuplex: spec.DefaultHalfDuplex,
		UseFisher:     spec.DefaultFisher,
	}
}

// BuildBenchmarkCandidates constructs the ordered list of benchmark profiles for a ScanCommand.
func BuildBenchmarkCandidates(cmd *panel.ScanCommand, baseCfg *panel.RelayTunnelConfig) []BenchmarkCandidate {
	mode := "methods"
	if cmd != nil && cmd.ScanMode != "" {
		mode = strings.ToLower(strings.TrimSpace(cmd.ScanMode))
	}

	baseSNI := ""
	if baseCfg != nil && baseCfg.SNI != "" {
		baseSNI = baseCfg.SNI
	}
	if baseSNI == "" {
		if presets := telemetry.GetActiveSNIPresets(); len(presets) > 0 {
			baseSNI = presets[0].SNI
		} else {
			baseSNI = "divar.ir"
		}
	}

	var candidates []BenchmarkCandidate
	switch mode {
	case "current", "configured":
		tr := "reverse-reality"
		direction := "reverse"
		hd := true
		fisher := true
		sni := baseSNI
		if baseCfg != nil {
			if baseCfg.Transport != "" {
				tr = baseCfg.Transport
			}
			if baseCfg.Direction != "" {
				direction = baseCfg.Direction
			}
			hd = baseCfg.UseHalfDuplex
			fisher = baseCfg.UseFisher
			if baseCfg.SNI != "" {
				sni = baseCfg.SNI
			}
		}
		spec := transport.GetTransportSpec(tr)
		if spec.NeedsSNI {
			// Reality / L3-SNI
		} else if tr == "tls-reverse" || tr == "wss-reverse" || tr == "wssmux" || tr == "rtmps" || tr == "quic-reverse" || tr == "quic" || tr == "l3-quic" {
			sni = transport.CleanCustomTLSSNI(sni)
		} else {
			sni = ""
		}
		prefix := "Reverse • "
		if spec.IsL3 {
			prefix = ""
		} else if direction == "direct" {
			prefix = "Direct • "
		}
		candidates = append(candidates, BenchmarkCandidate{
			Index:         1,
			Direction:     direction,
			SNI:           sni,
			OriginIP:      "",
			Transport:     tr,
			MethodLabel:   prefix + spec.Label + " (Active Config)",
			UseHalfDuplex: hd,
			UseFisher:     fisher,
		})

	case "methods", "all":
		for i, v := range allRouteBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, v.direction, v.transport, baseSNI))
		}

	case "reverse":
		for i, tr := range reverseBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, "reverse", tr, baseSNI))
		}

	case "direct":
		for i, tr := range directBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, "direct", tr, baseSNI))
		}

	case "udp":
		for i, tr := range udpBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, "reverse", tr, baseSNI))
		}

	case "udp_only", "udp-reverse", "reverse_udp":
		for i, tr := range udpOnlyBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, "reverse", tr, baseSNI))
		}

	case "udp_direct", "direct_udp":
		for i, tr := range udpOnlyBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(i+1, "direct", tr, baseSNI))
		}

	case "gaming", "gaming_udp", "low_latency":
		idx := 1
		for _, tr := range gamingBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(idx, "reverse", tr, baseSNI))
			idx++
		}
		for _, tr := range gamingBenchmarkTransports {
			candidates = append(candidates, buildTransportCandidate(idx, "direct", tr, baseSNI))
			idx++
		}

	case "recommended", "iran", "recommended_iran":
		idx := 1
		for _, tr := range recommendedReverseTransports {
			candidates = append(candidates, buildTransportCandidate(idx, "reverse", tr, baseSNI))
			idx++
		}
		for _, tr := range recommendedDirectTransports {
			candidates = append(candidates, buildTransportCandidate(idx, "direct", tr, baseSNI))
			idx++
		}

	case "matrix":
		var snis []telemetry.SNIPreset
		if cmd != nil && len(cmd.CustomSNIs) > 0 {
			for _, custom := range cmd.CustomSNIs {
				clean := strings.TrimSpace(custom)
				if clean != "" {
					orig, _ := telemetry.ResolveOriginIP(clean, "")
					snis = append(snis, telemetry.SNIPreset{
						SNI:      clean,
						Label:    clean,
						OriginIP: orig,
						Category: "custom",
					})
				}
			}
		}
		if len(snis) == 0 {
			snis = telemetry.GetActiveSNIPresets()
		}
		if len(snis) > 4 {
			snis = snis[:4]
		}

		idx := 1
		// 1. Stealth (SNI-independent)
		candidates = append(candidates, BenchmarkCandidate{
			Index:         idx,
			SNI:           "",
			OriginIP:      "",
			Transport:     "stealth",
			MethodLabel:   "Stealth (Noise NNpsk0 + Random Padding)",
			UseHalfDuplex: true,
			UseFisher:     false,
		})
		idx++

		// 2. Test QUIC, WSS, WS, and Reverse Reality across the top domains
		for _, preset := range snis {
			for _, m := range []struct {
				transport string
				label     string
				hd        bool
				fisher    bool
			}{
				{"quic-reverse", "QUIC Reverse (UDP)", false, false},
				{"wss-reverse", "WSS Reverse (TLS 1.3 + Decoy)", true, false},
				{"ws-reverse", "WebSocket Reverse (Decoy)", true, false},
				{"reverse-reality", "Reverse Reality (Anti-DPI TLS 1.3)", true, true},
			} {
				candSNI := ""
				if m.transport == "reverse-reality" {
					candSNI = preset.SNI
				} else {
					candSNI = transport.CleanCustomTLSSNI(preset.SNI)
				}
				candidates = append(candidates, BenchmarkCandidate{
					Index:         idx,
					SNI:           candSNI,
					OriginIP:      preset.OriginIP,
					Transport:     m.transport,
					MethodLabel:   m.label,
					UseHalfDuplex: m.hd,
					UseFisher:     m.fisher,
				})
				idx++
			}
		}

	default:
		var snis []telemetry.SNIPreset
		if cmd != nil && len(cmd.CustomSNIs) > 0 {
			for _, custom := range cmd.CustomSNIs {
				clean := strings.TrimSpace(custom)
				if clean != "" {
					orig, _ := telemetry.ResolveOriginIP(clean, "")
					snis = append(snis, telemetry.SNIPreset{
						SNI:      clean,
						Label:    clean,
						OriginIP: orig,
						Category: "custom",
					})
				}
			}
		}
		if len(snis) == 0 {
			snis = telemetry.GetActiveSNIPresets()
		}

		for i, preset := range snis {
			candidates = append(candidates, BenchmarkCandidate{
				Index:         i + 1,
				SNI:           preset.SNI,
				OriginIP:      preset.OriginIP,
				Transport:     "reverse-reality",
				MethodLabel:   "Reverse Reality + HalfDuplex + Fisher",
				UseHalfDuplex: true,
				UseFisher:     true,
			})
		}
	}

	return candidates
}

// ComputeBenchmarkScore computes a composite performance score from throughput, RTT, and packet loss.
// applySandboxRelayOverrides copies tunnel-wide carrier tuning (FEC shards, L3/KCP MTU, preset,
// TCP no-delay) into benchmark sandbox engines so transport comparisons match production settings.
func applySandboxRelayOverrides(cfg *relay.Config, rc *panel.RelayTunnelConfig) {
	if cfg == nil || rc == nil {
		return
	}
	cfg.KCPDataShards = rc.KCPDataShards
	cfg.KCPParityShards = rc.KCPParityShards
	if rc.KCPMTU > 0 {
		cfg.KCPMTU = rc.KCPMTU
	}
	cfg.KCPProfile = rc.KCPProfile
	cfg.KCPDatagram = rc.KCPDatagram
	cfg.KCPFECDisabled = rc.KCPFECDisabled
	if rc.KCPIntervalMs > 0 {
		cfg.KCPIntervalMs = rc.KCPIntervalMs
	}
	if rc.KCPResend > 0 {
		cfg.KCPResend = rc.KCPResend
	}
	if rc.KCPNoDelay != 0 {
		cfg.KCPNoDelay = rc.KCPNoDelay
	}
	if rc.KCPNoCongestion != 0 {
		cfg.KCPNoCongestion = rc.KCPNoCongestion
	}
	if rc.KCPSndWnd > 0 {
		cfg.KCPSndWnd = rc.KCPSndWnd
	}
	if rc.KCPRcvWnd > 0 {
		cfg.KCPRcvWnd = rc.KCPRcvWnd
	}
	if rc.L3MTU > 0 {
		cfg.L3MTU = rc.L3MTU
	}
	if rc.Preset != "" {
		cfg.Preset = rc.Preset
	}
	if rc.TCPNoDelay != nil {
		cfg.TCPNoDelay = rc.TCPNoDelay
	}
}

func ComputeBenchmarkScore(uploadBps, downloadBps int64, latencyMs, packetLoss int) float64 {
	upMbps := float64(uploadBps) * 8.0 / 1_000_000.0
	downMbps := float64(downloadBps) * 8.0 / 1_000_000.0
	raw := (downMbps * 0.60) + (upMbps * 0.40) - (float64(latencyMs) * 0.12) - (float64(packetLoss) * 2.5)
	if raw < 0.1 {
		raw = 0.1
	}
	return math.Round(raw*100) / 100
}

func (c *TunnelController) isScanRunning(tunnelId int) bool {
	activeScansMu.Lock()
	_, entryRunning := activeScans[tunnelId]
	activeScansMu.Unlock()

	exitSandboxMu.Lock()
	_, exitRunning := exitSandboxes[tunnelId]
	exitSandboxMu.Unlock()

	return entryRunning || exitRunning
}

var (
	lastExecutedProbeTimes   = make(map[int]int64)
	lastExecutedProbeTimesMu sync.Mutex
)

func (c *TunnelController) handleScanCommand(t panel.TunnelInfo) {
	cmd := t.ScanCommand
	if cmd == nil {
		return
	}

	if cmd.ProbeNow {
		if t.Role != "entry" {
			return
		}
		lastExecutedProbeTimesMu.Lock()
		if cmd.StartTime > 0 && cmd.StartTime <= lastExecutedProbeTimes[t.Id] {
			lastExecutedProbeTimesMu.Unlock()
			return
		}
		if cmd.StartTime > 0 {
			lastExecutedProbeTimes[t.Id] = cmd.StartTime
		} else {
			lastExecutedProbeTimes[t.Id] = time.Now().Unix()
		}
		lastExecutedProbeTimesMu.Unlock()

		go c.runImmediateBandwidthProbe(t)
		return
	}

	activeScansMu.Lock()
	sCtx, exists := activeScans[t.Id]
	activeScansMu.Unlock()

	if exists {
		if cmd.Signal == "cancel" || cmd.Signal == "pause" {
			if sCtx.getSignal() == "" {
				c.logger.WithField("tunnel_id", t.Id).Infof("Received %s signal for active benchmark sweep", cmd.Signal)
				sCtx.setSignal(cmd.Signal)
				sCtx.cancel()
			}
		}
		return
	}

	if cmd.Signal != "" {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	newSCtx := &scanContext{
		cancel: cancel,
	}

	activeScansMu.Lock()
	if _, exists := activeScans[t.Id]; exists {
		activeScansMu.Unlock()
		cancel()
		return
	}
	activeScans[t.Id] = newSCtx
	activeScansMu.Unlock()

	scanMode := cmd.ScanMode
	if scanMode == "" {
		scanMode = "hospital"
	}

	c.logger.WithFields(log.Fields{
		"tunnel_id": t.Id,
		"scan_mode": scanMode,
	}).Info("Starting Native Go Tunnel SNI & Method Benchmark Sweep")

	_ = c.apiClient.ReportScanResults(&panel.ScanResultsRequest{
		TunnelId: t.Id,
		Status:   "running",
		ScanMode: scanMode,
		Progress: 0,
		Results:  []panel.ScanResultItem{},
	})

	go c.runTunnelBenchmarkSweep(ctx, t, newSCtx)
}

var (
	lastImmediateProbeMu    sync.Mutex
	lastImmediateProbeTimes = make(map[int]time.Time)
)

func (c *TunnelController) runImmediateBandwidthProbe(t panel.TunnelInfo) {
	lastImmediateProbeMu.Lock()
	if last, ok := lastImmediateProbeTimes[t.Id]; ok && time.Since(last) < 30*time.Second {
		lastImmediateProbeMu.Unlock()
		return
	}
	lastImmediateProbeTimes[t.Id] = time.Now()
	lastImmediateProbeMu.Unlock()

	if c.relayDriver == nil {
		return
	}
	engine := c.relayDriver.GetEngine(t.Id)
	if engine == nil {
		return
	}

	sample, err := telemetry.RunBandwidthProbe(engine.ClaimReverseStream, engine.Stats, 2*time.Second)
	if err != nil || sample == nil {
		c.logger.WithFields(log.Fields{"tunnel_id": t.Id, "err": err}).Warn("Immediate bandwidth probe failed")
		return
	}

	c.relayDriver.QueueProbeSample(t.Id, sample)
	_ = c.statusReport()
}

func (c *TunnelController) runTunnelBenchmarkSweep(ctx context.Context, t panel.TunnelInfo, sCtx *scanContext) {
	transport.AcquireBenchmarkRawGuards()
	defer transport.ReleaseBenchmarkRawGuards()
	defer func() {
		activeScansMu.Lock()
		delete(activeScans, t.Id)
		activeScansMu.Unlock()
	}()

	cmd := t.ScanCommand
	scanMode := "hospital"
	if cmd != nil && cmd.ScanMode != "" {
		scanMode = cmd.ScanMode
	}

	candidates := BuildBenchmarkCandidates(cmd, t.RelayConfig)
	total := len(candidates)
	if total == 0 {
		c.reportScanError(t.Id, "no benchmark candidates configured")
		return
	}

	sandboxPort := SandboxCarrierPort
	customTestPort := 0
	if cmd != nil && cmd.TcpTestPort > 1024 && cmd.TcpTestPort != 49999 {
		sandboxPort = cmd.TcpTestPort
		customTestPort = cmd.TcpTestPort
	}
	livePort := 0
	if t.RelayConfig != nil {
		livePort = t.RelayConfig.CarrierPort
		if livePort <= 0 {
			livePort = 443
		}
	}
	// Never collide with the active tunnel's own carrier port on SharedCarrier (Tier 1 Exit-IP routing would steal sandbox connections).
	if customTestPort > 0 && sandboxPort == livePort {
		sandboxPort++
	}

	acquireBenchmarkPortGuard(sandboxPort, customTestPort)
	defer releaseBenchmarkPortGuard(sandboxPort, customTestPort)

	password := "archnet-default-secret"
	if t.RelayConfig != nil && t.RelayConfig.Password != "" {
		password = t.RelayConfig.Password
	}

	results := make([]panel.ScanResultItem, 0, total)
	exitCheckedIn := false
	inTunnelCoord := false

	var coordConn net.Conn
	var coordReader *bufio.Reader

	targetExitIP := ""
	if cmd != nil {
		targetExitIP = strings.TrimSpace(cmd.TargetExitIP)
	}

	// 1. WaterWall-style In-Tunnel Lockstep Coordinator ("COORD000" over RouteProtoProbe 0xFF):
	// Multiplexes benchmark orchestration directly through the live tunnel (zero extra coordinator port needed).
	// When targeting a specific exit-pool member we must use the external coordinator + target IP
	// instead, because a pooled live stream could land on any exit member.
	if targetExitIP == "" && c.relayDriver != nil {
		if liveEng := c.relayDriver.GetEngine(t.Id); liveEng != nil && liveEng.IsAlive() {
			if s, err := liveEng.ClaimReverseStream(2500 * time.Millisecond); err == nil {
				initPayload, _ := json.Marshal(inTunnelCoordInit{
					ScanCommand: cmd,
					BasePort:    sandboxPort,
					SinglePort:  customTestPort > 0,
				})
				_ = s.SetDeadline(time.Now().Add(4 * time.Second))
				if pErr := protocol.WriteRoutingHeader(s, protocol.RouteProtoProbe, 0); pErr == nil {
					if _, wErr := fmt.Fprintf(s, "COORD000%s\n", initPayload); wErr == nil {
						r := bufio.NewReader(s)
						if ack, rErr := r.ReadString('\n'); rErr == nil && strings.TrimSpace(ack) == "COORD_OK" {
							_ = s.SetDeadline(time.Time{})
							coordConn = s
							coordReader = r
							exitCheckedIn = true
							inTunnelCoord = true
							c.logger.WithField("tunnel_id", t.Id).Info("[Benchmark] Exit node connected via WaterWall-style in-tunnel coordinator (zero extra port)")
						}
					}
				}
				if !inTunnelCoord {
					_ = s.Close()
				}
			}
		}
	}

	// 2. Fallback: External TCP 1-by-1 Lockstep Benchmark Coordinator on sandboxPort (e.g. 58443 or customTestPort)
	if !exitCheckedIn {
		coordAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(sandboxPort))
		coordLn, coordErr := transport.ListenTCP(ctx, coordAddr)
		coordReadyCh := make(chan net.Conn, 1)
		if coordErr == nil {
			defer coordLn.Close()
			go func() {
				for {
					raw, aErr := coordLn.Accept()
					if aErr != nil {
						return
					}
					action, inspected, iErr := transport.InspectTCPTraffic(raw, password, false)
					if iErr != nil || action != transport.ActionReverseCarrier {
						_ = raw.Close()
						continue
					}
					select {
					case coordReadyCh <- inspected:
						return
					default:
						_ = inspected.Close()
					}
				}
			}()

			c.logger.WithField("coordPort", sandboxPort).Info("[Benchmark] Waiting for Exit node to connect to 1-by-1 lockstep coordinator...")
			select {
			case <-ctx.Done():
				c.handleBenchmarkInterruption(t.Id, sCtx.getSignal(), scanMode, results, 0)
				return
			case conn := <-coordReadyCh:
				coordConn = conn
				coordReader = bufio.NewReader(coordConn)
				exitCheckedIn = true
				c.logger.WithField("remote", conn.RemoteAddr().String()).Info("[Benchmark] Exit node connected to 1-by-1 lockstep coordinator")
			case <-time.After(10 * time.Second):
				c.logger.Warn("[Benchmark] Exit coordinator did not connect within 10s; proceeding with candidate evaluation")
			}
		}
	}
	defer func() {
		if coordConn != nil {
			_ = coordConn.SetWriteDeadline(time.Now().Add(1 * time.Second))
			_, _ = fmt.Fprintf(coordConn, "STOP\n")
			_ = coordConn.Close()
		}
	}()

	requestExitCandidate := func(candIdx int) bool {
		if coordConn == nil || coordReader == nil {
			return false
		}
		_ = coordConn.SetDeadline(time.Now().Add(8 * time.Second))
		if _, wErr := fmt.Fprintf(coordConn, "START %d\n", candIdx); wErr != nil {
			_ = coordConn.Close()
			coordConn = nil
			return false
		}
		line, rErr := coordReader.ReadString('\n')
		_ = coordConn.SetDeadline(time.Time{})
		if rErr != nil {
			_ = coordConn.Close()
			coordConn = nil
			return false
		}
		return strings.HasPrefix(strings.TrimSpace(line), fmt.Sprintf("READY %d", candIdx))
	}

	for idx, cand := range candidates {
		select {
		case <-ctx.Done():
			c.handleBenchmarkInterruption(t.Id, sCtx.getSignal(), scanMode, results, cand.Index-1)
			return
		default:
		}

		if cmd != nil && cmd.ResumeFrom > 0 && cand.Index <= cmd.ResumeFrom {
			continue
		}

		waitTimeout := 14 * time.Second
		if !exitCheckedIn {
			waitTimeout = 35 * time.Second
		} else {
			spec := transport.GetTransportSpec(cand.Transport)
			if spec.IsPacket || spec.IsQuic || spec.NeedsTLSServerCfg || spec.IsL3 {
				waitTimeout = 16 * time.Second
			}
		}

		candPort := sandboxPort + cand.Index
		if customTestPort > 0 {
			if inTunnelCoord {
				candPort = sandboxPort // In-tunnel coordinator doesn't occupy sandboxPort
			} else {
				candPort = sandboxPort + 1
			}
		}
		item := c.evaluateCandidate(ctx, t, cand, candPort, password, waitTimeout, requestExitCandidate)
		if item != nil {
			exitCheckedIn = true
			results = append(results, *item)
			sort.SliceStable(results, func(i, j int) bool {
				return results[i].Score > results[j].Score
			})
		}

		progress := int(float64(idx+1) / float64(total) * 100)
		_ = c.apiClient.ReportScanResults(&panel.ScanResultsRequest{
			TunnelId:   t.Id,
			Status:     "running",
			ScanMode:   scanMode,
			Progress:   progress,
			Results:    results,
			LastTested: cand.Index,
			Phase:      scanMode,
		})
	}

	if len(results) == 0 {
		c.reportScanError(t.Id, "Benchmark sweep produced 0 valid results (Exit server disconnected during test)")
		return
	}

	_ = c.apiClient.ReportScanResults(&panel.ScanResultsRequest{
		TunnelId:   t.Id,
		Status:     "completed",
		ScanMode:   scanMode,
		Progress:   100,
		Results:    results,
		LastTested: total,
		Phase:      scanMode,
	})

	c.logger.WithFields(log.Fields{
		"tunnel_id": t.Id,
		"scan_mode": scanMode,
		"results":   len(results),
	}).Info("Native Go Tunnel Benchmark Sweep completed")
}

func (c *TunnelController) evaluateCandidate(
	ctx context.Context,
	t panel.TunnelInfo,
	cand BenchmarkCandidate,
	candPort int,
	password string,
	waitTimeout time.Duration,
	requestExitCandidate func(candIdx int) bool,
) *panel.ScanResultItem {
	c.logger.WithFields(log.Fields{
		"tunnel_id": t.Id,
		"idx":       cand.Index,
		"method":    cand.MethodLabel,
		"transport": cand.Transport,
		"direction": cand.Direction,
		"sni":       cand.SNI,
		"port":      candPort,
	}).Info("[Benchmark] >>> Starting candidate benchmark")

	spec := transport.GetTransportSpec(cand.Transport)

	originRTT := measureOriginTCPHandshake(cand.OriginIP, 443, 1200*time.Millisecond)

	direction := cand.Direction
	if direction == "" {
		direction = "reverse"
		if t.RelayConfig != nil && t.RelayConfig.Direction != "" {
			direction = t.RelayConfig.Direction
		}
	}
	exitIP := t.ExitServerIP
	if exitIP == "" {
		exitIP = t.RemoteIP
	}
	targetExitIP := ""
	if t.ScanCommand != nil {
		targetExitIP = strings.TrimSpace(t.ScanCommand.TargetExitIP)
	}
	if targetExitIP != "" {
		exitIP = targetExitIP
	}
	if t.RelayConfig != nil && t.RelayConfig.ExitOverrideIP != "" && targetExitIP == "" {
		exitIP = t.RelayConfig.ExitOverrideIP
	}

	certMode := ""
	if spec.NeedsTLSServerCfg || spec.IsQuic {
		certMode = "self"
	}

	var spoofSrcIP, spoofPeerSrcIP, spoofInterface, spoofProfile string
	if cand.Transport == "spoof" {
		spoofProfile = "bip"
		if t.RelayConfig != nil && t.RelayConfig.SpoofSrcIP != "" {
			spoofSrcIP = t.RelayConfig.SpoofSrcIP
			spoofPeerSrcIP = t.RelayConfig.SpoofPeerSrcIP
			spoofInterface = t.RelayConfig.SpoofInterface
			if t.RelayConfig.SpoofProfile != "" {
				spoofProfile = t.RelayConfig.SpoofProfile
			}
		} else {
			// Benchmark testing true forged-source IP capability between Entry and Exit
			spoofSrcIP = "185.143.234.201"
			spoofPeerSrcIP = "82.115.26.174"
		}
	}

	// ─── Fast-path for Active Config / Current scan mode ───────────────────
	// If benchmarking the currently running tunnel configuration, probe the
	// live, already-warm relay engine directly. This gives instant, authentic
	// speed test results without creating conflicting sandbox listeners on high ports
	// (critical for raw IP / ICMP transports where raw sockets intercept host packets).
	var sample *telemetry.BandwidthSample
	var sandboxEngine *relay.Engine
	var sandboxCfg relay.Config
	isCurrentOrActive := targetExitIP == "" && (strings.Contains(cand.MethodLabel, "(Active Config)") ||
		(t.RelayConfig != nil && cand.Transport == t.RelayConfig.Transport && (cand.Direction == "" || cand.Direction == t.RelayConfig.Direction)))

	if isCurrentOrActive && c.relayDriver != nil {
		if liveEng := c.relayDriver.GetEngine(t.Id); liveEng != nil && liveEng.IsAlive() {
			c.logger.WithFields(log.Fields{
				"tunnel_id": t.Id,
				"transport": cand.Transport,
			}).Info("[Benchmark] Probing live active relay engine directly")

			sample, _ = telemetry.RunBandwidthProbe(liveEng.ClaimReverseStream, liveEng.Stats, 2500*time.Millisecond)
			if sample != nil {
				goto computeResult
			}
		}
	}

	sandboxCfg = relay.Config{
		TunnelID:           t.Id*1000 + cand.Index,
		Role:               "entry",
		Direction:          direction,
		Transport:          cand.Transport,
		CarrierPort:        candPort,
		ListenIP:           "0.0.0.0",
		ExitServerIP:       exitIP,
		SNI:                cand.SNI,
		OriginIP:           cand.OriginIP,
		Password:           password,
		UseHalfDuplex:      cand.UseHalfDuplex,
		UseFisher:          false,
		FisherConnections:  1,
		MinHeldConnections: 6,
		CertMode:           certMode,
		SpoofSrcIP:         spoofSrcIP,
		SpoofPeerSrcIP:     spoofPeerSrcIP,
		SpoofInterface:     spoofInterface,
		SpoofProfile:       spoofProfile,
		Logger:             c.logger,
	}
	applySandboxRelayOverrides(&sandboxCfg, t.RelayConfig)
	sandboxEngine = relay.NewEngine(sandboxCfg)

	if err := sandboxEngine.Start(); err == nil {
		if requestExitCandidate != nil {
			requestExitCandidate(cand.Index)
		}
		waitDeadline := time.Now().Add(waitTimeout)
		for time.Now().Before(waitDeadline) {
			select {
			case <-ctx.Done():
				_ = sandboxEngine.Close()
				return nil
			default:
			}
			// Pre-warm target: wait until at least 4 parallel carrier streams are warm in the pool,
			// or proceed if time is running low and at least 1 stream is available.
			idleCount := sandboxEngine.Stats.PoolIdleConnections.Load()
			if idleCount >= 4 || (idleCount > 0 && time.Until(waitDeadline) < 500*time.Millisecond) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}

		if sandboxEngine.Stats.PoolIdleConnections.Load() > 0 {
			sample, _ = telemetry.RunBandwidthProbe(sandboxEngine.ClaimReverseStream, sandboxEngine.Stats, 2500*time.Millisecond)
		} else {
			c.logger.WithFields(log.Fields{
				"tunnel_id": t.Id,
				"idx":       cand.Index,
				"transport": cand.Transport,
				"timeout":   waitTimeout,
			}).Warn("[Benchmark] Candidate failed to establish warm reverse connection (exit did not check in)")
		}
		_ = sandboxEngine.Close()
		time.Sleep(150 * time.Millisecond) // Allow port release between sequential candidates
	} else {
		c.logger.WithFields(log.Fields{
			"tunnel_id": t.Id,
			"idx":       cand.Index,
			"transport": cand.Transport,
			"err":       err,
		}).Warn("[Benchmark] Candidate sandbox engine failed to start")
	}

computeResult:
	displaySNI := cand.SNI

	if sample == nil {
		c.logger.WithFields(log.Fields{
			"tunnel_id": t.Id,
			"idx":       cand.Index,
			"transport": cand.Transport,
		}).Warn("[Benchmark] <<< Candidate benchmark failed (carrier blocked or dropped)")
		return &panel.ScanResultItem{
			ProtocolNumber: cand.Index,
			Type:           cand.Transport,
			SNI:            displaySNI,
			MethodLabel:    cand.MethodLabel,
			UseHalfDuplex:  cand.UseHalfDuplex,
			UseFisher:      cand.UseFisher,
			LatencyMs:      0,
			UploadSpeed:    0,
			DownloadSpeed:  0,
			PacketLoss:     100,
			Status:         "blocked",
			Detail:         "Blocked (Carrier connection dropped or timed out)",
			Score:          0,
		}
	}

	latencyMs := sample.RttMs
	if originRTT > 0 && latencyMs > 0 {
		latencyMs = latencyMs + (originRTT / 10)
	} else if latencyMs <= 0 {
		latencyMs = originRTT
	}
	if latencyMs <= 0 {
		latencyMs = 1
	}

	uploadBps := int64(sample.UploadMbps * 1_000_000.0 / 8.0)
	downloadBps := int64(sample.DownloadMbps * 1_000_000.0 / 8.0)
	score := ComputeBenchmarkScore(uploadBps, downloadBps, latencyMs, sample.PacketLoss)

	c.logger.WithFields(log.Fields{
		"tunnel_id": t.Id,
		"idx":       cand.Index,
		"method":    cand.MethodLabel,
		"downMbps":  sample.DownloadMbps,
		"upMbps":    sample.UploadMbps,
		"rttMs":     latencyMs,
		"score":     score,
	}).Info("[Benchmark] <<< Candidate benchmark SUCCESS")

	return &panel.ScanResultItem{
		ProtocolNumber: cand.Index,
		Type:           cand.Transport,
		SNI:            displaySNI,
		MethodLabel:    cand.MethodLabel,
		UseHalfDuplex:  cand.UseHalfDuplex,
		UseFisher:      cand.UseFisher,
		LatencyMs:      latencyMs,
		UploadSpeed:    uploadBps,
		DownloadSpeed:  downloadBps,
		PacketLoss:     sample.PacketLoss,
		Jitter:         sample.JitterMs,
		Status:         "ok",
		Score:          score,
	}
}

func measureOriginTCPHandshake(ip string, port int, timeout time.Duration) int {
	if ip == "" {
		return 0
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
	if err != nil {
		return 0
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return ms
}

func (c *TunnelController) handleBenchmarkInterruption(tunnelId int, signal, scanMode string, results []panel.ScanResultItem, lastIndex int) {
	status := "cancelled"
	if signal == "pause" {
		status = "paused"
	}

	_ = c.apiClient.ReportScanResults(&panel.ScanResultsRequest{
		TunnelId:   tunnelId,
		Status:     status,
		ScanMode:   scanMode,
		Progress:   0,
		Results:    results,
		LastTested: lastIndex,
		Phase:      scanMode,
	})
}

func (c *TunnelController) reportScanError(tunnelId int, errMsg string) {
	c.logger.WithFields(log.Fields{
		"tunnel_id": tunnelId,
		"error":     errMsg,
	}).Error("Tunnel benchmark sweep failed")

	_ = c.apiClient.ReportScanResults(&panel.ScanResultsRequest{
		TunnelId: tunnelId,
		Status:   "failed",
		Error:    errMsg,
		Progress: 0,
		Results:  []panel.ScanResultItem{},
	})
}

func (c *TunnelController) handleInTunnelBenchmarkCoord(tunnelId int, stream net.Conn) {
	if c.relayDriver == nil {
		_ = stream.Close()
		return
	}
	reader := bufio.NewReader(stream)
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := reader.ReadString('\n')
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		_ = stream.Close()
		return
	}
	var initReq inTunnelCoordInit
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &initReq); err != nil || initReq.ScanCommand == nil {
		_ = stream.Close()
		return
	}
	t, ok := c.relayDriver.GetTunnelInfo(tunnelId)
	if !ok {
		_ = stream.Close()
		return
	}
	_ = stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(stream, "COORD_OK\n"); err != nil {
		_ = stream.Close()
		return
	}
	_ = stream.SetWriteDeadline(time.Time{})

	// Cancel any existing stale sandbox for this tunnel before taking ownership
	c.stopEchoServers(tunnelId)

	exitSandboxMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	state := &exitSandboxState{cancel: cancel}
	exitSandboxes[tunnelId] = state
	exitSandboxMu.Unlock()

	defer func() {
		_ = stream.Close()
		c.stopEchoServersIfMatch(tunnelId, state)
	}()

	sandboxPort := initReq.BasePort
	if sandboxPort <= 0 {
		sandboxPort = SandboxCarrierPort
	}
	customPort := 0
	if initReq.SinglePort {
		customPort = sandboxPort
	}

	c.logger.WithFields(log.Fields{"tunnel_id": tunnelId, "basePort": sandboxPort, "singlePort": initReq.SinglePort}).Info("[Benchmark] Exit accepted WaterWall-style in-tunnel benchmark coordinator")
	c.runExitLockstepSession(ctx, state, t, initReq.ScanCommand, sandboxPort, customPort, true, stream, reader)
}

func (c *TunnelController) handleExitScanCommand(t panel.TunnelInfo) {
	cmd := t.ScanCommand
	if cmd == nil || cmd.ProbeNow || cmd.Signal != "" {
		return
	}

	exitSandboxMu.Lock()
	if _, exists := exitSandboxes[t.Id]; exists {
		exitSandboxMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	state := &exitSandboxState{cancel: cancel}
	exitSandboxes[t.Id] = state
	exitSandboxMu.Unlock()

	go func() {
		defer c.stopEchoServersIfMatch(t.Id, state)

		sandboxPort := SandboxCarrierPort
		customTestPort := 0
		if cmd.TcpTestPort > 1024 && cmd.TcpTestPort != 49999 {
			sandboxPort = cmd.TcpTestPort
			customTestPort = cmd.TcpTestPort
		}

		entryIP := t.RemoteIP
		password := "archnet-default-secret"
		if t.RelayConfig != nil {
			if t.RelayConfig.Password != "" {
				password = t.RelayConfig.Password
			}
			if t.RelayConfig.EntryOverrideIP != "" {
				entryIP = t.RelayConfig.EntryOverrideIP
			}
		}

		// Connect to Entry's 1-by-1 Lockstep Coordinator on entryIP:sandboxPort
		coordAddr := net.JoinHostPort(entryIP, strconv.Itoa(sandboxPort))
		var coordConn net.Conn
		dialDeadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(dialDeadline) {
			select {
			case <-ctx.Done():
				return
			default:
			}
			rawDial := func() (net.Conn, error) {
				return transport.DialTCPContext(ctx, coordAddr, 2*time.Second)
			}
			conn, dErr := transport.DialTCPCarrier(rawDial, password)
			if dErr == nil {
				coordConn = conn
				break
			}
			time.Sleep(300 * time.Millisecond)
		}

		if coordConn != nil {
			defer coordConn.Close()
			c.logger.WithField("coordAddr", coordAddr).Info("[Benchmark] Exit connected to Entry 1-by-1 lockstep coordinator")
			c.runExitLockstepSession(ctx, state, t, cmd, sandboxPort, customTestPort, false, coordConn, bufio.NewReader(coordConn))
			return
		}

		// Fallback if coordinator port was unreachable: start candidates sequentially
		transport.AcquireBenchmarkRawGuards()
		defer transport.ReleaseBenchmarkRawGuards()
		acquireBenchmarkPortGuard(sandboxPort, customTestPort)
		defer releaseBenchmarkPortGuard(sandboxPort, customTestPort)

		c.logger.Warn("[Benchmark] Coordinator unreachable; falling back to parallel candidate sandbox engines")
		candidates := BuildBenchmarkCandidates(cmd, t.RelayConfig)
		for _, cand := range candidates {
			select {
			case <-ctx.Done():
				return
			default:
			}
			candPort := sandboxPort + cand.Index
			if customTestPort > 0 {
				candPort = sandboxPort + 1
			}
			if eng := c.startSingleExitCandidate(t, cand, candPort); eng != nil {
				state.mu.Lock()
				state.engines = append(state.engines, eng)
				state.mu.Unlock()
			}
		}

		select {
		case <-ctx.Done():
		case <-time.After(600 * time.Second):
		}
	}()
}

func (c *TunnelController) startSingleExitCandidate(t panel.TunnelInfo, cand BenchmarkCandidate, candPort int) *relay.Engine {
	password := "archnet-default-secret"
	direction := "reverse"
	entryIP := t.RemoteIP
	if t.RelayConfig != nil {
		if t.RelayConfig.Password != "" {
			password = t.RelayConfig.Password
		}
		if t.RelayConfig.Direction != "" {
			direction = t.RelayConfig.Direction
		}
		if t.RelayConfig.EntryOverrideIP != "" {
			entryIP = t.RelayConfig.EntryOverrideIP
		}
	}
	candDirection := cand.Direction
	if candDirection == "" {
		candDirection = direction
	}
	exitCertMode := ""
	spec := transport.GetTransportSpec(cand.Transport)
	if spec.NeedsTLSServerCfg || spec.IsQuic {
		exitCertMode = "self"
	}

	var spoofSrcIP, spoofPeerSrcIP, spoofInterface, spoofProfile string
	if cand.Transport == "spoof" {
		spoofProfile = "bip"
		if t.RelayConfig != nil && t.RelayConfig.SpoofPeerSrcIP != "" {
			spoofSrcIP = t.RelayConfig.SpoofPeerSrcIP
			spoofPeerSrcIP = t.RelayConfig.SpoofSrcIP
			spoofInterface = t.RelayConfig.SpoofInterface
			if t.RelayConfig.SpoofProfile != "" {
				spoofProfile = t.RelayConfig.SpoofProfile
			}
		} else {
			spoofSrcIP = "82.115.26.174"
			spoofPeerSrcIP = "185.143.234.201"
		}
	}

	exitCfg := relay.Config{
		TunnelID:           t.Id*1000 + cand.Index,
		Role:               "exit",
		Direction:          candDirection,
		Transport:          cand.Transport,
		CarrierPort:        candPort,
		ListenIP:           "0.0.0.0",
		EntryServerIP:      entryIP,
		TargetIP:           "127.0.0.1",
		SNI:                cand.SNI,
		Password:           password,
		UseHalfDuplex:      cand.UseHalfDuplex,
		UseFisher:          false,
		FisherConnections:  1,
		MinHeldConnections: 6,
		CertMode:           exitCertMode,
		SpoofSrcIP:         spoofSrcIP,
		SpoofPeerSrcIP:     spoofPeerSrcIP,
		SpoofInterface:     spoofInterface,
		SpoofProfile:       spoofProfile,
		Logger:             c.logger,
	}
	applySandboxRelayOverrides(&exitCfg, t.RelayConfig)
	eng := relay.NewEngine(exitCfg)
	if err := eng.Start(); err != nil {
		c.logger.WithFields(log.Fields{"idx": cand.Index, "transport": cand.Transport, "err": err}).Warn("[Benchmark] Exit sandbox engine failed to start")
		return nil
	}
	return eng
}

func (c *TunnelController) runExitLockstepSession(
	ctx context.Context,
	state *exitSandboxState,
	t panel.TunnelInfo,
	cmd *panel.ScanCommand,
	sandboxPort int,
	customTestPort int,
	inTunnelCoord bool,
	coordConn net.Conn,
	reader *bufio.Reader,
) {
	transport.AcquireBenchmarkRawGuards()
	defer transport.ReleaseBenchmarkRawGuards()
	acquireBenchmarkPortGuard(sandboxPort, customTestPort)
	defer releaseBenchmarkPortGuard(sandboxPort, customTestPort)

	candidates := BuildBenchmarkCandidates(cmd, t.RelayConfig)
	candByIdx := make(map[int]BenchmarkCandidate, len(candidates))
	for _, cand := range candidates {
		candByIdx[cand.Index] = cand
	}

	var activeEng *relay.Engine
	defer func() {
		if activeEng != nil {
			_ = activeEng.Close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = coordConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		line, rErr := reader.ReadString('\n')
		if rErr != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "STOP" {
			return
		}
		if strings.HasPrefix(line, "START ") {
			idxStr := strings.TrimSpace(strings.TrimPrefix(line, "START "))
			candIdx, pErr := strconv.Atoi(idxStr)
			if pErr != nil {
				continue
			}
			if activeEng != nil {
				_ = activeEng.Close()
				activeEng = nil
				state.mu.Lock()
				state.engines = nil
				state.mu.Unlock()
				time.Sleep(50 * time.Millisecond)
			}
			if cand, ok := candByIdx[candIdx]; ok {
				candPort := sandboxPort + cand.Index
				if customTestPort > 0 {
					if inTunnelCoord {
						candPort = sandboxPort
					} else {
						candPort = sandboxPort + 1
					}
				}
				activeEng = c.startSingleExitCandidate(t, cand, candPort)
				if activeEng != nil {
					state.mu.Lock()
					state.engines = []*relay.Engine{activeEng}
					state.mu.Unlock()
				}
			}
			_ = coordConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = fmt.Fprintf(coordConn, "READY %d\n", candIdx)
		}
	}
}

func (c *TunnelController) stopEchoServersIfMatch(tunnelId int, expected *exitSandboxState) {
	exitSandboxMu.Lock()
	state, exists := exitSandboxes[tunnelId]
	if !exists || state != expected {
		exitSandboxMu.Unlock()
		return
	}
	delete(exitSandboxes, tunnelId)
	exitSandboxMu.Unlock()

	if state.cancel != nil {
		state.cancel()
	}
	state.mu.Lock()
	for _, eng := range state.engines {
		if eng != nil {
			_ = eng.Close()
		}
	}
	state.engines = nil
	state.mu.Unlock()
}

// cancelInactiveScan cancels entry scans and exit sandbox engines when the
// panel has cleared/cancelled scan_command for a tunnel. Without this, a
// fallback exit sandbox can wait up to 600s and block configMonitor from
// applying tunnel method/transport updates.
func (c *TunnelController) cancelInactiveScan(tunnelId int) {
	activeScansMu.Lock()
	sCtx := activeScans[tunnelId]
	activeScansMu.Unlock()
	if sCtx != nil {
		sCtx.setSignal("cancel")
		sCtx.cancel()
	}
	c.stopEchoServers(tunnelId)
}

func (c *TunnelController) stopEchoServers(tunnelId int) {
	exitSandboxMu.Lock()
	state, exists := exitSandboxes[tunnelId]
	if !exists {
		exitSandboxMu.Unlock()
		return
	}
	delete(exitSandboxes, tunnelId)
	exitSandboxMu.Unlock()

	if state.cancel != nil {
		state.cancel()
	}
	state.mu.Lock()
	for _, eng := range state.engines {
		if eng != nil {
			_ = eng.Close()
		}
	}
	state.engines = nil
	state.mu.Unlock()
}
