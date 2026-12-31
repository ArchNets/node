package node

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/core/relay"
	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

// RelayDriver manages Native Go Relay Engine tunnels (reverse-reality, tls-reverse).
type RelayDriver struct {
	mu             sync.Mutex
	engines        map[int]*relay.Engine
	extraEngines   map[int][]*relay.Engine
	workerSigs     map[int]string
	tunnelInfos    map[int]panel.TunnelInfo
	lastErrors     map[int]string
	unsentUpload   map[int]int64
	unsentDownload map[int]int64
	pendingSamples map[int]*panel.BandwidthSamplePayload
	samplesMu      sync.Mutex
	onPoolActiveFn atomic.Pointer[func(int)]
	onBenchCoordFn atomic.Pointer[func(int, net.Conn)]
	logger         *log.Entry
}

func NewRelayDriver(logger *log.Entry) *RelayDriver {
	return &RelayDriver{
		engines:        make(map[int]*relay.Engine),
		extraEngines:   make(map[int][]*relay.Engine),
		workerSigs:     make(map[int]string),
		tunnelInfos:    make(map[int]panel.TunnelInfo),
		lastErrors:     make(map[int]string),
		unsentUpload:   make(map[int]int64),
		unsentDownload: make(map[int]int64),
		pendingSamples: make(map[int]*panel.BandwidthSamplePayload),
		logger:         logger,
	}
}

func (d *RelayDriver) harvestUnsentLocked(tunnelId int, eng *relay.Engine) {
	if eng == nil || eng.Stats == nil {
		return
	}
	up, down := eng.Stats.SnapshotDelta()
	if up > 0 {
		d.unsentUpload[tunnelId] += up
	}
	if down > 0 {
		d.unsentDownload[tunnelId] += down
	}
}

// RefundStats restores unsent traffic deltas and probe samples if a panel API status push fails.
func (d *RelayDriver) RefundStats(statuses []panel.TunnelStatus) {
	d.mu.Lock()
	for _, st := range statuses {
		if st.TotalUpload > 0 {
			d.unsentUpload[st.TunnelId] += st.TotalUpload
		}
		if st.TotalDownload > 0 {
			d.unsentDownload[st.TunnelId] += st.TotalDownload
		}
	}
	d.mu.Unlock()

	d.samplesMu.Lock()
	for _, st := range statuses {
		if st.ProbeSample != nil {
			if _, exists := d.pendingSamples[st.TunnelId]; !exists {
				d.pendingSamples[st.TunnelId] = st.ProbeSample
			}
		}
	}
	d.samplesMu.Unlock()
}

func (d *RelayDriver) SetOnPoolActive(fn func(tunnelID int)) {
	if fn == nil {
		d.onPoolActiveFn.Store(nil)
		return
	}
	d.onPoolActiveFn.Store(&fn)
}

func (d *RelayDriver) handlePoolActive(tunnelID int) {
	if fnPtr := d.onPoolActiveFn.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(tunnelID)
	}
}

func (d *RelayDriver) SetBenchmarkCoordHandler(fn func(tunnelID int, stream net.Conn)) {
	if fn == nil {
		d.onBenchCoordFn.Store(nil)
		return
	}
	d.onBenchCoordFn.Store(&fn)
}

func (d *RelayDriver) handleBenchmarkCoord(tunnelID int, stream net.Conn) {
	if fnPtr := d.onBenchCoordFn.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(tunnelID, stream)
		return
	}
	_ = stream.Close()
}

func (d *RelayDriver) GetTunnelInfo(tunnelID int) (panel.TunnelInfo, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.tunnelInfos[tunnelID]
	return t, ok
}

func (d *RelayDriver) QueueProbeSample(tunnelID int, sample *telemetry.BandwidthSample) {
	if sample == nil {
		return
	}
	d.samplesMu.Lock()
	defer d.samplesMu.Unlock()
	d.pendingSamples[tunnelID] = &panel.BandwidthSamplePayload{
		Timestamp:      sample.Timestamp,
		UploadMbps:     sample.UploadMbps,
		DownloadMbps:   sample.DownloadMbps,
		RttMs:          sample.RttMs,
		JitterMs:       sample.JitterMs,
		PacketLoss:     sample.PacketLoss,
		Status:         sample.Status,
		RecommendedMTU: sample.RecommendedMTU,
	}
}

func (d *RelayDriver) Start(t panel.TunnelInfo) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tunnelInfos == nil {
		d.tunnelInfos = make(map[int]panel.TunnelInfo)
	}
	d.tunnelInfos[t.Id] = t

	var forwarderRules []routing.ForwarderRule
	for _, f := range t.Forwarders {
		gaming := false
		duplicate := 0
		flowMode := "bidirectional"
		reverseRatio := routing.DefaultReverseRatio
		reverseBurstKB := routing.DefaultReverseBurstKB
		strict := false
		throttleStallSec := routing.DefaultThrottleStallSec

		if f.Config != "" {
			var fwdCfg struct {
				Gaming           bool    `json:"gaming"`
				Duplicate        int     `json:"duplicate"`
				FlowMode         string  `json:"flow_mode"`
				ReverseRatio     float64 `json:"reverse_ratio"`
				ReverseBurstKB   int     `json:"reverse_burst_kb"`
				Strict           bool    `json:"strict"`
				ThrottleStallSec int     `json:"throttle_stall_sec"`
			}
			if json.Unmarshal([]byte(f.Config), &fwdCfg) == nil {
				gaming = fwdCfg.Gaming
				duplicate = fwdCfg.Duplicate
				if fwdCfg.FlowMode != "" {
					flowMode = fwdCfg.FlowMode
				}
				if fwdCfg.ReverseRatio > 0 {
					reverseRatio = fwdCfg.ReverseRatio
				}
				if fwdCfg.ReverseBurstKB > 0 {
					reverseBurstKB = fwdCfg.ReverseBurstKB
				}
				strict = fwdCfg.Strict
				if fwdCfg.ThrottleStallSec > 0 {
					throttleStallSec = fwdCfg.ThrottleStallSec
				}
			}
		}
		forwarderRules = append(forwarderRules, routing.ForwarderRule{
			ID:               f.Id,
			Protocol:         f.Protocol,
			ListenIP:         f.ListenIP,
			ListenPort:       f.ListenPort,
			TargetIP:         f.TargetIP,
			TargetPort:       f.TargetPort,
			PortRange:        f.PortRange,
			GamingMode:       gaming,
			Duplicate:        duplicate,
			FlowMode:         flowMode,
			ReverseRatio:     reverseRatio,
			ReverseBurstKB:   reverseBurstKB,
			Strict:           strict,
			ThrottleStallSec: throttleStallSec,
		})
	}

	direction := "reverse"
	carrierPort := 443
	transport := "reverse-reality"
	sni := ""
	originIP := ""
	password := "archnet-default-secret"
	useHalfDuplex := true
	useFisher := true
	fisherConns := 3
	useStripe := false
	stripeConns := 4
	encryption := ""
	downloadTransport := ""
	downloadPort := 0
	minHeld := 8
	var floatingIPs []string
	enableProbe := true
	probeInterval := 30
	certMode := ""
	certFile := ""
	keyFile := ""
	certDNSProvider := ""
	certDNSEnv := ""

	rc := t.RelayConfig
	if rc == nil && t.Config != "" {
		var parsed panel.RelayTunnelConfig
		if json.Unmarshal([]byte(t.Config), &parsed) == nil && (parsed.Transport != "" || parsed.SNI != "") {
			rc = &parsed
		}
	}

	if rc != nil {
		if rc.Direction != "" {
			direction = rc.Direction
		}
		if rc.CarrierPort > 0 {
			carrierPort = rc.CarrierPort
		}
		if rc.Transport != "" {
			transport = rc.Transport
		}
		if rc.SNI != "" {
			sni = rc.SNI
		}
		if rc.OriginIP != "" {
			originIP = rc.OriginIP
		}
		if rc.Password != "" {
			password = rc.Password
		}
		useHalfDuplex = rc.UseHalfDuplex
		useFisher = rc.UseFisher
		if rc.FisherConnections > 0 {
			fisherConns = rc.FisherConnections
		}
		useStripe = rc.UseStripe
		if rc.StripeConnections > 0 {
			stripeConns = rc.StripeConnections
		}
		encryption = rc.Encryption
		downloadTransport = rc.DownloadTransport
		downloadPort = rc.DownloadCarrierPort
		if rc.MinHeldConnections > 0 {
			minHeld = rc.MinHeldConnections
		}
		floatingIPs = rc.FloatingIPs
		enableProbe = rc.EnableProbe
		if rc.ProbeIntervalMin > 0 {
			probeInterval = rc.ProbeIntervalMin
		}
		certMode = rc.CertMode
		certFile = rc.CertFile
		keyFile = rc.KeyFile
		certDNSProvider = rc.CertDNSProvider
		certDNSEnv = rc.CertDNSEnv
	} else if t.Method != "" && t.Method != "waterwall" {
		transport = t.Method
	}

	// Reuse the node's unified certificate manager (EnsureNodeCertificate in node/cert.go)
	isListener := (direction == "direct" && t.Role == "exit") || (direction != "direct" && t.Role == "entry")
	needsCert := (transport == "tls-reverse" || transport == "wss-reverse" || transport == "quic-reverse") && sni != ""
	if isListener && needsCert {
		nodeInfo := &panel.NodeInfo{
			Id:   t.Id,
			Type: "relay",
			Protocol: &panel.Protocol{
				SNI:             sni,
				CertMode:        certMode,
				CertFile:        certFile,
				KeyFile:         keyFile,
				CertDNSProvider: certDNSProvider,
				CertDNSEnv:      certDNSEnv,
			},
		}
		if resolvedCert, resolvedKey, err := EnsureNodeCertificate(nodeInfo, "relay"); err != nil {
			d.logger.WithFields(log.Fields{"sni": sni, "certMode": certMode, "err": err}).Warn("[Relay] Certificate provisioning warning")
		} else if resolvedCert != "" && resolvedKey != "" {
			certFile = resolvedCert
			keyFile = resolvedKey
		}
	}

	if originIP == "" && sni != "" {
		if resolved, err := telemetry.ResolveOriginIP(sni, ""); err == nil {
			originIP = resolved
		}
	}

	entryIP := t.RemoteIP
	if t.Role == "entry" {
		entryIP = t.LocalIP
	} else if entryIP == "" {
		entryIP = t.ExitServerIP
	}
	exitIP := t.ExitServerIP
	if exitIP == "" && t.Role == "entry" {
		exitIP = t.RemoteIP
	}
	if rc != nil {
		if rc.ExitOverrideIP != "" {
			exitIP = rc.ExitOverrideIP
		}
		if rc.EntryOverrideIP != "" {
			entryIP = rc.EntryOverrideIP
		}
	}

	preset := "turbo"
	var tcpNoDelay *bool
	var pckFlags []string
	var edgeIP, wsPath string
	var simpleAuth bool
	var kcpDataShards, kcpParityShards, kcpMTU int
	var kcpProfile string
	var kcpDatagram, kcpFECDisabled bool
	var kcpIntervalMs, kcpResend, kcpNoDelay, kcpNoCongestion, kcpSndWnd, kcpRcvWnd int
	var l3LocalIP, l3PeerIP, l3Iface string
	var l3MTU, l3PrivatePort int
	var spoofSrcIP, spoofProfile string
	var spoofSrcPool []string
	var spoofPeerSrcIP string
	var spoofUplink, spoofDownlink string
	var spoofFakeTLS, spoofTTLJitter, spoofRandomDSCP bool
	var spoofPortMin, spoofPortMax, spoofPaddingMax int
	var spoofPadding, spoofShufflePort bool
	var spoofInterface string

	if rc != nil {
		if rc.Preset != "" {
			preset = rc.Preset
		}
		tcpNoDelay = rc.TCPNoDelay
		pckFlags = rc.PCKFlags
		edgeIP = rc.EdgeIP
		wsPath = rc.WSPath
		simpleAuth = rc.SimpleAuth
		kcpDataShards = rc.KCPDataShards
		kcpParityShards = rc.KCPParityShards
		kcpMTU = rc.KCPMTU
		kcpProfile = rc.KCPProfile
		kcpDatagram = rc.KCPDatagram
		kcpFECDisabled = rc.KCPFECDisabled
		kcpIntervalMs = rc.KCPIntervalMs
		kcpResend = rc.KCPResend
		kcpNoDelay = rc.KCPNoDelay
		kcpNoCongestion = rc.KCPNoCongestion
		kcpSndWnd = rc.KCPSndWnd
		kcpRcvWnd = rc.KCPRcvWnd
		l3LocalIP = rc.L3LocalIP
		l3PeerIP = rc.L3PeerIP
		l3Iface = rc.L3Iface
		l3MTU = rc.L3MTU
		l3PrivatePort = rc.L3PrivatePort
		spoofSrcIP = rc.SpoofSrcIP
		spoofSrcPool = rc.SpoofSrcPool
		spoofPeerSrcIP = rc.SpoofPeerSrcIP
		spoofProfile = rc.SpoofProfile
		spoofUplink = rc.SpoofUplink
		spoofDownlink = rc.SpoofDownlink
		spoofFakeTLS = rc.SpoofFakeTLS
		spoofTTLJitter = rc.SpoofTTLJitter
		spoofRandomDSCP = rc.SpoofRandomDSCP
		spoofPortMin = rc.SpoofPortMin
		spoofPortMax = rc.SpoofPortMax
		spoofPadding = rc.SpoofPadding
		spoofPaddingMax = rc.SpoofPaddingMax
		spoofShufflePort = rc.SpoofShufflePort
		spoofInterface = rc.SpoofInterface
	}

	cfg := relay.Config{
		TunnelID:            t.Id,
		Role:                t.Role,
		Direction:           direction,
		Preset:              preset,
		Transport:           transport,
		CarrierPort:         carrierPort,
		ListenIP:            "0.0.0.0",
		EntryServerIP:       entryIP,
		EntryServerIPs:      t.EntryServerIPs,
		ExitServerIP:        exitIP,
		ExitServerIPs:       t.ExitServerIPs,
		TargetIP:            "127.0.0.1",
		SNI:                 sni,
		OriginIP:            originIP,
		Password:            password,
		UseHalfDuplex:       useHalfDuplex,
		UseFisher:           useFisher,
		FisherConnections:   fisherConns,
		UseStripe:           useStripe,
		StripeConnections:   stripeConns,
		Encryption:          encryption,
		DownloadTransport:   downloadTransport,
		DownloadCarrierPort: downloadPort,
		MinHeldConnections:  minHeld,
		FloatingIPs:         floatingIPs,
		EnableProbe:         enableProbe,
		ProbeIntervalMin:    probeInterval,
		CertMode:            certMode,
		CertFile:            certFile,
		KeyFile:             keyFile,
		TCPNoDelay:          tcpNoDelay,
		PCKFlags:            pckFlags,
		EdgeIP:              edgeIP,
		WSPath:              wsPath,
		SimpleAuth:          simpleAuth,
		KCPDataShards:       kcpDataShards,
		KCPParityShards:     kcpParityShards,
		KCPMTU:              kcpMTU,
		KCPProfile:          kcpProfile,
		KCPDatagram:         kcpDatagram,
		KCPFECDisabled:      kcpFECDisabled,
		KCPIntervalMs:       kcpIntervalMs,
		KCPResend:           kcpResend,
		KCPNoDelay:          kcpNoDelay,
		KCPNoCongestion:     kcpNoCongestion,
		KCPSndWnd:           kcpSndWnd,
		KCPRcvWnd:           kcpRcvWnd,
		L3LocalIP:           l3LocalIP,
		L3PeerIP:            l3PeerIP,
		L3Iface:             l3Iface,
		L3MTU:               l3MTU,
		L3PrivatePort:       l3PrivatePort,
		SpoofSrcIP:          spoofSrcIP,
		SpoofSrcPool:        spoofSrcPool,
		SpoofPeerSrcIP:      spoofPeerSrcIP,
		SpoofProfile:        spoofProfile,
		SpoofUplink:         spoofUplink,
		SpoofDownlink:       spoofDownlink,
		SpoofFakeTLS:        spoofFakeTLS,
		SpoofTTLJitter:      spoofTTLJitter,
		SpoofRandomDSCP:     spoofRandomDSCP,
		SpoofPortMin:        spoofPortMin,
		SpoofPortMax:        spoofPortMax,
		SpoofPadding:        spoofPadding,
		SpoofPaddingMax:     spoofPaddingMax,
		SpoofShufflePort:    spoofShufflePort,
		SpoofInterface:      spoofInterface,
		Forwarders:          forwarderRules,
		PoolManaged:         t.EntryPoolId > 0 || t.ExitPoolId > 0,
		Draining:            t.Draining,
		Logger:              d.logger.WithField("tunnelId", t.Id),
		OnProbeSample:       d.QueueProbeSample,
		OnPoolActive:        d.handlePoolActive,
		OnBenchmarkCoord:    d.handleBenchmarkCoord,
	}

	workerSig := workerStaticSignature(t.Workers)

	// If existing engine is running and static carrier settings + worker topology are identical,
	// hot-update pool membership/drain state and forwarders in-place with zero restart.
	if old, ok := d.engines[t.Id]; ok && old != nil && old.IsAlive() && carrierSettingsEqual(old.Config(), cfg) && d.workerSigs[t.Id] == workerSig {
		old.UpdatePoolMembers(cfg.EntryServerIP, cfg.EntryServerIPs, cfg.ExitServerIP, cfg.ExitServerIPs, cfg.Draining)
		for idx, wEng := range d.extraEngines[t.Id] {
			if wEng == nil || idx >= len(t.Workers) {
				continue
			}
			w := t.Workers[idx]
			wEng.UpdatePoolMembers(cfg.EntryServerIP, nil, w.ExitServerIP, w.ExitServerIPs, cfg.Draining)
		}
		if forwardersEqual(old.Config().Forwarders, forwarderRules) {
			return nil
		}
		d.logger.WithFields(log.Fields{
			"tunnelId": t.Id,
			"role":     t.Role,
		}).Info("[Relay] Carrier configuration unchanged; updating forwarders in-place with zero downtime")
		if err := old.UpdateForwarders(forwarderRules); err != nil {
			d.logger.WithField("err", err).Warn("[Relay] In-place forwarder update failed, falling back to full restart")
		} else {
			return nil
		}
	}

	// Stop existing instance (and heterogeneous workers) if running, harvesting unsent traffic first.
	if old, ok := d.engines[t.Id]; ok && old != nil {
		d.harvestUnsentLocked(t.Id, old)
		_ = old.Close()
		delete(d.engines, t.Id)
	}
	for _, oldWorker := range d.extraEngines[t.Id] {
		if oldWorker != nil {
			_ = oldWorker.Close()
		}
	}
	delete(d.extraEngines, t.Id)

	eng := relay.NewEngine(cfg)
	if err := eng.Start(); err != nil {
		d.lastErrors[t.Id] = err.Error()
		return err
	}

	delete(d.lastErrors, t.Id)
	d.engines[t.Id] = eng
	d.workerSigs[t.Id] = workerSig
	if t.Role == "entry" && len(t.Workers) > 0 {
		var workers []*relay.Engine
		for idx, w := range t.Workers {
			wEng, wErr := d.startExtraEntryWorker(t, eng, cfg, w, idx)
			if wErr != nil {
				d.logger.WithFields(log.Fields{"tunnelId": t.Id, "worker": idx, "err": wErr}).Warn("[Relay] Failed to start extra Entry pool worker")
				continue
			}
			workers = append(workers, wEng)
		}
		if len(workers) > 0 {
			d.extraEngines[t.Id] = workers
		}
	}
	d.logger.WithFields(log.Fields{
		"tunnelId":  t.Id,
		"role":      t.Role,
		"transport": transport,
		"sni":       sni,
		"origin":    originIP,
		"carrier":   carrierPort,
	}).Info("[Relay] Native Go Relay Engine started")
	return nil
}

func (d *RelayDriver) startExtraEntryWorker(t panel.TunnelInfo, primary *relay.Engine, base relay.Config, w panel.TunnelWorker, idx int) (*relay.Engine, error) {
	wc := base
	wc.TunnelID = t.Id*1000 + 900 + idx
	wc.Role = "entry"
	wc.PoolManaged = true
	wc.Draining = base.Draining
	wc.Forwarders = nil
	wc.ReverseStreamSink = primary.AcceptReverseStream
	wc.OnProbeSample = nil
	wc.OnPoolActive = nil
	wc.OnBenchmarkCoord = nil
	wc.EnableProbe = false
	wc.ProbeIntervalMin = 0
	wc.EntryServerIP = base.EntryServerIP
	wc.EntryServerIPs = nil
	wc.ExitServerIP = w.ExitServerIP
	wc.ExitServerIPs = w.ExitServerIPs

	rc := w.RelayConfig
	if rc != nil {
		if rc.Direction != "" {
			wc.Direction = rc.Direction
		}
		tr := strings.ToLower(strings.TrimSpace(rc.Transport))
		if tr == "" {
			tr = strings.ToLower(strings.TrimSpace(w.Method))
		}
		if tr != "" {
			wc.Transport = tr
		}
		if rc.CarrierPort > 0 {
			wc.CarrierPort = rc.CarrierPort
		}
		if rc.Preset != "" {
			wc.Preset = rc.Preset
		}
		wc.TCPNoDelay = rc.TCPNoDelay
		wc.PCKFlags = rc.PCKFlags
		wc.EdgeIP = rc.EdgeIP
		wc.WSPath = rc.WSPath
		wc.SimpleAuth = rc.SimpleAuth
		wc.SNI = rc.SNI
		wc.OriginIP = rc.OriginIP
		wc.Password = rc.Password
		wc.UseHalfDuplex = rc.UseHalfDuplex
		wc.UseFisher = rc.UseFisher
		if rc.FisherConnections > 0 {
			wc.FisherConnections = rc.FisherConnections
		}
		wc.UseStripe = rc.UseStripe
		if rc.StripeConnections > 0 {
			wc.StripeConnections = rc.StripeConnections
		}
		wc.Encryption = rc.Encryption
		wc.DownloadTransport = rc.DownloadTransport
		if rc.DownloadCarrierPort > 0 {
			wc.DownloadCarrierPort = rc.DownloadCarrierPort
		}
		if rc.MinHeldConnections > 0 {
			wc.MinHeldConnections = rc.MinHeldConnections
		}
		wc.FloatingIPs = rc.FloatingIPs
		wc.CertMode = rc.CertMode
		wc.CertFile = rc.CertFile
		wc.KeyFile = rc.KeyFile
		wc.KCPDataShards = rc.KCPDataShards
		wc.KCPParityShards = rc.KCPParityShards
		wc.KCPMTU = rc.KCPMTU
		wc.KCPProfile = rc.KCPProfile
		wc.KCPDatagram = rc.KCPDatagram
		wc.KCPFECDisabled = rc.KCPFECDisabled
		wc.KCPIntervalMs = rc.KCPIntervalMs
		wc.KCPResend = rc.KCPResend
		wc.KCPNoDelay = rc.KCPNoDelay
		wc.KCPNoCongestion = rc.KCPNoCongestion
		wc.KCPSndWnd = rc.KCPSndWnd
		wc.KCPRcvWnd = rc.KCPRcvWnd
		wc.L3LocalIP = rc.L3LocalIP
		wc.L3PeerIP = rc.L3PeerIP
		wc.L3Iface = rc.L3Iface
		wc.L3MTU = rc.L3MTU
		wc.L3PrivatePort = rc.L3PrivatePort
		wc.SpoofSrcIP = rc.SpoofSrcIP
		wc.SpoofSrcPool = rc.SpoofSrcPool
		wc.SpoofPeerSrcIP = rc.SpoofPeerSrcIP
		wc.SpoofProfile = rc.SpoofProfile
		wc.SpoofUplink = rc.SpoofUplink
		wc.SpoofDownlink = rc.SpoofDownlink
		wc.SpoofFakeTLS = rc.SpoofFakeTLS
		wc.SpoofTTLJitter = rc.SpoofTTLJitter
		wc.SpoofRandomDSCP = rc.SpoofRandomDSCP
		wc.SpoofPortMin = rc.SpoofPortMin
		wc.SpoofPortMax = rc.SpoofPortMax
		wc.SpoofPadding = rc.SpoofPadding
		wc.SpoofPaddingMax = rc.SpoofPaddingMax
		wc.SpoofShufflePort = rc.SpoofShufflePort
		wc.SpoofInterface = rc.SpoofInterface
		if transport.GetTransportSpec(wc.Transport).NeedsTLSServerCfg && wc.SNI != "" {
			nodeInfo := &panel.NodeInfo{
				Id:   t.Id,
				Type: "relay",
				Protocol: &panel.Protocol{
					SNI:             wc.SNI,
					CertMode:        rc.CertMode,
					CertFile:        rc.CertFile,
					KeyFile:         rc.KeyFile,
					CertDNSProvider: rc.CertDNSProvider,
					CertDNSEnv:      rc.CertDNSEnv,
				},
			}
			if certFile, keyFile, cErr := EnsureNodeCertificate(nodeInfo, "relay"); cErr == nil && certFile != "" && keyFile != "" {
				wc.CertFile = certFile
				wc.KeyFile = keyFile
			}
		}
	}

	eng := relay.NewEngine(wc)
	if err := eng.Start(); err != nil {
		return nil, err
	}
	return eng, nil
}

func workerStaticSignature(workers []panel.TunnelWorker) string {
	type staticWorker struct {
		Method      string                   `json:"method"`
		RelayConfig *panel.RelayTunnelConfig `json:"relay_config"`
		LocalIP     string                   `json:"local_ip,omitempty"`
	}
	items := make([]staticWorker, 0, len(workers))
	for _, w := range workers {
		items = append(items, staticWorker{Method: w.Method, RelayConfig: w.RelayConfig, LocalIP: w.LocalIP})
	}
	raw, _ := json.Marshal(items)
	return string(raw)
}

func forwardersEqual(a, b []routing.ForwarderRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID ||
			a[i].Protocol != b[i].Protocol ||
			a[i].ListenPort != b[i].ListenPort ||
			a[i].TargetPort != b[i].TargetPort ||
			a[i].PortRange != b[i].PortRange ||
			a[i].GamingMode != b[i].GamingMode ||
			a[i].Duplicate != b[i].Duplicate ||
			a[i].FlowMode != b[i].FlowMode ||
			a[i].ReverseRatio != b[i].ReverseRatio ||
			a[i].ReverseBurstKB != b[i].ReverseBurstKB ||
			a[i].Strict != b[i].Strict ||
			a[i].ThrottleStallSec != b[i].ThrottleStallSec {
			return false
		}
	}
	return true
}

func hasGamingForwarder(rules []routing.ForwarderRule) bool {
	for _, r := range rules {
		if r.GamingMode {
			return true
		}
	}
	return false
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func carrierSettingsEqual(a, b relay.Config) bool {
	if a.PoolManaged != b.PoolManaged {
		return false
	}
	if !a.PoolManaged {
		if a.EntryServerIP != b.EntryServerIP ||
			a.ExitServerIP != b.ExitServerIP ||
			!stringSlicesEqual(a.EntryServerIPs, b.EntryServerIPs) ||
			!stringSlicesEqual(a.ExitServerIPs, b.ExitServerIPs) {
			return false
		}
	}
	return a.Transport == b.Transport &&
		hasGamingForwarder(a.Forwarders) == hasGamingForwarder(b.Forwarders) &&
		a.CarrierPort == b.CarrierPort &&
		a.Password == b.Password &&
		a.SNI == b.SNI &&
		a.OriginIP == b.OriginIP &&
		a.Direction == b.Direction &&
		a.Role == b.Role &&
		a.UseHalfDuplex == b.UseHalfDuplex &&
		a.UseFisher == b.UseFisher &&
		a.FisherConnections == b.FisherConnections &&
		a.UseStripe == b.UseStripe &&
		a.StripeConnections == b.StripeConnections &&
		a.Encryption == b.Encryption &&
		a.DownloadTransport == b.DownloadTransport &&
		a.DownloadCarrierPort == b.DownloadCarrierPort &&
		a.MinHeldConnections == b.MinHeldConnections &&
		stringSlicesEqual(a.FloatingIPs, b.FloatingIPs) &&
		boolPtrEqual(a.TCPNoDelay, b.TCPNoDelay) &&
		stringSlicesEqual(a.PCKFlags, b.PCKFlags) &&
		stringSlicesEqual(a.SpoofSrcPool, b.SpoofSrcPool) &&
		a.CertMode == b.CertMode &&
		a.CertFile == b.CertFile &&
		a.KeyFile == b.KeyFile &&
		a.EdgeIP == b.EdgeIP &&
		a.WSPath == b.WSPath &&
		a.SimpleAuth == b.SimpleAuth &&
		a.KCPDataShards == b.KCPDataShards &&
		a.KCPParityShards == b.KCPParityShards &&
		a.KCPMTU == b.KCPMTU &&
		a.KCPProfile == b.KCPProfile &&
		a.KCPDatagram == b.KCPDatagram &&
		a.KCPFECDisabled == b.KCPFECDisabled &&
		a.KCPIntervalMs == b.KCPIntervalMs &&
		a.KCPResend == b.KCPResend &&
		a.KCPNoDelay == b.KCPNoDelay &&
		a.KCPNoCongestion == b.KCPNoCongestion &&
		a.KCPSndWnd == b.KCPSndWnd &&
		a.KCPRcvWnd == b.KCPRcvWnd &&
		a.L3LocalIP == b.L3LocalIP &&
		a.L3PeerIP == b.L3PeerIP &&
		a.L3Iface == b.L3Iface &&
		a.L3MTU == b.L3MTU &&
		a.L3PrivatePort == b.L3PrivatePort &&
		a.SpoofSrcIP == b.SpoofSrcIP &&
		a.SpoofPeerSrcIP == b.SpoofPeerSrcIP &&
		a.SpoofProfile == b.SpoofProfile &&
		a.SpoofUplink == b.SpoofUplink &&
		a.SpoofDownlink == b.SpoofDownlink &&
		a.SpoofFakeTLS == b.SpoofFakeTLS &&
		a.SpoofTTLJitter == b.SpoofTTLJitter &&
		a.SpoofRandomDSCP == b.SpoofRandomDSCP &&
		a.SpoofPortMin == b.SpoofPortMin &&
		a.SpoofPortMax == b.SpoofPortMax &&
		a.SpoofPadding == b.SpoofPadding &&
		a.SpoofPaddingMax == b.SpoofPaddingMax &&
		a.SpoofShufflePort == b.SpoofShufflePort &&
		a.SpoofInterface == b.SpoofInterface
}

func (d *RelayDriver) Stop(tunnelId int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if eng, ok := d.engines[tunnelId]; ok && eng != nil {
		d.harvestUnsentLocked(tunnelId, eng)
		_ = eng.Close()
		delete(d.engines, tunnelId)
		d.logger.WithField("tunnelId", tunnelId).Info("[Relay] Native Go Relay Engine stopped")
	}
	for _, w := range d.extraEngines[tunnelId] {
		if w != nil {
			_ = w.Close()
		}
	}
	delete(d.extraEngines, tunnelId)
	delete(d.workerSigs, tunnelId)
	return nil
}

func (d *RelayDriver) StopAll() {
	d.mu.Lock()
	engines := make(map[int]*relay.Engine, len(d.engines))
	for id, eng := range d.engines {
		if eng != nil {
			d.harvestUnsentLocked(id, eng)
			engines[id] = eng
		}
	}
	var extras []*relay.Engine
	for _, list := range d.extraEngines {
		for _, w := range list {
			if w != nil {
				extras = append(extras, w)
			}
		}
	}
	d.engines = make(map[int]*relay.Engine)
	d.extraEngines = make(map[int][]*relay.Engine)
	d.workerSigs = make(map[int]string)
	d.mu.Unlock()

	var wg sync.WaitGroup
	for id, eng := range engines {
		wg.Add(1)
		go func(tid int, e *relay.Engine) {
			defer wg.Done()
			_ = e.Close()
			d.logger.WithField("tunnelId", tid).Info("RelayDriver: stopped engine instance")
		}(id, eng)
	}
	for _, w := range extras {
		wg.Add(1)
		go func(e *relay.Engine) {
			defer wg.Done()
			_ = e.Close()
		}(w)
	}
	wg.Wait()
}

func (d *RelayDriver) CollectStats(t panel.TunnelInfo, pingLatency int, pingOnline bool) (panel.TunnelStatus, bool) {
	d.mu.Lock()
	eng := d.engines[t.Id]
	lastErr := d.lastErrors[t.Id]
	carriedUp := d.unsentUpload[t.Id]
	carriedDown := d.unsentDownload[t.Id]
	delete(d.unsentUpload, t.Id)
	delete(d.unsentDownload, t.Id)
	d.mu.Unlock()

	if eng == nil {
		probeStatus := "THROTTLED"
		if lastErr != "" {
			probeStatus = "ERROR: " + lastErr
		}
		return panel.TunnelStatus{
			TunnelId:      t.Id,
			Online:        false,
			TotalUpload:   carriedUp,
			TotalDownload: carriedDown,
			ProbeStatus:   probeStatus,
		}, true
	}

	deltaUpload, deltaDownload := eng.Stats.SnapshotDelta()
	deltaUpload += carriedUp
	deltaDownload += carriedDown

	isDirect := t.RelayConfig != nil && strings.ToLower(t.RelayConfig.Direction) == "direct"
	isDialer := (t.Role == "exit" && !isDirect) || (t.Role == "entry" && isDirect)
	hasPeerActivity := eng.Stats.PoolIdleConnections.Load() > 0 || eng.Stats.ActiveConnections.Load() > 0 || deltaUpload > 0 || deltaDownload > 0
	online := eng.IsAlive()
	if hasPeerActivity {
		online = true
	} else if isDialer {
		online = false
	}
	curUpBps := eng.Stats.CurrentUploadBps.Load()
	curDownBps := eng.Stats.CurrentDownloadBps.Load()
	latency := int(eng.Stats.LatencyMs.Load())
	if !hasPeerActivity {
		latency = 0
		curUpBps = 0
		curDownBps = 0
	} else if latency <= 0 {
		latency = pingLatency
	}
	lastProbeUp, lastProbeDown, probeStatus := eng.Stats.GetLastProbeResult()

	var samplePayload *panel.BandwidthSamplePayload
	d.samplesMu.Lock()
	if s, exists := d.pendingSamples[t.Id]; exists {
		samplePayload = s
		delete(d.pendingSamples, t.Id)
	}
	d.samplesMu.Unlock()

	if deltaUpload > 0 || deltaDownload > 0 {
		online = true
	}

	return panel.TunnelStatus{
		TunnelId:              t.Id,
		Online:                online,
		LatencyMs:             latency,
		TotalUpload:           deltaUpload,
		TotalDownload:         deltaDownload,
		CurrentUploadBps:      curUpBps,
		CurrentDownloadBps:    curDownBps,
		ActiveConnections:     eng.Stats.ActiveConnections.Load(),
		LastProbeUploadMbps:   lastProbeUp,
		LastProbeDownloadMbps: lastProbeDown,
		ProbeStatus:           probeStatus,
		ProbeSample:           samplePayload,
	}, true
}

func (d *RelayDriver) GetEngine(tunnelId int) *relay.Engine {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.engines[tunnelId]
}

// ApplyConfiguredMTU propagates a changed server-wide tunnel MTU to all running relay engines.
func (d *RelayDriver) ApplyConfiguredMTU(mtu int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, eng := range d.engines {
		if eng != nil {
			eng.ApplyServerMTU(mtu)
		}
	}
	for _, list := range d.extraEngines {
		for _, eng := range list {
			if eng != nil {
				eng.ApplyServerMTU(mtu)
			}
		}
	}
}
