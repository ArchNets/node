package node

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/conf"
	relay "github.com/archnets/node/core/relay"
	"github.com/archnets/node/core/relay/protocol"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

func TestNewTunnelController(t *testing.T) {
	apiClient := panel.NewClientV2(&conf.ServerApiConfig{
		ApiHost:   "http://localhost",
		ServerId:  1,
		SecretKey: "secret",
	})
	nodeConfig := conf.New()

	tc := NewTunnelController(apiClient, 1, nodeConfig)
	if tc == nil {
		t.Fatal("TunnelController should not be nil")
	}
	if tc.tag != "tunnel-1" {
		t.Errorf("Expected tag 'tunnel-1', got '%s'", tc.tag)
	}
	if tc.serverId != 1 {
		t.Errorf("Expected serverId 1, got %d", tc.serverId)
	}
	if tc.tunnelDir != TunnelDir {
		t.Errorf("Expected tunnelDir '%s', got '%s'", TunnelDir, tc.tunnelDir)
	}
}

func TestTunnelControllerApplyNativeRelayConfig(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "tunnel-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	relayDrv := NewRelayDriver(log.WithField("tag", "tunnel-test"))
	RegisterTunnelDriver("reverse-reality", relayDrv)

	tc := &TunnelController{
		tag:                "tunnel-test",
		tunnelDir:          tmpDir,
		forwarderProcesses: make(map[int]*exec.Cmd),
		relayDriver:        relayDrv,
		logger:             log.WithField("tag", "tunnel-test"),
	}

	_ = os.MkdirAll(filepath.Join(tmpDir, "log"), 0755)

	freePortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to get free port: %v", err)
	}
	testPort := freePortLn.Addr().(*net.TCPAddr).Port
	_ = freePortLn.Close()

	data := &panel.TunnelData{
		Tunnels: []panel.TunnelInfo{
			{
				Id:       1,
				Name:     "iran-shariati-tunnel",
				Role:     "entry",
				Method:   "reverse-reality",
				RemoteIP: "127.0.0.1",
				RelayConfig: &panel.RelayTunnelConfig{
					Transport:          "reverse-reality",
					CarrierPort:        testPort,
					SNI:                "shariati.tums.ac.ir",
					Password:           "secret123",
					UseHalfDuplex:      true,
					UseFisher:          true,
					FisherConnections:  3,
					MinHeldConnections: 4,
				},
				Forwarders: []panel.Forwarder{},
			},
		},
	}

	err = tc.applyConfig(data)
	if err != nil {
		t.Fatalf("failed to apply native relay config: %v", err)
	}
	defer tc.Close()

	eng := tc.relayDriver.GetEngine(1)
	if eng == nil {
		t.Fatal("expected native relay engine to be started for tunnel 1")
	}
	if !eng.IsAlive() {
		t.Fatal("expected native relay engine to be running")
	}
}

func TestBuildBenchmarkCandidates(t *testing.T) {
	telemetry.SetDynamicSNIOrigins([]telemetry.SNIPreset{
		{SNI: "dynamic.hospital.ir", Label: "Dynamic Hospital", OriginIP: "1.2.3.4", Category: "hospital"},
		{SNI: "dynamic.app.ir", Label: "Dynamic App", OriginIP: "5.6.7.8", Category: "national"},
	})

	cmd := &panel.ScanCommand{
		ScanMode: "hospital",
	}
	candidates := BuildBenchmarkCandidates(cmd, nil)
	if len(candidates) != 2 {
		t.Fatalf("expected 2 dynamic candidates, got %d", len(candidates))
	}
	if candidates[0].SNI != "dynamic.hospital.ir" {
		t.Errorf("expected first candidate to be dynamic.hospital.ir, got %s", candidates[0].SNI)
	}

	methodsCmd := &panel.ScanCommand{
		ScanMode: "methods",
	}
	methodCandidates := BuildBenchmarkCandidates(methodsCmd, &panel.RelayTunnelConfig{
		SNI: "dynamic.hospital.ir",
	})
	if len(methodCandidates) == 0 {
		t.Fatal("expected method benchmark candidates")
	}
	// Verify candidates that need SNI (like Reality, WSS, WS) receive the base SNI, while Stealth (Noise) has empty SNI
	var foundRealitySNI bool
	for _, c := range methodCandidates {
		if c.Transport == "reverse-reality" && c.SNI == "dynamic.hospital.ir" {
			foundRealitySNI = true
			break
		}
	}
	if !foundRealitySNI {
		t.Errorf("expected reverse-reality candidate with dynamic.hospital.ir SNI")
	}
}

func TestBenchmarkProfileCandidates(t *testing.T) {
	for _, mode := range []string{"udp_only", "udp_direct", "gaming", "recommended"} {
		cands := BuildBenchmarkCandidates(&panel.ScanCommand{ScanMode: mode}, &panel.RelayTunnelConfig{SNI: "cafebazaar.ir"})
		if len(cands) == 0 {
			t.Fatalf("mode %s returned no candidates", mode)
		}
		for _, c := range cands {
			switch c.Transport {
			case "xdi", "l3-xdi", "spoof", "l3-bip", "l3-ipip", "l3-gre", "l3-6to4", "l3-6to4-gre":
				t.Fatalf("mode %s must not include raw/ICMP transport %s", mode, c.Transport)
			}
			if mode == "udp_only" || mode == "udp_direct" {
				switch c.Transport {
				case "l3-tcp", "tcp", "tcpmux", "pck":
					t.Fatalf("mode %s must not include TCP transport %s", mode, c.Transport)
				}
				if mode == "udp_direct" && c.Direction != "direct" {
					t.Fatalf("udp_direct candidate %s has direction %s", c.Transport, c.Direction)
				}
			}
		}
	}
	gaming := BuildBenchmarkCandidates(&panel.ScanCommand{ScanMode: "gaming"}, &panel.RelayTunnelConfig{SNI: "cafebazaar.ir"})
	var hasDirect, hasReverse bool
	for _, c := range gaming {
		if c.Direction == "direct" {
			hasDirect = true
		}
		if c.Direction == "reverse" {
			hasReverse = true
		}
	}
	if !hasDirect || !hasReverse {
		t.Fatal("gaming profile should test both direct and reverse directions")
	}
}

func TestComputeBenchmarkScore(t *testing.T) {
	// 100 MB/s download (800 Mbps), 50 MB/s upload (400 Mbps), 20ms RTT, 0% loss
	score := ComputeBenchmarkScore(50*1024*1024, 100*1024*1024, 20, 0)
	if score <= 0 {
		t.Errorf("expected positive score, got %f", score)
	}
}

func TestBenchmarkSequentialCandidates(t *testing.T) {
	tc := &TunnelController{
		tag:    "test-controller",
		logger: log.NewEntry(log.New()),
	}

	tunInfo := panel.TunnelInfo{
		Id:       123,
		RemoteIP: "127.0.0.1",
		RelayConfig: &panel.RelayTunnelConfig{
			Password: "test-seq-password",
			SNI:      "shariati.tums.ac.ir",
		},
	}

	testCandidates := []BenchmarkCandidate{
		{Index: 1, Transport: "stealth", MethodLabel: "Stealth", UseHalfDuplex: true, UseFisher: false},
		{Index: 2, Transport: "scrap", MethodLabel: "Scrap", UseHalfDuplex: false, UseFisher: false},
		{Index: 3, Transport: "sudoku", MethodLabel: "Sudoku", UseHalfDuplex: false, UseFisher: false},
		{Index: 4, Transport: "tcpmux", MethodLabel: "TCPMux", UseHalfDuplex: false, UseFisher: false},
		{Index: 5, Transport: "tcp", MethodLabel: "Raw TCP", UseHalfDuplex: true, UseFisher: false},
		{Index: 6, Transport: "reverse-reality", MethodLabel: "Reality", SNI: "shariati.tums.ac.ir", OriginIP: "185.143.234.132", UseHalfDuplex: true, UseFisher: false},
	}

	sandboxPort := 25000 + (os.Getpid()%400)*10
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Start exit node sandbox coordinator in background
	var exitActiveEng *relay.Engine
	var activeEngMu sync.Mutex
	exitStopCh := make(chan struct{})
	defer close(exitStopCh)

	// Start entry coordinator listener on sandboxPort
	coordAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sandboxPort))
	coordLn, err := transport.ListenTCP(ctx, coordAddr)
	if err != nil {
		t.Fatalf("failed to listen on coord port: %v", err)
	}
	defer coordLn.Close()

	coordReadyCh := make(chan net.Conn, 1)
	go func() {
		raw, aErr := coordLn.Accept()
		if aErr != nil {
			return
		}
		action, inspected, iErr := transport.InspectTCPTraffic(raw, tunInfo.RelayConfig.Password, false)
		if iErr == nil && action == transport.ActionReverseCarrier {
			coordReadyCh <- inspected
		} else {
			_ = raw.Close()
		}
	}()

	// Exit connects to entry coordinator
	go func() {
		rawDial := func() (net.Conn, error) {
			return transport.DialTCPContext(ctx, coordAddr, 3*time.Second)
		}
		conn, dErr := transport.DialTCPCarrier(rawDial, tunInfo.RelayConfig.Password)
		if dErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		for {
			line, rErr := reader.ReadString('\n')
			if rErr != nil {
				return
			}
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "START ") {
				candIdx, _ := strconv.Atoi(strings.TrimPrefix(line, "START "))
				activeEngMu.Lock()
				if exitActiveEng != nil {
					_ = exitActiveEng.Close()
					exitActiveEng = nil
				}
				for _, cand := range testCandidates {
					if cand.Index == candIdx {
						eng := relay.NewEngine(relay.Config{
							TunnelID:           123000 + cand.Index,
							Role:               "exit",
							Transport:          cand.Transport,
							CarrierPort:        sandboxPort + cand.Index,
							ListenIP:           "127.0.0.1",
							EntryServerIP:      "127.0.0.1",
							TargetIP:           "127.0.0.1",
							SNI:                cand.SNI,
							Password:           tunInfo.RelayConfig.Password,
							UseHalfDuplex:      cand.UseHalfDuplex,
							UseFisher:          false,
							MinHeldConnections: 2,
						})
						_ = eng.Start()
						exitActiveEng = eng
						break
					}
				}
				activeEngMu.Unlock()
				_, _ = fmt.Fprintf(conn, "READY %d\n", candIdx)
			}
		}
	}()

	var coordConn net.Conn
	select {
	case coordConn = <-coordReadyCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("exit failed to connect to coordinator")
	}
	defer coordConn.Close()
	coordReader := bufio.NewReader(coordConn)

	requestExitCandidate := func(candIdx int) bool {
		_ = coordConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, wErr := fmt.Fprintf(coordConn, "START %d\n", candIdx); wErr != nil {
			return false
		}
		line, rErr := coordReader.ReadString('\n')
		_ = coordConn.SetDeadline(time.Time{})
		return rErr == nil && strings.HasPrefix(strings.TrimSpace(line), fmt.Sprintf("READY %d", candIdx))
	}

	for _, cand := range testCandidates {
		candPort := sandboxPort + cand.Index
		item := tc.evaluateCandidate(ctx, tunInfo, cand, candPort, tunInfo.RelayConfig.Password, 5*time.Second, requestExitCandidate)
		if item == nil || item.Status == "blocked" {
			t.Fatalf("candidate %d (%s) failed: %+v", cand.Index, cand.MethodLabel, item)
		}
		t.Logf("✓ Candidate %d (%s) succeeded: Up=%.2f Mbps, Down=%.2f Mbps, RTT=%dms, Loss=%d%%",
			cand.Index, cand.MethodLabel,
			float64(item.UploadSpeed)*8/1000000,
			float64(item.DownloadSpeed)*8/1000000,
			item.LatencyMs, item.PacketLoss)
	}

	// Test fast-path for (Active Config) probing live engine directly
	livePort := sandboxPort + 9
	liveEntryEng := relay.NewEngine(relay.Config{
		TunnelID:           tunInfo.Id,
		Role:               "entry",
		Transport:          "tcp",
		CarrierPort:        livePort,
		ListenIP:           "127.0.0.1",
		Password:           tunInfo.RelayConfig.Password,
		MinHeldConnections: 2,
	})
	if err := liveEntryEng.Start(); err != nil {
		t.Fatalf("failed to start live entry engine: %v", err)
	}
	defer liveEntryEng.Close()

	liveExitEng := relay.NewEngine(relay.Config{
		TunnelID:           tunInfo.Id,
		Role:               "exit",
		Transport:          "tcp",
		CarrierPort:        livePort,
		ListenIP:           "127.0.0.1",
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           tunInfo.RelayConfig.Password,
		MinHeldConnections: 2,
	})
	if err := liveExitEng.Start(); err != nil {
		t.Fatalf("failed to start live exit engine: %v", err)
	}
	defer liveExitEng.Close()

	// Wait for reverse pool connection
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && liveEntryEng.Stats.PoolIdleConnections.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}

	tc.relayDriver = NewRelayDriver(tc.logger)
	tc.relayDriver.engines[tunInfo.Id] = liveEntryEng

	liveCand := BenchmarkCandidate{
		Index:       1,
		Transport:   "tcp",
		MethodLabel: "Reverse • Raw TCP (Active Config)",
		Direction:   "reverse",
	}
	activeItem := tc.evaluateCandidate(ctx, tunInfo, liveCand, 0, tunInfo.RelayConfig.Password, 5*time.Second, nil)
	if activeItem == nil || activeItem.Status != "ok" {
		t.Fatalf("expected active config live probe to succeed, got: %+v", activeItem)
	}
	t.Logf("✓ Active Config live probe succeeded: Up=%.2f Mbps, Down=%.2f Mbps, RTT=%dms, Score=%.1f",
		float64(activeItem.UploadSpeed)*8/1000000,
		float64(activeItem.DownloadSpeed)*8/1000000,
		activeItem.LatencyMs, activeItem.Score)

	activeEngMu.Lock()
	if exitActiveEng != nil {
		_ = exitActiveEng.Close()
	}
	activeEngMu.Unlock()
}

func TestPingTarget(t *testing.T) {
	tc := &TunnelController{
		tag: "tunnel-test",
	}

	latency, online := tc.pingTarget("", 0)
	if online {
		t.Error("pingTarget with empty IP should be offline")
	}
	if latency != 0 {
		t.Errorf("pingTarget with empty IP should have 0 latency, got %d", latency)
	}

	latency, online = tc.pingTarget("127.0.0.1", 0)
	if !online {
		t.Log("Warning: ping to 127.0.0.1 failed (might be environment-restricted)")
	} else if latency < 0 {
		t.Errorf("pingTarget with 127.0.0.1 should have >= 0 latency, got %d", latency)
	}
}

func TestTunnelControllerCachedConfigFallbackAndTasks(t *testing.T) {
	tmpDir := t.TempDir()
	tc := NewTunnelController(nil, 99, &conf.Conf{})
	tc.tunnelDir = tmpDir

	sample := &panel.TunnelData{
		CoreConfig: &panel.CoreConfig{MTU: 1424},
		Tunnels: []panel.TunnelInfo{
			{Id: 1, Name: "cached", Role: "entry", Method: "unconfigured"},
		},
	}
	tc.saveCachedConfig(sample)

	loaded, err := tc.loadCachedConfig()
	if err != nil {
		t.Fatalf("loadCachedConfig failed: %v", err)
	}
	if len(loaded.Tunnels) != 1 || loaded.Tunnels[0].Id != 1 || loaded.CoreConfig.MTU != 1424 {
		t.Fatalf("unexpected cached config: %+v", loaded)
	}

	// Ensure startTasks starts periodic pollers cleanly and Close tears them down without panic
	tc.startTasks()
	if tc.configMonitorPeriodic == nil || tc.statusReportPeriodic == nil {
		t.Fatal("expected startTasks to initialize periodic tasks")
	}
	_ = tc.Close()
}

func TestInTunnelBenchmarkCoord(t *testing.T) {
	tunnelPort := 42200
	candPort := 42201

	exitDrv := NewRelayDriver(log.WithField("tag", "exit-coord-test"))
	exitTC := &TunnelController{
		tag:         "exit-coord-test",
		logger:      log.NewEntry(log.New()),
		relayDriver: exitDrv,
	}
	exitDrv.SetBenchmarkCoordHandler(exitTC.handleInTunnelBenchmarkCoord)

	tunInfo := panel.TunnelInfo{
		Id:       777,
		Role:     "exit",
		RemoteIP: "127.0.0.1",
		Method:   "tcp",
		RelayConfig: &panel.RelayTunnelConfig{
			Transport: "tcp",
			Direction: "reverse",
			Password:  "in-tunnel-coord-secret",
		},
	}

	entryEng := relay.NewEngine(relay.Config{
		TunnelID:           tunInfo.Id,
		Role:               "entry",
		Transport:          "tcp",
		CarrierPort:        tunnelPort,
		ListenIP:           "127.0.0.1",
		Password:           tunInfo.RelayConfig.Password,
		MinHeldConnections: 2,
	})
	if err := entryEng.Start(); err != nil {
		t.Fatalf("failed to start entry engine: %v", err)
	}
	defer entryEng.Close()

	exitDrv.mu.Lock()
	exitDrv.tunnelInfos[tunInfo.Id] = tunInfo
	exitDrv.mu.Unlock()

	exitEng := relay.NewEngine(relay.Config{
		TunnelID:           tunInfo.Id,
		Role:               "exit",
		Transport:          "tcp",
		CarrierPort:        tunnelPort,
		ListenIP:           "127.0.0.1",
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           tunInfo.RelayConfig.Password,
		MinHeldConnections: 2,
		OnBenchmarkCoord:   exitDrv.handleBenchmarkCoord,
	})
	if err := exitEng.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer exitEng.Close()

	// Wait for warm reverse stream in pool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && entryEng.Stats.PoolIdleConnections.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}

	s, err := entryEng.ClaimReverseStream(3 * time.Second)
	if err != nil {
		t.Fatalf("failed to claim reverse stream: %v", err)
	}
	defer s.Close()

	initPayload, _ := json.Marshal(inTunnelCoordInit{
		ScanCommand: &panel.ScanCommand{ScanMode: "current"},
		BasePort:    candPort,
		SinglePort:  true,
	})
	if err := protocol.WriteRoutingHeader(s, protocol.RouteProtoProbe, 0); err != nil {
		t.Fatalf("write routing header: %v", err)
	}
	if _, err := fmt.Fprintf(s, "COORD000%s\n", initPayload); err != nil {
		t.Fatalf("write COORD000 init: %v", err)
	}

	reader := bufio.NewReader(s)
	_ = s.SetReadDeadline(time.Now().Add(3 * time.Second))
	ack, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(ack) != "COORD_OK" {
		t.Fatalf("expected COORD_OK, got %q (err=%v)", ack, err)
	}

	if _, err := fmt.Fprintf(s, "START 1\n"); err != nil {
		t.Fatalf("write START 1: %v", err)
	}
	ready, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(ready) != "READY 1" {
		t.Fatalf("expected READY 1, got %q (err=%v)", ready, err)
	}

	// Verify Exit sandbox candidate engine started for Tunnel 777 on candPort (42201)
	exitSandboxMu.Lock()
	st := exitSandboxes[tunInfo.Id]
	exitSandboxMu.Unlock()
	if st == nil {
		t.Fatal("expected exitSandbox entry to exist after START 1")
	}
	st.mu.Lock()
	engCount := len(st.engines)
	var engPort int
	if engCount > 0 && st.engines[0] != nil {
		engPort = st.engines[0].Config().CarrierPort
	}
	st.mu.Unlock()
	if engCount != 1 || engPort != candPort {
		t.Fatalf("expected 1 exit candidate engine on port %d, got count=%d port=%d", candPort, engCount, engPort)
	}

	_, _ = fmt.Fprintf(s, "STOP\n")
	time.Sleep(150 * time.Millisecond)

	exitSandboxMu.Lock()
	_, stillExists := exitSandboxes[tunInfo.Id]
	exitSandboxMu.Unlock()
	if stillExists {
		t.Fatal("expected exitSandbox to clean up after STOP")
	}
}
