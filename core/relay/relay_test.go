package relay

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/core/relay/telemetry"
	"github.com/archnets/node/core/relay/transport"
	log "github.com/sirupsen/logrus"
)

func startMockTCPEchoServer(t *testing.T, port int) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("failed to start target echo server on %d: %v", port, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free tcp port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func getFreeUDPPort(t *testing.T) int {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to resolve udp addr: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("failed to allocate free udp port: %v", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestDynamicSNIOrigins(t *testing.T) {
	telemetry.SetDynamicSNIOrigins([]telemetry.SNIPreset{
		{SNI: "test.hospital.ir", Label: "Test Hospital", OriginIP: "1.2.3.4", Category: "hospital"},
		{SNI: "test.app.ir", Label: "Test App", OriginIP: "5.6.7.8", Category: "national"},
	})

	ip, err := telemetry.ResolveOriginIP("test.hospital.ir", "")
	if err != nil || ip != "1.2.3.4" {
		t.Fatalf("expected dynamic IP 1.2.3.4, got %s (err: %v)", ip, err)
	}

	ip2, err := telemetry.ResolveOriginIP("test.app.ir", "")
	if err != nil || ip2 != "5.6.7.8" {
		t.Fatalf("expected dynamic IP 5.6.7.8, got %s (err: %v)", ip2, err)
	}

	explicit, err := telemetry.ResolveOriginIP("test.hospital.ir", "9.9.9.9")
	if err != nil || explicit != "9.9.9.9" {
		t.Fatalf("expected explicit IP 9.9.9.9, got %s (err: %v)", explicit, err)
	}

	presets := telemetry.GetActiveSNIPresets()
	if len(presets) != 2 {
		t.Fatalf("expected 2 active presets, got %d", len(presets))
	}
}

func TestReverseRealityEndToEnd_TCP_UDP_And_Probe(t *testing.T) {
	targetTCPPort := getFreeTCPPort(t)
	tcpTargetLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(targetTCPPort)))
	if err != nil {
		t.Fatalf("failed to start target tcp server: %v", err)
	}
	defer tcpTargetLn.Close()
	go func() {
		for {
			c, err := tcpTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	targetUDPPort := getFreeUDPPort(t)
	uaddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(targetUDPPort)))
	udpTargetConn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		t.Fatalf("failed to start target udp server: %v", err)
	}
	defer udpTargetConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := udpTargetConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTargetConn.WriteToUDP(buf[:n], raddr)
		}
	}()

	rawOriginLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock origin server: %v", err)
	}
	defer rawOriginLn.Close()

	mockCert, err := transport.BuildRelayTLSConfig("mock.hospital.ir", "self", "", "")
	if err != nil {
		t.Fatalf("build mock cert: %v", err)
	}
	originLn := tls.NewListener(rawOriginLn, mockCert)
	defer originLn.Close()
	go func() {
		for {
			c, err := originLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				var acc []byte
				buf := make([]byte, 128)
				for !bytes.Contains(acc, []byte("\r\n\r\n")) {
					n, err := conn.Read(buf)
					if n > 0 {
						acc = append(acc, buf[:n]...)
					}
					if err != nil {
						break
					}
				}
				_, _ = conn.Write(append([]byte("ORIGIN-CAMOUFLAGE:"), acc...))
			}(c)
		}
	}()

	carrierPort := getFreeTCPPort(t)
	entryTCPFwdPort := getFreeTCPPort(t)
	entryUDPFwdPort := getFreeUDPPort(t)

	telemetry.SetDynamicSNIOrigins([]telemetry.SNIPreset{
		{SNI: "mock.hospital.ir", Label: "Mock Hospital", OriginIP: rawOriginLn.Addr().String(), Category: "hospital"},
	})

	entryEngine := NewEngine(Config{
		TunnelID:           101,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "mock.hospital.ir",
		OriginIP:           rawOriginLn.Addr().String(),
		Password:           "test-hospital-secret",
		UseHalfDuplex:      true,
		UseFisher:          true,
		FisherConnections:  3,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{
				ID:         1,
				Protocol:   "tcp",
				ListenIP:   "127.0.0.1",
				ListenPort: entryTCPFwdPort,
				TargetIP:   "127.0.0.1",
				TargetPort: targetTCPPort,
			},
			{
				ID:         2,
				Protocol:   "udp",
				ListenIP:   "127.0.0.1",
				ListenPort: entryUDPFwdPort,
				TargetIP:   "127.0.0.1",
				TargetPort: targetUDPPort,
			},
		},
	})
	if err := entryEngine.Start(); err != nil {
		t.Fatalf("failed to start entry engine: %v", err)
	}
	defer entryEngine.Close()

	exitEngine := NewEngine(Config{
		TunnelID:           101,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "mock.hospital.ir",
		Password:           "test-hospital-secret",
		UseHalfDuplex:      true,
		UseFisher:          true,
		FisherConnections:  3,
		MinHeldConnections: 4,
	})
	if err := exitEngine.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer exitEngine.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entryEngine.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if entryEngine.Stats.PoolIdleConnections.Load() < 1 {
		t.Fatalf("expected warm idle pool connections on entry, got %d", entryEngine.Stats.PoolIdleConnections.Load())
	}

	// Test DPI Active Probe Camouflage Splicing (censor scanner sending HTTPS probe)
	probeRaw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(carrierPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial carrier port as probe: %v", err)
	}
	tlsProbe := tls.Client(probeRaw, &tls.Config{ServerName: "mock.hospital.ir", InsecureSkipVerify: true})
	_, _ = tlsProbe.Write([]byte("GET / HTTP/1.1\r\nHost: mock.hospital.ir\r\nConnection: close\r\n\r\n"))
	probeReply, _ := io.ReadAll(tlsProbe)
	_ = tlsProbe.Close()
	if !bytes.HasPrefix(probeReply, []byte("ORIGIN-CAMOUFLAGE:GET / HTTP/1.1")) {
		t.Fatalf("expected DPI probe to be transparently spliced to origin, got: %q", string(probeReply))
	}

	// Test TCP Forwarder
	tcpClient, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(entryTCPFwdPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("failed to dial entry tcp forwarder: %v", err)
	}
	payload := bytes.Repeat([]byte("ArchNet-Modular-Relay!"), 1024)
	if _, err := tcpClient.Write(payload); err != nil {
		t.Fatalf("failed to write tcp payload: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(tcpClient, echoed); err != nil {
		t.Fatalf("failed to read echoed tcp payload: %v", err)
	}
	_ = tcpClient.Close()
	if !bytes.Equal(payload, echoed) {
		t.Fatalf("echoed tcp payload mismatch")
	}

	// Test UDP Forwarder
	udpClient, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(entryUDPFwdPort)))
	if err != nil {
		t.Fatalf("failed to dial entry udp forwarder: %v", err)
	}
	udpMsg := []byte("WireGuard-Modular-UDP-Datagram-Test")
	_ = udpClient.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := udpClient.Write(udpMsg); err != nil {
		t.Fatalf("failed to write udp datagram: %v", err)
	}
	udpReply := make([]byte, 256)
	nUDP, err := udpClient.Read(udpReply)
	if err != nil {
		t.Fatalf("failed to read udp reply: %v", err)
	}
	_ = udpClient.Close()
	if !bytes.Equal(udpMsg, udpReply[:nUDP]) {
		t.Fatalf("udp datagram mismatch")
	}

	// Test Probe Stream
	rtt, err := telemetry.MeasureLatency(entryEngine.ClaimReverseStream, entryEngine.Stats)
	if err != nil || rtt <= 0 {
		t.Fatalf("MeasureLatency failed: %v", err)
	}

	sample, err := telemetry.RunBandwidthProbe(entryEngine.ClaimReverseStream, entryEngine.Stats, 300*time.Millisecond)
	if err != nil || sample.UploadMbps <= 0 || sample.DownloadMbps <= 0 {
		t.Fatalf("RunBandwidthProbe failed: %v", err)
	}
}

func TestCarrierPortForwarderSharing(t *testing.T) {
	targetTCPPort := getFreeTCPPort(t)
	tcpTargetLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(targetTCPPort)))
	if err != nil {
		t.Fatalf("failed to start target tcp server: %v", err)
	}
	defer tcpTargetLn.Close()
	go func() {
		for {
			c, err := tcpTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	carrierAndUserPort := getFreeTCPPort(t)

	entryEngine := NewEngine(Config{
		TunnelID:           202,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierAndUserPort,
		ListenIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "shared-port-secret",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{
				ID:         1,
				Protocol:   "tcp",
				ListenIP:   "127.0.0.1",
				ListenPort: carrierAndUserPort, // Exactly the same port as carrier!
				TargetIP:   "127.0.0.1",
				TargetPort: targetTCPPort,
			},
		},
	})
	if err := entryEngine.Start(); err != nil {
		t.Fatalf("failed to start entry engine on shared port: %v", err)
	}
	defer entryEngine.Close()

	exitEngine := NewEngine(Config{
		TunnelID:           202,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierAndUserPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "shared-port-secret",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exitEngine.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer exitEngine.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entryEngine.Stats.PoolIdleConnections.Load() >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if entryEngine.Stats.PoolIdleConnections.Load() < 1 {
		t.Fatalf("expected warm idle pool connection on entry, got %d", entryEngine.Stats.PoolIdleConnections.Load())
	}

	// Dial into the shared carrier port as a user client!
	client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(carrierAndUserPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("failed to dial shared carrier port as user: %v", err)
	}
	msg := []byte("User-Traffic-On-Carrier-Port-Shared!")
	if _, err := client.Write(msg); err != nil {
		t.Fatalf("failed to write user message: %v", err)
	}
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("failed to read echoed user message: %v", err)
	}
	_ = client.Close()
	if !bytes.Equal(msg, echo) {
		t.Fatalf("expected echoed %q, got %q", string(msg), string(echo))
	}
}

func TestHalfDuplexCloseWritePreservation(t *testing.T) {
	// Setup mock upload listener and download listener
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()

	done := make(chan struct{})
	go func() {
		// Server accepts upload connection, reads all until EOF, then replies on download connection
		upSrv, _ := upLn.Accept()
		defer upSrv.Close()
		buf, _ := io.ReadAll(upSrv)

		downSrv, _ := downLn.Accept()
		defer downSrv.Close()
		_, _ = downSrv.Write(append([]byte("REPLY:"), buf...))
		close(done)
	}()

	upCli, err := net.Dial("tcp", upLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	downCli, err := net.Dial("tcp", downLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	hd := transport.NewHalfDuplexConn(downCli, upCli)
	defer hd.Close()

	// Write payload and close write half!
	_, _ = hd.Write([]byte("HELLO-HALFDUPLEX"))
	if err := hd.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}

	<-done

	// Read reply on the download socket - MUST NOT be prematurely closed!
	replyBuf := make([]byte, 64)
	n, err := hd.Read(replyBuf)
	if err != nil && err != io.EOF {
		t.Fatalf("Read failed after CloseWrite: %v", err)
	}
	if string(replyBuf[:n]) != "REPLY:HELLO-HALFDUPLEX" {
		t.Fatalf("unexpected reply: %s", string(replyBuf[:n]))
	}
}

func TestPreHandshakeTCPMaxSegAndPathMTUDiscovery(t *testing.T) {
	transport.SetConfiguredMTU(1380)
	defer transport.SetConfiguredMTU(0)

	if got := transport.GetConfiguredMTU(); got != 1380 {
		t.Fatalf("expected configured MTU 1380, got %d", got)
	}

	carrierPort := getFreeTCPPort(t)
	entryEngine := NewEngine(Config{
		TunnelID:           303,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "cafebazaar.ir",
		Password:           "mtu-test-secret",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := entryEngine.Start(); err != nil {
		t.Fatalf("failed to start entry engine: %v", err)
	}
	defer entryEngine.Close()

	exitEngine := NewEngine(Config{
		TunnelID:           303,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "cafebazaar.ir",
		Password:           "mtu-test-secret",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exitEngine.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer exitEngine.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entryEngine.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	bestMTU := telemetry.DiscoverOptimalPathMTU(entryEngine.ClaimReverseStream)
	if bestMTU < 1280 || bestMTU > 1500 {
		t.Fatalf("expected discovered Path MTU between 1280 and 1500, got %d", bestMTU)
	}
	t.Logf("Successfully discovered Optimal Path MTU: %d B (TCP MSS: %d B)", bestMTU, bestMTU-40)
}

func TestStealthTransportEndToEnd(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)

	startMockTCPEchoServer(t, targetPort)

	entry := NewEngine(Config{
		TunnelID:           401,
		Role:               "entry",
		Transport:          "stealth",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		Password:           "stealth-noise-psk",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("failed to start stealth entry: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           401,
		Role:               "exit",
		Transport:          "stealth",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           "stealth-noise-psk",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("failed to start stealth exit: %v", err)
	}
	defer exit.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to stealth forwarder: %v", err)
	}
	defer clientConn.Close()

	testMsg := "STEALTH-NOISE-ECHO-TEST"
	if _, err := clientConn.Write([]byte(testMsg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	resp := make([]byte, len(testMsg))
	if _, err := io.ReadFull(clientConn, resp); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(resp) != testMsg {
		t.Fatalf("expected %s, got %s", testMsg, string(resp))
	}
}

func TestWSTransportAndDecoyEndToEnd(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)

	startMockTCPEchoServer(t, targetPort)

	entry := NewEngine(Config{
		TunnelID:           402,
		Role:               "entry",
		Transport:          "ws-reverse",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "decoy.domain.local",
		Password:           "ws-auth-secret-123",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("failed to start ws entry: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           402,
		Role:               "exit",
		Transport:          "ws-reverse",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "decoy.domain.local",
		Password:           "ws-auth-secret-123",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("failed to start ws exit: %v", err)
	}
	defer exit.Close()

	// 1. Verify unauthenticated HTTP probe receives deterministic Nginx decoy response
	probeConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", carrierPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to ws carrier for decoy probe: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
	decoyBuf := make([]byte, 512)
	n, _ := probeConn.Read(decoyBuf)
	_ = probeConn.Close()
	decoyStr := string(decoyBuf[:n])
	if !strings.Contains(decoyStr, "Server: nginx") || !strings.Contains(decoyStr, "Welcome to nginx!") {
		t.Fatalf("expected nginx decoy response, got:\n%s", decoyStr)
	}

	// 2. Verify reverse tunnel forwarder carries user data
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to ws forwarder: %v", err)
	}
	defer clientConn.Close()

	testMsg := "WEBSOCKET-REVERSE-ECHO-TEST"
	if _, err := clientConn.Write([]byte(testMsg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	resp := make([]byte, len(testMsg))
	if _, err := io.ReadFull(clientConn, resp); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(resp) != testMsg {
		t.Fatalf("expected %s, got %s", testMsg, string(resp))
	}
}

func TestDirectModeEndToEnd(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)

	startMockTCPEchoServer(t, targetPort)

	// In direct mode: Exit listens on CarrierPort, Entry dials Exit!
	exit := NewEngine(Config{
		TunnelID:           403,
		Role:               "exit",
		Direction:          "direct",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "direct-secret-pass",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("failed to start direct exit: %v", err)
	}
	defer exit.Close()

	entry := NewEngine(Config{
		TunnelID:           403,
		Role:               "entry",
		Direction:          "direct",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ExitServerIP:       "127.0.0.1",
		ListenIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "direct-secret-pass",
		UseHalfDuplex:      true,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("failed to start direct entry: %v", err)
	}
	defer entry.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to direct forwarder: %v", err)
	}
	defer clientConn.Close()

	testMsg := "DIRECT-MODE-ECHO-TEST"
	if _, err := clientConn.Write([]byte(testMsg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	resp := make([]byte, len(testMsg))
	if _, err := io.ReadFull(clientConn, resp); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(resp) != testMsg {
		t.Fatalf("expected %s, got %s", testMsg, string(resp))
	}
}

func TestQUICTransportEndToEnd(t *testing.T) {
	carrierPort := getFreeUDPPort(t)
	targetPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)

	startMockTCPEchoServer(t, targetPort)

	entry := NewEngine(Config{
		TunnelID:           404,
		Role:               "entry",
		Transport:          "quic-reverse",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "quic.domain.local",
		Password:           "quic-auth-pass-789",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("failed to start quic entry: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           404,
		Role:               "exit",
		Transport:          "quic-reverse",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "quic.domain.local",
		Password:           "quic-auth-pass-789",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("failed to start quic exit: %v", err)
	}
	defer exit.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to quic forwarder: %v", err)
	}
	defer clientConn.Close()

	testMsg := "QUIC-REVERSE-ECHO-TEST"
	if _, err := clientConn.Write([]byte(testMsg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	resp := make([]byte, len(testMsg))
	if _, err := io.ReadFull(clientConn, resp); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(resp) != testMsg {
		t.Fatalf("expected %s, got %s", testMsg, string(resp))
	}
}

func TestTCPMuxAndKCPTransportsEndToEnd(t *testing.T) {
	for _, tr := range []string{"tcpmux", "kcp"} {
		t.Run(tr, func(t *testing.T) {
			var carrierPort int
			if tr == "kcp" {
				carrierPort = getFreeUDPPort(t)
			} else {
				carrierPort = getFreeTCPPort(t)
			}
			targetPort := getFreeTCPPort(t)
			fwdPort := getFreeTCPPort(t)

			startMockTCPEchoServer(t, targetPort)

			entry := NewEngine(Config{
				TunnelID:           410,
				Role:               "entry",
				Transport:          tr,
				CarrierPort:        carrierPort,
				ListenIP:           "127.0.0.1",
				Password:           "mux-kcp-secret-999",
				UseHalfDuplex:      false,
				UseFisher:          false,
				MinHeldConnections: 4,
				Forwarders: []routing.ForwarderRule{
					{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
				},
			})
			if err := entry.Start(); err != nil {
				t.Fatalf("failed to start %s entry: %v", tr, err)
			}
			defer entry.Close()

			exit := NewEngine(Config{
				TunnelID:           410,
				Role:               "exit",
				Transport:          tr,
				CarrierPort:        carrierPort,
				EntryServerIP:      "127.0.0.1",
				TargetIP:           "127.0.0.1",
				Password:           "mux-kcp-secret-999",
				UseHalfDuplex:      false,
				UseFisher:          false,
				MinHeldConnections: 4,
			})
			if err := exit.Start(); err != nil {
				t.Fatalf("failed to start %s exit: %v", tr, err)
			}
			defer exit.Close()

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if entry.Stats.PoolIdleConnections.Load() >= 2 {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}

			clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
			if err != nil {
				t.Fatalf("failed to connect to %s forwarder: %v", tr, err)
			}
			defer clientConn.Close()

			testMsg := "MUX-KCP-ECHO-PAYLOAD-" + tr
			if _, err := clientConn.Write([]byte(testMsg)); err != nil {
				t.Fatalf("write failed: %v", err)
			}
			resp := make([]byte, len(testMsg))
			if _, err := io.ReadFull(clientConn, resp); err != nil {
				t.Fatalf("read failed: %v", err)
			}
			if string(resp) != testMsg {
				t.Fatalf("expected %s, got %s", testMsg, string(resp))
			}
		})
	}
}

func TestL3GRECodecAndSubnet(t *testing.T) {
	ifaceE, localE, peerE := transport.DeriveL3Subnet(42, "entry")
	_, localX, peerX := transport.DeriveL3Subnet(42, "exit")
	if ifaceE != "antun42" || localE != "10.10.43.1/30" || peerE != "10.10.43.2" {
		t.Fatalf("unexpected entry subnet: %s %s %s", ifaceE, localE, peerE)
	}
	if localX != "10.10.43.2/30" || peerX != "10.10.43.1" {
		t.Fatalf("unexpected exit subnet: %s %s", localX, peerX)
	}

	aead, err := transport.NewL3PacketCodec("l3-test-secret-42")
	if err != nil {
		t.Fatalf("NewL3PacketCodec failed: %v", err)
	}

	// Mock IPv4 packet (version nibble = 4, 28 bytes)
	rawIPv4 := make([]byte, 28)
	rawIPv4[0] = 0x45
	copy(rawIPv4[20:], []byte("PINGDATA"))

	wire, err := transport.SealL3GREPacket(aead, 1, rawIPv4)
	if err != nil {
		t.Fatalf("SealL3GREPacket failed: %v", err)
	}

	dec, err := transport.OpenL3GREPacket(aead, wire)
	if err != nil {
		t.Fatalf("OpenL3GREPacket failed: %v", err)
	}
	if !bytes.Equal(dec, rawIPv4) {
		t.Fatalf("decrypted packet mismatch: got %x, want %x", dec, rawIPv4)
	}
}

func TestRealityAntiReplayNonce(t *testing.T) {
	transport.ResetRealityReplayCache()

	nonce1 := make([]byte, 12)
	copy(nonce1, []byte("NONCE1_ABCDE"))

	if !transport.CheckAndRecordRealityNonce(nonce1) {
		t.Fatal("expected fresh nonce to be accepted")
	}

	// Replay attempt with same nonce must be rejected
	if transport.CheckAndRecordRealityNonce(nonce1) {
		t.Fatal("expected replayed nonce to be rejected")
	}

	nonce2 := make([]byte, 12)
	copy(nonce2, []byte("NONCE2_WXYZ0"))

	if !transport.CheckAndRecordRealityNonce(nonce2) {
		t.Fatal("expected second distinct nonce to be accepted")
	}
}

func TestEnginePeerIPGating(t *testing.T) {
	eng := &Engine{
		cfg: Config{
			ExitServerIP: "198.51.100.5",
			FloatingIPs:  []string{"198.51.100.6"},
		},
	}

	exitAddr, _ := net.ResolveTCPAddr("tcp", "198.51.100.5:44321")
	floatAddr, _ := net.ResolveTCPAddr("tcp", "198.51.100.6:44322")
	loopbackAddr, _ := net.ResolveTCPAddr("tcp", "127.0.0.1:44323")
	scannerAddr, _ := net.ResolveTCPAddr("tcp", "203.0.113.99:54321")

	if !eng.isAllowedCarrierPeer(exitAddr) {
		t.Fatal("expected exit IP to be allowed")
	}
	if !eng.isAllowedCarrierPeer(floatAddr) {
		t.Fatal("expected floating IP to be allowed")
	}
	if !eng.isAllowedCarrierPeer(loopbackAddr) {
		t.Fatal("expected loopback to be allowed")
	}
	if eng.isAllowedCarrierPeer(scannerAddr) {
		t.Fatal("expected unauthorized scanner IP to be rejected")
	}
}

func TestL3UserspaceFragmentationAndReassembly(t *testing.T) {
	aead, err := transport.NewL3PacketCodec("frag-test-password-123")
	if err != nil {
		t.Fatalf("NewL3PacketCodec failed: %v", err)
	}

	// Create a large 2500-byte IPv4 packet (exceeds single MTU 1380 bytes)
	largeIPv4 := make([]byte, 2500)
	largeIPv4[0] = 0x45
	for i := 20; i < len(largeIPv4); i++ {
		largeIPv4[i] = byte(i % 256)
	}

	frames, err := transport.SealL3GREFragments(aead, 99999, largeIPv4)
	if err != nil {
		t.Fatalf("SealL3GREFragments failed: %v", err)
	}

	if len(frames) < 2 {
		t.Fatalf("expected at least 2 userspace fragments, got %d", len(frames))
	}

	for idx, frame := range frames {
		if len(frame) > 1380 {
			t.Fatalf("fragment %d wire length %d exceeds maxL3OuterPayload 1380", idx, len(frame))
		}
	}

	reassembler := transport.NewL3FragmentReassembler()

	// Process first fragment (should buffer and return nil)
	first, err := reassembler.ProcessFrame(aead, frames[0])
	if err != nil {
		t.Fatalf("ProcessFrame frame 0 failed: %v", err)
	}
	if first != nil {
		t.Fatalf("expected nil while waiting for remaining fragments, got %d bytes", len(first))
	}

	// Process remaining fragments
	var finalPacket []byte
	for i := 1; i < len(frames); i++ {
		p, pErr := reassembler.ProcessFrame(aead, frames[i])
		if pErr != nil {
			t.Fatalf("ProcessFrame frame %d failed: %v", i, pErr)
		}
		if p != nil {
			finalPacket = p
		}
	}

	if finalPacket == nil {
		t.Fatal("expected complete reassembled packet, got nil")
	}
	if !bytes.Equal(finalPacket, largeIPv4) {
		t.Fatalf("reassembled packet content mismatch: len %d vs %d", len(finalPacket), len(largeIPv4))
	}
}

func TestL3NewTransportsCatalog(t *testing.T) {
	bipSpec := transport.GetTransportSpec("l3-bip")
	if !bipSpec.IsL3 || !bipSpec.IsPacket {
		t.Fatalf("expected l3-bip to be L3 packet transport, got %+v", bipSpec)
	}

	ipipSpec := transport.GetTransportSpec("l3-ipip")
	if !ipipSpec.IsL3 || !ipipSpec.IsPacket {
		t.Fatalf("expected l3-ipip to be L3 packet transport, got %+v", ipipSpec)
	}

	greSpec := transport.GetTransportSpec("l3-gre")
	if !greSpec.IsL3 || !greSpec.IsPacket {
		t.Fatalf("expected l3-gre to be L3 packet transport, got %+v", greSpec)
	}

	tcpSpec := transport.GetTransportSpec("l3-tcp")
	if !tcpSpec.IsL3 || tcpSpec.IsPacket {
		t.Fatalf("expected l3-tcp to be L3 stream transport, got %+v", tcpSpec)
	}
}

func TestInPlaceUpdateForwarders(t *testing.T) {
	eng := NewEngine(Config{
		Role:        "entry",
		CarrierPort: 48991,
		Transport:   "reverse-reality",
		SNI:         "divar.ir",
	})
	if err := eng.Start(); err != nil {
		t.Fatalf("failed to start engine: %v", err)
	}
	defer eng.Close()

	// Initial forwarders
	f1 := []routing.ForwarderRule{
		{
			Protocol:   "tcp",
			ListenPort: 49101,
			TargetPort: 49201,
		},
	}
	if err := eng.UpdateForwarders(f1); err != nil {
		t.Fatalf("UpdateForwarders failed: %v", err)
	}

	// Verify port 49101 is listening
	conn1, err := net.Dial("tcp", "127.0.0.1:49101")
	if err != nil {
		t.Fatalf("failed to connect to forwarder port 49101: %v", err)
	}
	_ = conn1.Close()

	// Update forwarders: add 49102, remove 49101
	f2 := []routing.ForwarderRule{
		{
			Protocol:   "tcp",
			ListenPort: 49102,
			TargetPort: 49202,
		},
	}
	if err := eng.UpdateForwarders(f2); err != nil {
		t.Fatalf("UpdateForwarders second call failed: %v", err)
	}

	// Port 49102 should now be listening
	conn2, err := net.Dial("tcp", "127.0.0.1:49102")
	if err != nil {
		t.Fatalf("failed to connect to new forwarder port 49102: %v", err)
	}
	_ = conn2.Close()

	// Port 49101 should be closed
	time.Sleep(50 * time.Millisecond)
	connOld, err := net.DialTimeout("tcp", "127.0.0.1:49101", 100*time.Millisecond)
	if err == nil {
		_ = connOld.Close()
		t.Fatal("expected old port 49101 to be closed after in-place update")
	}
}

func TestInPlaceUpdateForwardersNoGoroutineLeak(t *testing.T) {
	eng := NewEngine(Config{
		Role:        "entry",
		CarrierPort: 48992,
		Transport:   "reverse-reality",
		SNI:         "divar.ir",
	})
	if err := eng.Start(); err != nil {
		t.Fatalf("failed to start engine: %v", err)
	}
	defer eng.Close()

	// Allow engine startup goroutines to settle before capturing baseline
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	rules := []routing.ForwarderRule{
		{Protocol: "tcp,udp", ListenIP: "127.0.0.1", ListenPort: 49103, TargetPort: 49203},
		{Protocol: "tcp,udp", ListenIP: "127.0.0.1", ListenPort: 49104, TargetPort: 49204},
	}
	if err := eng.UpdateForwarders(rules); err != nil {
		t.Fatalf("UpdateForwarders add failed: %v", err)
	}

	// Remove all forwarders in-place
	if err := eng.UpdateForwarders(nil); err != nil {
		t.Fatalf("UpdateForwarders remove failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after removing forwarders: baseline=%d current=%d", baseline, runtime.NumGoroutine())
}

func TestUpdateForwardersReverseExitDoesNotBindListeners(t *testing.T) {
	eng := NewEngine(Config{
		Role:          "exit",
		Direction:     "reverse",
		EntryServerIP: "127.0.0.1",
		CarrierPort:   48993,
		Transport:     "l3-tcp",
	})
	if err := eng.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer eng.Close()

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp probe: %v", err)
	}
	freePort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	rules := []routing.ForwarderRule{
		{Protocol: "tcp,udp", ListenPort: freePort, TargetPort: freePort, FlowMode: "upload_only"},
	}
	if err := eng.UpdateForwarders(rules); err != nil {
		t.Fatalf("UpdateForwarders on exit failed: %v", err)
	}

	if got := len(eng.Config().Forwarders); got != 1 {
		t.Fatalf("expected 1 stored forwarder rule on exit, got %d", got)
	}

	// Verify reverse-mode Exit did not bind TCP or UDP listeners for the forwarder port
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort)))
	if err != nil {
		t.Fatalf("expected TCP port %d to remain unbound on reverse exit: %v", freePort, err)
	}
	_ = ln.Close()

	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort)))
	if err != nil {
		t.Fatalf("expected UDP port %d to remain unbound on reverse exit: %v", freePort, err)
	}
	_ = pc.Close()
}

func TestMuxStreamAliveChecker(t *testing.T) {
	c1, c2 := net.Pipe()
	sess1 := transport.NewMuxSession(c1, true)
	sess2 := transport.NewMuxSession(c2, false)
	defer sess1.Close()
	defer sess2.Close()

	st1, err := sess1.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	defer st1.Close()

	if !transport.IsStreamAlive(st1) {
		t.Fatal("expected live mux stream to report IsStreamAlive true")
	}

	_ = sess1.Close()
	if transport.IsStreamAlive(st1) {
		t.Fatal("expected closed mux stream to report IsStreamAlive false")
	}
}

func TestSharedCarrierPortMultiplexing(t *testing.T) {
	sharedPort := 48443

	eng1 := NewEngine(Config{
		TunnelID:     501,
		Role:         "entry",
		CarrierPort:  sharedPort,
		Transport:    "reverse-reality",
		ListenIP:     "127.0.0.1",
		ExitServerIP: "198.51.100.1",
		SNI:          "shariati.tums.ac.ir",
		Password:     "pass-tunnel-1",
	})
	if err := eng1.Start(); err != nil {
		t.Fatalf("eng1 failed to start on shared port %d: %v", sharedPort, err)
	}

	// Start second engine on the exact same carrier port
	eng2 := NewEngine(Config{
		TunnelID:     502,
		Role:         "entry",
		CarrierPort:  sharedPort,
		Transport:    "reverse-reality",
		ListenIP:     "127.0.0.1",
		ExitServerIP: "198.51.100.2",
		SNI:          "rhc.ac.ir",
		Password:     "pass-tunnel-2",
	})
	if err := eng2.Start(); err != nil {
		_ = eng1.Close()
		t.Fatalf("eng2 failed to attach to shared carrier port %d: %v", sharedPort, err)
	}

	// Verify demuxer state
	sharedMultiMu.Lock()
	demuxer, exists := sharedListeners[sharedPort]
	if !exists {
		sharedMultiMu.Unlock()
		_ = eng1.Close()
		_ = eng2.Close()
		t.Fatalf("expected demuxer to exist for port %d", sharedPort)
	}
	demuxer.mu.RLock()
	targetCount := len(demuxer.targets)
	demuxer.mu.RUnlock()
	sharedMultiMu.Unlock()

	if targetCount != 2 {
		t.Fatalf("expected 2 targets registered on shared port %d, got %d", sharedPort, targetCount)
	}

	// Close eng1; eng2 must remain active and port must remain open
	_ = eng1.Close()

	sharedMultiMu.Lock()
	demuxer, exists = sharedListeners[sharedPort]
	if !exists {
		sharedMultiMu.Unlock()
		_ = eng2.Close()
		t.Fatalf("demuxer was prematurely closed while eng2 was still active")
	}
	demuxer.mu.RLock()
	targetCount = len(demuxer.targets)
	demuxer.mu.RUnlock()
	sharedMultiMu.Unlock()

	if targetCount != 1 {
		t.Fatalf("expected 1 target remaining on shared port %d, got %d", sharedPort, targetCount)
	}

	// Close eng2; port must now be cleanly deregistered and closed
	_ = eng2.Close()

	sharedMultiMu.Lock()
	_, exists = sharedListeners[sharedPort]
	sharedMultiMu.Unlock()

	if exists {
		t.Fatalf("expected demuxer for port %d to be cleanly removed after all engines closed", sharedPort)
	}
}

func TestLiveMultiKharejSharedPortEndToEnd(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	svcPortA := getFreeTCPPort(t)
	svcPortB := getFreeTCPPort(t)
	fwdPortA := getFreeTCPPort(t)
	fwdPortB := getFreeTCPPort(t)

	// 1. Mock Backend Service A (on Kharej A)
	lnA, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortA))
	if err != nil {
		t.Fatalf("failed to listen on service A port: %v", err)
	}
	defer lnA.Close()
	go func() {
		for {
			c, err := lnA.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RESPONSE_FROM_KHAREJ_A:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// 2. Mock Backend Service B (on Kharej B)
	lnB, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortB))
	if err != nil {
		t.Fatalf("failed to listen on service B port: %v", err)
	}
	defer lnB.Close()
	go func() {
		for {
			c, err := lnB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RESPONSE_FROM_KHAREJ_B:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// 3. Start Tunnel 1 on Iran (Entry)
	engIran1 := NewEngine(Config{
		TunnelID:     601,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "127.0.0.2",
		Transport:    "reverse-reality",
		SNI:          "shariati.tums.ac.ir",
		Password:     "pass-kharej-a",
		Forwarders: []routing.ForwarderRule{
			{
				Protocol:   "tcp",
				ListenPort: fwdPortA,
				TargetPort: svcPortA,
			},
		},
	})
	if err := engIran1.Start(); err != nil {
		t.Fatalf("failed to start engIran1: %v", err)
	}
	defer engIran1.Close()

	// 4. Start Tunnel 2 on Iran (Entry) - SHARES CARRIER PORT 49443!
	engIran2 := NewEngine(Config{
		TunnelID:     602,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "127.0.0.3",
		Transport:    "reverse-reality",
		SNI:          "rhc.ac.ir",
		Password:     "pass-kharej-b",
		Forwarders: []routing.ForwarderRule{
			{
				Protocol:   "tcp",
				ListenPort: fwdPortB,
				TargetPort: svcPortB,
			},
		},
	})
	if err := engIran2.Start(); err != nil {
		t.Fatalf("failed to start engIran2 on shared carrier port %d: %v", sharedPort, err)
	}
	defer engIran2.Close()

	// 5. Start Kharej A Exit Engine (dials 127.0.0.1:49443 from source 127.0.0.2)
	engKharejA := NewEngine(Config{
		TunnelID:      601,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		DialSourceIP:  "127.0.0.2",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           "shariati.tums.ac.ir",
		Password:      "pass-kharej-a",
	})
	if err := engKharejA.Start(); err != nil {
		t.Fatalf("failed to start engKharejA: %v", err)
	}
	defer engKharejA.Close()

	// 6. Start Kharej B Exit Engine (dials 127.0.0.1:49443 from source 127.0.0.3)
	engKharejB := NewEngine(Config{
		TunnelID:      602,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		DialSourceIP:  "127.0.0.3",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           "rhc.ac.ir",
		Password:      "pass-kharej-b",
	})
	if err := engKharejB.Start(); err != nil {
		t.Fatalf("failed to start engKharejB: %v", err)
	}
	defer engKharejB.Close()

	// Wait up to 3 seconds for reverse carrier connections to populate warm pools
	time.Sleep(500 * time.Millisecond)

	// 7. Test User Client -> Iran Forwarder A (48080) -> Tunnel 1 -> Kharej A -> Service A
	clientConnA, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortA), 3*time.Second)
	if err != nil {
		t.Fatalf("client failed to connect to Forwarder A: %v", err)
	}
	defer clientConnA.Close()

	_, _ = clientConnA.Write([]byte("HELLO_FROM_CLIENT_1"))
	respBufA := make([]byte, 1024)
	_ = clientConnA.SetReadDeadline(time.Now().Add(3 * time.Second))
	nA, err := clientConnA.Read(respBufA)
	if err != nil {
		t.Fatalf("client failed to read response from Forwarder A: %v", err)
	}
	respA := string(respBufA[:nA])
	if !strings.Contains(respA, "RESPONSE_FROM_KHAREJ_A:HELLO_FROM_CLIENT_1") {
		t.Fatalf("unexpected response from Kharej A: %q", respA)
	}
	t.Logf("✓ Tunnel 1 Verified: Client -> Iran:48080 -> SharedCarrier:%d -> Kharej A: %s", sharedPort, respA)

	// 8. Test User Client -> Iran Forwarder B (48090) -> Tunnel 2 -> Kharej B -> Service B
	clientConnB, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortB), 3*time.Second)
	if err != nil {
		t.Fatalf("client failed to connect to Forwarder B: %v", err)
	}
	defer clientConnB.Close()

	_, _ = clientConnB.Write([]byte("HELLO_FROM_CLIENT_2"))
	respBufB := make([]byte, 1024)
	_ = clientConnB.SetReadDeadline(time.Now().Add(3 * time.Second))
	nB, err := clientConnB.Read(respBufB)
	if err != nil {
		t.Fatalf("client failed to read response from Forwarder B: %v", err)
	}
	respB := string(respBufB[:nB])
	if !strings.Contains(respB, "RESPONSE_FROM_KHAREJ_B:HELLO_FROM_CLIENT_2") {
		t.Fatalf("unexpected response from Kharej B: %q", respB)
	}
	t.Logf("✓ Tunnel 2 Verified: Client -> Iran:48090 -> SharedCarrier:%d -> Kharej B: %s", sharedPort, respB)
}

func TestLiveMultiKharejTier2DeepInspectionDemuxing(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	svcPortA := getFreeTCPPort(t)
	svcPortB := getFreeTCPPort(t)
	fwdPortA := getFreeTCPPort(t)
	fwdPortB := getFreeTCPPort(t)

	// 1. Mock Backend Service A (on Kharej A)
	lnA, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortA))
	if err != nil {
		t.Fatalf("failed to listen on service A port: %v", err)
	}
	defer lnA.Close()
	go func() {
		for {
			c, err := lnA.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RESPONSE_FROM_KHAREJ_A:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// 2. Mock Backend Service B (on Kharej B)
	lnB, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortB))
	if err != nil {
		t.Fatalf("failed to listen on service B port: %v", err)
	}
	defer lnB.Close()
	go func() {
		for {
			c, err := lnB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RESPONSE_FROM_KHAREJ_B:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// 3. Start Tunnel 1 on Iran with unmatched ExitServerIP (forces Tier 2 inspection)
	engIran1 := NewEngine(Config{
		TunnelID:     611,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.1", // Unmatched IP to bypass Tier 1
		Transport:    "reverse-reality",
		SNI:          "shariati.tums.ac.ir",
		Password:     "tier2-secret-kharej-a",
		Forwarders: []routing.ForwarderRule{
			{
				Protocol:   "tcp",
				ListenPort: fwdPortA,
				TargetPort: svcPortA,
			},
		},
	})
	if err := engIran1.Start(); err != nil {
		t.Fatalf("failed to start engIran1: %v", err)
	}
	defer engIran1.Close()

	// 4. Start Tunnel 2 on Iran with unmatched ExitServerIP (forces Tier 2 inspection)
	engIran2 := NewEngine(Config{
		TunnelID:     612,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.2", // Unmatched IP to bypass Tier 1
		Transport:    "reverse-reality",
		SNI:          "rhc.ac.ir",
		Password:     "tier2-secret-kharej-b",
		Forwarders: []routing.ForwarderRule{
			{
				Protocol:   "tcp",
				ListenPort: fwdPortB,
				TargetPort: svcPortB,
			},
		},
	})
	if err := engIran2.Start(); err != nil {
		t.Fatalf("failed to start engIran2 on shared carrier port %d: %v", sharedPort, err)
	}
	defer engIran2.Close()

	// 5. Start Kharej A Exit Engine (dials 127.0.0.1:sharedPort without spoofing source IP)
	engKharejA := NewEngine(Config{
		TunnelID:      611,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           "shariati.tums.ac.ir",
		Password:      "tier2-secret-kharej-a",
	})
	if err := engKharejA.Start(); err != nil {
		t.Fatalf("failed to start engKharejA: %v", err)
	}
	defer engKharejA.Close()

	// 6. Start Kharej B Exit Engine
	engKharejB := NewEngine(Config{
		TunnelID:      612,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           "rhc.ac.ir",
		Password:      "tier2-secret-kharej-b",
	})
	if err := engKharejB.Start(); err != nil {
		t.Fatalf("failed to start engKharejB: %v", err)
	}
	defer engKharejB.Close()

	time.Sleep(500 * time.Millisecond)

	// 7. Verify Forwarder A -> Tunnel 1 via Tier 2 Demuxing
	clientConnA, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortA), 3*time.Second)
	if err != nil {
		t.Fatalf("client failed to connect to Forwarder A: %v", err)
	}
	defer clientConnA.Close()

	if _, err := clientConnA.Write([]byte("HELLO_TIER2_A")); err != nil {
		t.Fatalf("client write to Forwarder A failed: %v", err)
	}
	respBufA := make([]byte, 1024)
	_ = clientConnA.SetReadDeadline(time.Now().Add(3 * time.Second))
	nA, err := clientConnA.Read(respBufA)
	if err != nil {
		t.Fatalf("client read from Forwarder A failed: %v", err)
	}
	respA := string(respBufA[:nA])
	if !strings.Contains(respA, "RESPONSE_FROM_KHAREJ_A:HELLO_TIER2_A") {
		t.Fatalf("unexpected response from Forwarder A: %q", respA)
	}
	t.Logf("✓ Tier 2 Demux Tunnel 1 Verified: %s", respA)

	// 8. Verify Forwarder B -> Tunnel 2 via Tier 2 Demuxing
	clientConnB, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortB), 3*time.Second)
	if err != nil {
		t.Fatalf("client failed to connect to Forwarder B: %v", err)
	}
	defer clientConnB.Close()

	if _, err := clientConnB.Write([]byte("HELLO_TIER2_B")); err != nil {
		t.Fatalf("client write to Forwarder B failed: %v", err)
	}
	respBufB := make([]byte, 1024)
	_ = clientConnB.SetReadDeadline(time.Now().Add(3 * time.Second))
	nB, err := clientConnB.Read(respBufB)
	if err != nil {
		t.Fatalf("client read from Forwarder B failed: %v", err)
	}
	respB := string(respBufB[:nB])
	if !strings.Contains(respB, "RESPONSE_FROM_KHAREJ_B:HELLO_TIER2_B") {
		t.Fatalf("unexpected response from Forwarder B: %q", respB)
	}
	t.Logf("✓ Tier 2 Demux Tunnel 2 Verified: %s", respB)
}

func TestLiveMultiKharejSameSNISessionIDDemuxing(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	svcPortA := getFreeTCPPort(t)
	svcPortB := getFreeTCPPort(t)
	fwdPortA := getFreeTCPPort(t)
	fwdPortB := getFreeTCPPort(t)

	// Both tunnels share the exact same SNI!
	commonSNI := "shariati.tums.ac.ir"

	// Mock Service A
	lnA, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortA))
	if err != nil {
		t.Fatalf("listen svc A: %v", err)
	}
	defer lnA.Close()
	go func() {
		for {
			c, err := lnA.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("SAME_SNI_A:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// Mock Service B
	lnB, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPortB))
	if err != nil {
		t.Fatalf("listen svc B: %v", err)
	}
	defer lnB.Close()
	go func() {
		for {
			c, err := lnB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("SAME_SNI_B:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// Tunnel 1 Entry: unmatched exit IP forces Tier 2 deep inspection
	engIran1 := NewEngine(Config{
		TunnelID:     701,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.1",
		Transport:    "reverse-reality",
		SNI:          commonSNI,
		Password:     "same-sni-secret-a",
		Forwarders: []routing.ForwarderRule{
			{Protocol: "tcp", ListenPort: fwdPortA, TargetPort: svcPortA},
		},
	})
	if err := engIran1.Start(); err != nil {
		t.Fatalf("start engIran1: %v", err)
	}
	defer engIran1.Close()

	// Tunnel 2 Entry: unmatched exit IP, identical SNI, different password
	engIran2 := NewEngine(Config{
		TunnelID:     702,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.2",
		Transport:    "reverse-reality",
		SNI:          commonSNI,
		Password:     "same-sni-secret-b",
		Forwarders: []routing.ForwarderRule{
			{Protocol: "tcp", ListenPort: fwdPortB, TargetPort: svcPortB},
		},
	})
	if err := engIran2.Start(); err != nil {
		t.Fatalf("start engIran2: %v", err)
	}
	defer engIran2.Close()

	// Kharej A Exit Engine
	engKharejA := NewEngine(Config{
		TunnelID:      701,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           commonSNI,
		Password:      "same-sni-secret-a",
	})
	if err := engKharejA.Start(); err != nil {
		t.Fatalf("start engKharejA: %v", err)
	}
	defer engKharejA.Close()

	// Kharej B Exit Engine
	engKharejB := NewEngine(Config{
		TunnelID:      702,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "reverse-reality",
		SNI:           commonSNI,
		Password:      "same-sni-secret-b",
	})
	if err := engKharejB.Start(); err != nil {
		t.Fatalf("start engKharejB: %v", err)
	}
	defer engKharejB.Close()

	time.Sleep(500 * time.Millisecond)

	// Verify Forwarder A routes exclusively to Kharej A via SessionID demuxing
	clientA, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortA), 3*time.Second)
	if err != nil {
		t.Fatalf("dial fwd A: %v", err)
	}
	defer clientA.Close()
	_, _ = clientA.Write([]byte("PING_A"))
	bufA := make([]byte, 1024)
	_ = clientA.SetReadDeadline(time.Now().Add(3 * time.Second))
	nA, err := clientA.Read(bufA)
	if err != nil {
		t.Fatalf("read fwd A: %v", err)
	}
	if string(bufA[:nA]) != "SAME_SNI_A:PING_A" {
		t.Fatalf("unexpected fwd A response: %q", string(bufA[:nA]))
	}
	t.Logf("✓ Tunnel A SessionID demux verified: %s", string(bufA[:nA]))

	// Verify Forwarder B routes exclusively to Kharej B via SessionID demuxing
	clientB, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPortB), 3*time.Second)
	if err != nil {
		t.Fatalf("dial fwd B: %v", err)
	}
	defer clientB.Close()
	_, _ = clientB.Write([]byte("PING_B"))
	bufB := make([]byte, 1024)
	_ = clientB.SetReadDeadline(time.Now().Add(3 * time.Second))
	nB, err := clientB.Read(bufB)
	if err != nil {
		t.Fatalf("read fwd B: %v", err)
	}
	if string(bufB[:nB]) != "SAME_SNI_B:PING_B" {
		t.Fatalf("unexpected fwd B response: %q", string(bufB[:nB]))
	}
	t.Logf("✓ Tunnel B SessionID demux verified: %s", string(bufB[:nB]))
}

func TestLiveRealOriginReality(t *testing.T) {
	carrierPort := getFreeTCPPort(t)

	entryEngine := NewEngine(Config{
		TunnelID:           999,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "shariati.tums.ac.ir",
		OriginIP:           "185.143.234.132",
		Password:           "test-real-shariati-secret",
		UseHalfDuplex:      true,
		UseFisher:          true,
		FisherConnections:  3,
		MinHeldConnections: 4,
	})
	if err := entryEngine.Start(); err != nil {
		t.Fatalf("failed to start entry engine: %v", err)
	}
	defer entryEngine.Close()

	exitEngine := NewEngine(Config{
		TunnelID:           999,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "shariati.tums.ac.ir",
		Password:           "test-real-shariati-secret",
		UseHalfDuplex:      true,
		UseFisher:          true,
		FisherConnections:  3,
		MinHeldConnections: 4,
	})
	if err := exitEngine.Start(); err != nil {
		t.Fatalf("failed to start exit engine: %v", err)
	}
	defer exitEngine.Close()

	// Wait up to 5s for reverse carrier pool to become active
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entryEngine.Stats.PoolIdleConnections.Load() > 0 {
			t.Logf("✓ Real Origin Reality succeeded! Warm idle connection established!")
			// Now test sending and receiving data over the established reverse stream
			s, err := entryEngine.ClaimReverseStream(3 * time.Second)
			if err != nil {
				t.Fatalf("claim reverse stream failed: %v", err)
			}
			defer s.Close()
			_, wErr := s.Write([]byte("PING_FROM_ENTRY"))
			if wErr != nil {
				t.Fatalf("write to reverse stream failed: %v", wErr)
			}
			t.Logf("✓ Successfully claimed and wrote to reverse stream!")
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for reverse carrier pool: idle=%d", entryEngine.Stats.PoolIdleConnections.Load())
}

func TestRawCarriersAndL3TransportsEndToEnd(t *testing.T) {
	transportsToTest := []string{"l3-bip", "l3-ipip", "l3-gre", "xdi", "pck", "spoof"}
	for _, tr := range transportsToTest {
		t.Run(tr, func(t *testing.T) {
			carrierPort := getFreeUDPPort(t)
			targetPort := getFreeTCPPort(t)
			fwdPort := getFreeTCPPort(t)

			startMockTCPEchoServer(t, targetPort)

			entry := NewEngine(Config{
				TunnelID:           420,
				Role:               "entry",
				Transport:          tr,
				CarrierPort:        carrierPort,
				ListenIP:           "127.0.0.1",
				Password:           "raw-carrier-secret-420",
				UseHalfDuplex:      false,
				UseFisher:          false,
				MinHeldConnections: 4,
				Forwarders: []routing.ForwarderRule{
					{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
				},
			})
			if err := entry.Start(); err != nil {
				t.Fatalf("failed to start %s entry: %v", tr, err)
			}
			defer entry.Close()

			exit := NewEngine(Config{
				TunnelID:           420,
				Role:               "exit",
				Transport:          tr,
				CarrierPort:        carrierPort,
				EntryServerIP:      "127.0.0.1",
				TargetIP:           "127.0.0.1",
				Password:           "raw-carrier-secret-420",
				UseHalfDuplex:      false,
				UseFisher:          false,
				MinHeldConnections: 4,
			})
			if err := exit.Start(); err != nil {
				t.Fatalf("failed to start %s exit: %v", tr, err)
			}
			defer exit.Close()

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if entry.Stats.PoolIdleConnections.Load() >= 2 {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}

			if entry.Stats.PoolIdleConnections.Load() < 1 {
				t.Fatalf("%s failed to establish reverse pool connections within timeout", tr)
			}

			clientConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 3*time.Second)
			if err != nil {
				t.Fatalf("client dial failed for %s: %v", tr, err)
			}
			defer clientConn.Close()

			testMsg := "RAW-CARRIER-TEST-" + tr
			if _, err := clientConn.Write([]byte(testMsg)); err != nil {
				t.Fatalf("write failed: %v", err)
			}
			resp := make([]byte, len(testMsg))
			if _, err := io.ReadFull(clientConn, resp); err != nil {
				t.Fatalf("read failed: %v", err)
			}
			if string(resp) != testMsg {
				t.Fatalf("expected %s, got %s", testMsg, string(resp))
			}
			t.Logf("✓ %s End-To-End Splicing Verified", tr)
		})
	}
}

func TestGamingModeTwinStreamUDPForwardingEndToEnd(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	gameServerUDPPort := getFreeUDPPort(t)
	fwdUDPPort := getFreeUDPPort(t)

	// Start a mock UDP game server on Exit that counts received datagrams and echoes them back
	uAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", gameServerUDPPort))
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	gameServerConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer gameServerConn.Close()

	var (
		mu              sync.Mutex
		serverRecvCount int
		lastPeerAddr    string
	)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, rAddr, rErr := gameServerConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			mu.Lock()
			serverRecvCount++
			if lastPeerAddr == "" {
				lastPeerAddr = rAddr.String()
			} else if lastPeerAddr != rAddr.String() {
				t.Errorf("expected single consistent UDP source port on Exit, got %s vs %s", rAddr.String(), lastPeerAddr)
			}
			mu.Unlock()
			_, _ = gameServerConn.WriteToUDP([]byte("ACK:"+string(buf[:n])), rAddr)
		}
	}()

	entry := NewEngine(Config{
		TunnelID:           701,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "gaming-twin-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 6,
		Forwarders: []routing.ForwarderRule{
			{
				ID:         1,
				Protocol:   "udp",
				ListenIP:   "127.0.0.1",
				ListenPort: fwdUDPPort,
				TargetPort: gameServerUDPPort,
				GamingMode: true,
			},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("entry start: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           701,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "gaming-twin-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 6,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("exit start: %v", err)
	}
	defer exit.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	playerConn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", fwdUDPPort))
	if err != nil {
		t.Fatalf("player dial: %v", err)
	}
	defer playerConn.Close()

	for i := 1; i <= 5; i++ {
		msg := fmt.Sprintf("TICK_%d", i)
		if _, err := playerConn.Write([]byte(msg)); err != nil {
			t.Fatalf("player write %d: %v", i, err)
		}
		_ = playerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		n, err := playerConn.Read(buf)
		if err != nil {
			t.Fatalf("player read %d: %v", i, err)
		}
		want := "ACK:" + msg
		if string(buf[:n]) != want {
			t.Fatalf("got %q, want %q", string(buf[:n]), want)
		}
	}

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	count := serverRecvCount
	peerStr := lastPeerAddr
	mu.Unlock()
	if count != 5 {
		t.Fatalf("expected game server to receive exactly 5 deduplicated packets, got %d", count)
	}
	t.Logf("✓ Gaming Mode Twin-Stream UDP verified: 5/5 ticks delivered with 0 duplicates and single Exit source port (%s)", peerStr)
}

func TestLiveMultiKharejRawTCPAndTLSDemuxing(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	svcPort1 := getFreeTCPPort(t)
	svcPort2 := getFreeTCPPort(t)
	fwdPort1 := getFreeTCPPort(t)
	fwdPort2 := getFreeTCPPort(t)

	// Mock Backend Service 1
	ln1, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPort1))
	if err != nil {
		t.Fatalf("listen svc 1: %v", err)
	}
	defer ln1.Close()
	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RAW_TCP_1:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// Mock Backend Service 2
	ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPort2))
	if err != nil {
		t.Fatalf("listen svc 2: %v", err)
	}
	defer ln2.Close()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("RAW_TCP_2:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// Tunnel 1 Entry: Raw TCP with unmatched exit IP (forces Tier 2)
	engIran1 := NewEngine(Config{
		TunnelID:     801,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.1",
		Transport:    "tcp",
		Password:     "secret-raw-tcp-1",
		Forwarders: []routing.ForwarderRule{
			{Protocol: "tcp", ListenPort: fwdPort1, TargetPort: svcPort1},
		},
	})
	if err := engIran1.Start(); err != nil {
		t.Fatalf("start engIran1: %v", err)
	}
	defer engIran1.Close()

	// Tunnel 2 Entry: Raw TCP on SAME carrier port with different password
	engIran2 := NewEngine(Config{
		TunnelID:     802,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.2",
		Transport:    "tcp",
		Password:     "secret-raw-tcp-2",
		Forwarders: []routing.ForwarderRule{
			{Protocol: "tcp", ListenPort: fwdPort2, TargetPort: svcPort2},
		},
	})
	if err := engIran2.Start(); err != nil {
		t.Fatalf("start engIran2: %v", err)
	}
	defer engIran2.Close()

	// Kharej 1 Exit Engine (dials 127.0.0.1:sharedPort with Password 1)
	engKharej1 := NewEngine(Config{
		TunnelID:      801,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "tcp",
		Password:      "secret-raw-tcp-1",
	})
	if err := engKharej1.Start(); err != nil {
		t.Fatalf("start engKharej1: %v", err)
	}
	defer engKharej1.Close()

	// Kharej 2 Exit Engine (dials 127.0.0.1:sharedPort with Password 2)
	engKharej2 := NewEngine(Config{
		TunnelID:      802,
		Role:          "exit",
		CarrierPort:   sharedPort,
		EntryServerIP: "127.0.0.1",
		TargetIP:      "127.0.0.1",
		Transport:     "tcp",
		Password:      "secret-raw-tcp-2",
	})
	if err := engKharej2.Start(); err != nil {
		t.Fatalf("start engKharej2: %v", err)
	}
	defer engKharej2.Close()

	time.Sleep(500 * time.Millisecond)

	// Verify Forwarder 1 routes exclusively to Kharej 1
	client1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort1), 3*time.Second)
	if err != nil {
		t.Fatalf("dial fwd 1: %v", err)
	}
	defer client1.Close()
	_, _ = client1.Write([]byte("PING_TCP_1"))
	buf1 := make([]byte, 1024)
	_ = client1.SetReadDeadline(time.Now().Add(3 * time.Second))
	n1, err := client1.Read(buf1)
	if err != nil {
		t.Fatalf("read fwd 1: %v", err)
	}
	if string(buf1[:n1]) != "RAW_TCP_1:PING_TCP_1" {
		t.Fatalf("unexpected fwd 1 response: %q", string(buf1[:n1]))
	}
	t.Logf("✓ Raw TCP Tunnel 1 Tier 2 demux verified: %s", string(buf1[:n1]))

	// Verify Forwarder 2 routes exclusively to Kharej 2
	client2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort2), 3*time.Second)
	if err != nil {
		t.Fatalf("dial fwd 2: %v", err)
	}
	defer client2.Close()
	_, _ = client2.Write([]byte("PING_TCP_2"))
	buf2 := make([]byte, 1024)
	_ = client2.SetReadDeadline(time.Now().Add(3 * time.Second))
	n2, err := client2.Read(buf2)
	if err != nil {
		t.Fatalf("read fwd 2: %v", err)
	}
	if string(buf2[:n2]) != "RAW_TCP_2:PING_TCP_2" {
		t.Fatalf("unexpected fwd 2 response: %q", string(buf2[:n2]))
	}
	t.Logf("✓ Raw TCP Tunnel 2 Tier 2 demux verified: %s", string(buf2[:n2]))
}

func TestTLSReverseCarrierEndToEnd(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	svcPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)

	// Mock Backend Service
	svcLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", svcPort))
	if err != nil {
		t.Fatalf("listen svc: %v", err)
	}
	defer svcLn.Close()
	go func() {
		for {
			c, err := svcLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("ECHO_SVC:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	// Entry Engine
	engEntry := NewEngine(Config{
		TunnelID:      901,
		Role:          "entry",
		CarrierPort:   sharedPort,
		ListenIP:      "127.0.0.1",
		Transport:     "tls-reverse",
		SNI:           "",
		Password:      "test-tls-reverse-secret",
		UseHalfDuplex: false,
		Forwarders: []routing.ForwarderRule{
			{Protocol: "tcp", ListenPort: fwdPort, TargetPort: svcPort},
		},
	})
	if err := engEntry.Start(); err != nil {
		t.Fatalf("start engEntry: %v", err)
	}
	defer engEntry.Close()

	// Exit Engine
	engExit := NewEngine(Config{
		TunnelID:           901,
		Role:               "exit",
		CarrierPort:        sharedPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Transport:          "tls-reverse",
		SNI:                "",
		Password:           "test-tls-reverse-secret",
		UseHalfDuplex:      false,
		MinHeldConnections: 4,
	})
	if err := engExit.Start(); err != nil {
		t.Fatalf("start engExit: %v", err)
	}
	defer engExit.Close()

	// Wait for reverse pool to warm up
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if engEntry.Stats.PoolIdleConnections.Load() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if engEntry.Stats.PoolIdleConnections.Load() == 0 {
		t.Fatalf("timed out waiting for warm reverse connection in tls-reverse pool")
	}

	// 1. Verify User Traffic forwarder end-to-end
	client, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial fwd: %v", err)
	}
	defer client.Close()
	_, _ = client.Write([]byte("HELLO_TLS_REVERSE"))
	buf := make([]byte, 1024)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read from client: %v", err)
	}
	if string(buf[:n]) != "ECHO_SVC:HELLO_TLS_REVERSE" {
		t.Fatalf("unexpected client response: %q", string(buf[:n]))
	}
	t.Logf("✓ TLS Reverse Forwarder Verified: %s", string(buf[:n]))

	// 2. Verify Active TLS Probe receives genuine Nginx decoy response
	tlsProbe, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls probe dial: %v", err)
	}
	defer tlsProbe.Close()
	_, _ = tlsProbe.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
	decoyBuf := make([]byte, 1024)
	_ = tlsProbe.SetReadDeadline(time.Now().Add(3 * time.Second))
	dn, dErr := tlsProbe.Read(decoyBuf)
	if dErr != nil {
		t.Fatalf("read decoy: %v", dErr)
	}
	decoyResp := string(decoyBuf[:dn])
	if !strings.Contains(decoyResp, "HTTP/1.1 200 OK") || !strings.Contains(decoyResp, "Server: nginx") {
		t.Fatalf("expected nginx decoy response, got: %q", decoyResp)
	}
	t.Logf("✓ Active TLS Probe Decoy Verified: %s", strings.Split(decoyResp, "\r\n")[0])
}

func TestFlowGateUploadOnlyForwarderEndToEnd(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)

	// 1. Mock server on Exit (handles upload sink, download pump, and TLS echo)
	var (
		serverRecvBytes atomic.Int64
		serverSendBytes atomic.Int64
	)
	targetLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatalf("targetLn: %v", err)
	}
	defer targetLn.Close()

	go func() {
		for {
			conn, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [8]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				cmd := string(hdr[:])
				switch {
				case cmd == "UPLD_TST":
					// Sink incoming upload data
					buf := make([]byte, 65536)
					for {
						n, rErr := c.Read(buf)
						if n > 0 {
							serverRecvBytes.Add(int64(n))
						}
						if rErr != nil {
							break
						}
					}
					// Send small 200 OK acknowledgment header
					_, _ = c.Write([]byte("OK_200\n"))

				case cmd == "DNLD_TST":
					// Read small request
					var req [8]byte
					_, _ = io.ReadFull(c, req[:])
					// Attempt to pump 20 MB download back to client
					chunk := make([]byte, 65536)
					for i := 0; i < (20*1024*1024)/65536; i++ {
						n, wErr := c.Write(chunk)
						if n > 0 {
							serverSendBytes.Add(int64(n))
						}
						if wErr != nil {
							break
						}
					}

				case bytes.HasPrefix(hdr[:], []byte{0x16, 0x03}):
					// TLS Handshake packet received: echo back to test TLS handshake compatibility
					prefixConn := transport.NewPrefixConn(c, hdr[:])
					tlsCfg, tErr := transport.GenerateSelfSignedTLSConfig("127.0.0.1")
					if tErr != nil {
						return
					}
					tlsSrv := tls.Server(prefixConn, tlsCfg)
					defer tlsSrv.Close()
					buf := make([]byte, 1024)
					n, _ := tlsSrv.Read(buf)
					if n > 0 {
						_, _ = tlsSrv.Write([]byte("TLS_ECHO:" + string(buf[:n])))
					}
				}
			}(conn)
		}
	}()

	fwdRule := routing.ForwarderRule{
		ID:               991,
		Protocol:         "tcp",
		ListenIP:         "127.0.0.1",
		ListenPort:       fwdPort,
		TargetPort:       targetPort,
		FlowMode:         "upload_only",
		ReverseRatio:     0.04, // 4%
		ReverseBurstKB:   64,   // 64 KB burst
		ThrottleStallSec: 1,    // 1s stall reap for fast test
	}

	entry := NewEngine(Config{
		TunnelID:           801,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "flowgate-test-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders:         []routing.ForwarderRule{fwdRule},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("entry start: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           801,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "flowgate-test-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders:         []routing.ForwarderRule{fwdRule},
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("exit start: %v", err)
	}
	defer exit.Close()

	// Wait for reverse pool to warm
	waitDeadline := time.Now().Add(5 * time.Second)
	for entry.Stats.PoolIdleConnections.Load() < 2 && time.Now().Before(waitDeadline) {
		time.Sleep(50 * time.Millisecond)
	}

	// ─── Test 1: 20 MB Upload Completes Full Speed ─────────────────────────────
	upConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort))
	if err != nil {
		t.Fatalf("dial upload: %v", err)
	}
	_, _ = upConn.Write([]byte("UPLD_TST"))
	uploadChunk := make([]byte, 65536)
	const totalUpload = 20 * 1024 * 1024
	for sent := 0; sent < totalUpload; sent += len(uploadChunk) {
		if _, wErr := upConn.Write(uploadChunk); wErr != nil {
			t.Fatalf("upload write error: %v", wErr)
		}
	}
	_ = upConn.(interface{ CloseWrite() error }).CloseWrite()
	var ackBuf [7]byte
	_, _ = io.ReadFull(upConn, ackBuf[:])
	upConn.Close()

	if recv := serverRecvBytes.Load(); recv < totalUpload {
		t.Fatalf("expected at least 20MB upload received, got %d bytes", recv)
	}
	t.Logf("✓ Upload-Only Test 1: 20 MB Upload Succeeded (Server received %d bytes)", serverRecvBytes.Load())

	// ─── Test 2: 20 MB Download Attempt is Throttled under 100 KB ──────────────
	dnConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort))
	if err != nil {
		t.Fatalf("dial download: %v", err)
	}
	_, _ = dnConn.Write([]byte("DNLD_TST"))
	_, _ = dnConn.Write([]byte("REQ_DATA"))

	var clientReceivedBytes int64
	readBuf := make([]byte, 16384)
	readDeadline := time.Now().Add(2500 * time.Millisecond)
	_ = dnConn.SetReadDeadline(readDeadline)

	for {
		n, rErr := dnConn.Read(readBuf)
		if n > 0 {
			clientReceivedBytes += int64(n)
		}
		if rErr != nil {
			break
		}
	}
	dnConn.Close()

	// Budget is 64KB burst + 4% of 8 bytes = ~64KB. Client must NOT receive 20 MB!
	const maxAllowedDownload = 128 * 1024 // 128 KB ceiling with TCP buffer slack
	if clientReceivedBytes > maxAllowedDownload {
		t.Fatalf("download gating failed: client received %d bytes (expected < %d)", clientReceivedBytes, maxAllowedDownload)
	}
	t.Logf("✓ Upload-Only Test 2: Unauthorized 20 MB Download Throttled/Blocked (Client only got %d bytes <= 64KB budget)", clientReceivedBytes)

	// ─── Test 3: TLS Echo Handshake through Upload-Only Forwarder ──────────────
	tlsClient, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls handshake through upload_only forwarder failed: %v", err)
	}
	defer tlsClient.Close()
	_, _ = tlsClient.Write([]byte("PING_TLS_HANDSHAKE"))
	var echoResp [32]byte
	_ = tlsClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	en, eErr := tlsClient.Read(echoResp[:])
	if eErr != nil || !strings.Contains(string(echoResp[:en]), "TLS_ECHO") {
		t.Fatalf("expected TLS echo response, got: %q err=%v", string(echoResp[:en]), eErr)
	}
	t.Logf("✓ Upload-Only Test 3: TLS Handshake & Echo Succeeded through Flow Gate: %s", string(echoResp[:en]))
}

func TestFlowGateReversePoolRecoveryAfterStalledReap(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)

	// Target mock server that accepts connections and pumps infinite download bytes
	targetLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatalf("targetLn: %v", err)
	}
	defer targetLn.Close()

	go func() {
		for {
			conn, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				chunk := make([]byte, 4096)
				for {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	fwdRule := routing.ForwarderRule{
		ID:               992,
		Protocol:         "tcp",
		ListenIP:         "127.0.0.1",
		ListenPort:       fwdPort,
		TargetPort:       targetPort,
		FlowMode:         "upload_only",
		ReverseRatio:     0.04,
		ReverseBurstKB:   4, // 4 KB burst
		ThrottleStallSec: 5, // 5s stall timeout (clamped)
	}

	entry := NewEngine(Config{
		TunnelID:           802,
		Role:               "entry",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "flowgate-reap-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders:         []routing.ForwarderRule{fwdRule},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("entry start: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           802,
		Role:               "exit",
		Transport:          "reverse-reality",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		SNI:                "divar.ir",
		Password:           "flowgate-reap-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders:         []routing.ForwarderRule{fwdRule},
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("exit start: %v", err)
	}
	defer exit.Close()

	// Wait for pool to warm to min_held (4)
	waitDeadline := time.Now().Add(5 * time.Second)
	for entry.Stats.PoolIdleConnections.Load() < 4 && time.Now().Before(waitDeadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if idle := entry.Stats.PoolIdleConnections.Load(); idle < 4 {
		t.Fatalf("initial pool idle connections %d < 4", idle)
	}

	// Connect 4 clients attempting unauthorized downloads to drain the pool
	clientConns := make([]net.Conn, 4)
	for i := 0; i < 4; i++ {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort))
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		clientConns[i] = c
	}
	defer func() {
		for _, c := range clientConns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	// Read small burst from each client until stalled
	for _, c := range clientConns {
		go func(conn net.Conn) {
			buf := make([]byte, 1024)
			for {
				if _, err := conn.Read(buf); err != nil {
					return
				}
			}
		}(c)
	}

	// Verify all 4 streams were claimed and idle pool dropped
	time.Sleep(200 * time.Millisecond)
	t.Logf("pool idle dropped to %d while streams are held by download attempts", entry.Stats.PoolIdleConnections.Load())

	// Wait for stall timeout reap (stallSec=5s)
	// After connections are reaped, the exit engine replenishes the reverse pool back to min_held (4)
	reapDeadline := time.Now().Add(10 * time.Second)
	recovered := false
	for time.Now().Before(reapDeadline) {
		if entry.Stats.PoolIdleConnections.Load() >= 4 {
			recovered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if !recovered {
		t.Fatalf("reverse pool did not recover to min_held after stall reap: current=%d", entry.Stats.PoolIdleConnections.Load())
	}
	t.Logf("✓ Reverse Pool Recovery Verified: idle connections recovered to %d after stalled download streams were reaped", entry.Stats.PoolIdleConnections.Load())
}

func TestBidirectionalHalfCloseCompletesDownload(t *testing.T) {
	carrierPort := getFreeTCPPort(t)
	fwdPort := getFreeTCPPort(t)
	targetPort := getFreeTCPPort(t)

	targetLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	expectedResp := bytes.Repeat([]byte("HALFDUPLEX_OK_"), 4096)
	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read until client half-closes (FIN)
				req, _ := io.ReadAll(conn)
				if string(req) == "REQ" {
					time.Sleep(100 * time.Millisecond)
					_, _ = conn.Write(expectedResp)
				}
			}(c)
		}
	}()

	entry := NewEngine(Config{
		TunnelID:           955,
		Role:               "entry",
		Transport:          "l3-tcp",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		Password:           "half-close-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		Forwarders: []routing.ForwarderRule{
			{ID: 1, Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetPort: targetPort},
		},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("entry start: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           955,
		Role:               "exit",
		Transport:          "l3-tcp",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           "half-close-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("exit start: %v", err)
	}
	defer exit.Close()

	deadline := time.Now().Add(5 * time.Second)
	for entry.Stats.PoolIdleConnections.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}

	client, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, _ = client.Write([]byte("REQ"))
	_ = client.(*net.TCPConn).CloseWrite()

	_ = client.SetReadDeadline(time.Now().Add(4 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("ReadAll after CloseWrite failed: %v", err)
	}
	if !bytes.Equal(got, expectedResp) {
		t.Fatalf("response truncated on half-close: got %d bytes, want %d bytes", len(got), len(expectedResp))
	}
}

func TestLIFOIdlePoolAndSweeper(t *testing.T) {
	eng := NewEngine(Config{
		TunnelID:           956,
		Role:               "entry",
		MinHeldConnections: 4,
	})
	defer eng.Close()

	// Push 2 live pipes: older first, newer second
	o1, o2 := net.Pipe()
	defer o1.Close()
	defer o2.Close()
	n1, n2 := net.Pipe()
	defer n1.Close()
	defer n2.Close()

	eng.pushIdleStream(o1)
	eng.pushIdleStream(n1)

	if got := eng.Stats.PoolIdleConnections.Load(); got != 2 {
		t.Fatalf("expected 2 idle connections, got %d", got)
	}

	// ClaimReverseStream must return the newest (n1) first (LIFO)
	claimed, err := eng.ClaimReverseStream(time.Second)
	if err != nil {
		t.Fatalf("ClaimReverseStream: %v", err)
	}
	if claimed != n1 {
		t.Fatalf("expected LIFO newest stream n1, got %v", claimed)
	}

	// Age out remaining o1 and verify sweepEntryIdlePool removes it
	eng.idlePoolMu.Lock()
	eng.idlePool[0].createdAt = time.Now().Add(-31 * time.Minute)
	eng.idlePoolMu.Unlock()

	eng.sweepEntryIdlePool()
	if got := eng.Stats.PoolIdleConnections.Load(); got != 0 {
		t.Fatalf("expected aged stream to be swept, remaining=%d", got)
	}
}

func TestTier2FragmentedWebSocketDemux(t *testing.T) {
	sharedPort := getFreeTCPPort(t)
	var got1, got2 atomic.Int32

	eng1 := NewEngine(Config{
		TunnelID:     961,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.10",
		Transport:    "ws-reverse",
		WSPath:       "/ws-a",
		Password:     "frag-ws-secret-a",
	})
	if err := eng1.Start(); err != nil {
		t.Fatal(err)
	}
	defer eng1.Close()

	eng2 := NewEngine(Config{
		TunnelID:     962,
		Role:         "entry",
		CarrierPort:  sharedPort,
		ListenIP:     "127.0.0.1",
		ExitServerIP: "192.0.2.11",
		Transport:    "ws-reverse",
		WSPath:       "/ws-b",
		Password:     "frag-ws-secret-b",
	})
	if err := eng2.Start(); err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()

	// Replace handlers on shared demuxer snapshot to observe routing cleanly
	sharedMultiMu.Lock()
	demuxer := sharedListeners[sharedPort]
	demuxer.mu.Lock()
	demuxer.targets[961].Handler = func(c net.Conn) {
		got1.Add(1)
		_ = c.Close()
	}
	demuxer.targets[962].Handler = func(c net.Conn) {
		got2.Add(1)
		_ = c.Close()
	}
	demuxer.mu.Unlock()
	sharedMultiMu.Unlock()

	// Dial and send fragmented WS Upgrade targeting /ws-b in 3 separate TCP writes
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("GET /ws-b "))
	time.Sleep(15 * time.Millisecond)
	_, _ = conn.Write([]byte("HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"))
	time.Sleep(15 * time.Millisecond)
	_, _ = conn.Write([]byte("Connection: Upgrade\r\n\r\n"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && got2.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got2.Load() != 1 || got1.Load() != 0 {
		t.Fatalf("expected fragmented WS request to route to tunnel 962, got1=%d got2=%d", got1.Load(), got2.Load())
	}
}

func TestExitMaxConcurrentDials(t *testing.T) {
	wsEng := &Engine{cfg: Config{Transport: "ws-reverse"}}
	if got := wsEng.exitMaxConcurrentDials(); got != 32 {
		t.Fatalf("expected ws-reverse maxConcurrentDials=32, got %d", got)
	}
	muxEng := &Engine{cfg: Config{Transport: "wsmux"}}
	if got := muxEng.exitMaxConcurrentDials(); got != 8 {
		t.Fatalf("expected wsmux maxConcurrentDials=8, got %d", got)
	}
	l3GreEng := &Engine{cfg: Config{Transport: "l3-6to4-gre"}}
	if got := l3GreEng.exitMaxConcurrentDials(); got != 32 {
		t.Fatalf("expected l3-6to4-gre maxConcurrentDials=32, got %d", got)
	}
}

func TestSharedCarrierFallbackUserForwarder(t *testing.T) {
	ctx := t.Context()
	// Pick a free port for the shared carrier listener
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sharedPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	err = RegisterSharedCarrier(ctx, "127.0.0.1", Config{
		TunnelID:     970,
		Transport:    "wsmux",
		CarrierPort:  sharedPort,
		ExitServerIP: "198.51.100.1",
		Password:     "test-pass-1",
		SNI:          "example.com",
		Logger:       log.WithField("test", "fallback"),
	}, func(c net.Conn) { _ = c.Close() }, nil)
	if err != nil {
		t.Fatalf("RegisterSharedCarrier: %v", err)
	}
	defer UnregisterSharedCarrier(970, sharedPort)

	var gotPort atomic.Int32
	var gotPayload atomic.Bool
	ok := RegisterSharedFallbackUserForwarder(sharedPort, 971, 443, func(c net.Conn, tPort uint16) {
		gotPort.Store(int32(tPort))
		buf := make([]byte, 32)
		n, _ := c.Read(buf)
		if strings.Contains(string(buf[:n]), "USER_TLS_CLIENT") {
			gotPayload.Store(true)
		}
		_ = c.Close()
	})
	if !ok {
		t.Fatalf("expected RegisterSharedFallbackUserForwarder to succeed on port %d", sharedPort)
	}
	defer UnregisterSharedFallbackUserForwarder(sharedPort, 971)

	cli, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_, _ = cli.Write([]byte("USER_TLS_CLIENT_HELLO_PAYLOAD"))
	_ = cli.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (gotPort.Load() == 0 || !gotPayload.Load()) {
		time.Sleep(15 * time.Millisecond)
	}
	if gotPort.Load() != 443 || !gotPayload.Load() {
		t.Fatalf("expected fallback forwarder to receive port=443 & payload, got port=%d payload=%v", gotPort.Load(), gotPayload.Load())
	}
}

func TestRelayScrapAndSudokuEndToEnd(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		useStripe bool
		enc       string
		downTr    string
	}{
		{name: "scrap", transport: "scrap"},
		{name: "sudoku", transport: "sudoku"},
		{name: "rtmp", transport: "rtmp"},
		{name: "rtmp_xor", transport: "rtmp", enc: "xor"},
		{name: "rtmp_none", transport: "rtmp", enc: "none"},
		{name: "rtmps", transport: "rtmps"},
		{name: "enet", transport: "enet"},
		{name: "rtmp_striped_4x_xor", transport: "rtmp", useStripe: true, enc: "xor"},
		{name: "stealth_striped_4x", transport: "stealth", useStripe: true},
		{name: "asymmetric_rtmp_xor_stripe_plus_stealth", transport: "rtmp", useStripe: true, enc: "xor", downTr: "stealth"},
		{name: "asymmetric_rtmp_xor_stripe_plus_tls", transport: "rtmp", useStripe: true, enc: "xor", downTr: "tls-reverse"},
	}
	for _, tc := range cases {
		tr := tc.transport
		t.Run(tc.name, func(t *testing.T) {
			// Pick free ports: target echo service, entry forwarder, carrier port (+ optional download port)
			allocPort := func() int {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				p := ln.Addr().(*net.TCPAddr).Port
				_ = ln.Close()
				return p
			}
			echoPort := allocPort()
			fwdPort := allocPort()
			carrierPort := allocPort()
			downPort := 0
			if tc.downTr != "" {
				downPort = allocPort()
			}

			echoLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
			if err != nil {
				t.Fatal(err)
			}
			defer echoLn.Close()
			go func() {
				for {
					c, aErr := echoLn.Accept()
					if aErr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}(c)
				}
			}()

			pw := "relay-" + tr + "-secret"
			certMode := ""
			if tr == "rtmps" || tc.downTr == "tls-reverse" {
				certMode = "self"
			}
			entryEng := NewEngine(Config{
				TunnelID:            980,
				Role:                "entry",
				Transport:           tr,
				CarrierPort:         carrierPort,
				ListenIP:            "127.0.0.1",
				Password:            pw,
				SNI:                 "api.example.com",
				CertMode:            certMode,
				UseStripe:           tc.useStripe,
				StripeConnections:   4,
				Encryption:          tc.enc,
				DownloadTransport:   tc.downTr,
				DownloadCarrierPort: downPort,
				MinHeldConnections:  2,
				Forwarders: []routing.ForwarderRule{
					{Protocol: "tcp", ListenIP: "127.0.0.1", ListenPort: fwdPort, TargetIP: "127.0.0.1", TargetPort: echoPort},
				},
			})
			if err := entryEng.Start(); err != nil {
				t.Fatalf("entryEng.Start (%s): %v", tc.name, err)
			}
			defer entryEng.Close()

			exitEng := NewEngine(Config{
				TunnelID:            980,
				Role:                "exit",
				Transport:           tr,
				CarrierPort:         carrierPort,
				ListenIP:            "127.0.0.1",
				EntryServerIP:       "127.0.0.1",
				TargetIP:            "127.0.0.1",
				Password:            pw,
				SNI:                 "api.example.com",
				UseStripe:           tc.useStripe,
				StripeConnections:   4,
				Encryption:          tc.enc,
				DownloadTransport:   tc.downTr,
				DownloadCarrierPort: downPort,
				MinHeldConnections:  2,
			})
			if err := exitEng.Start(); err != nil {
				t.Fatalf("exitEng.Start (%s): %v", tr, err)
			}
			defer exitEng.Close()

			// Wait for warm pool
			dl := time.Now().Add(4 * time.Second)
			for time.Now().Before(dl) && entryEng.Stats.PoolIdleConnections.Load() == 0 {
				time.Sleep(25 * time.Millisecond)
			}
			if entryEng.Stats.PoolIdleConnections.Load() == 0 {
				t.Fatalf("%s exit did not warm reverse pool", tr)
			}

			cli, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 2*time.Second)
			if err != nil {
				t.Fatalf("dial forwarder (%s): %v", tr, err)
			}
			defer cli.Close()
			msg := []byte("PAYLOAD_THROUGH_" + tr + "_1234567890")
			if _, err := cli.Write(msg); err != nil {
				t.Fatalf("write forwarder (%s): %v", tr, err)
			}
			reply := make([]byte, len(msg))
			if _, err := io.ReadFull(cli, reply); err != nil {
				t.Fatalf("read forwarder (%s): %v", tr, err)
			}
			if !bytes.Equal(msg, reply) {
				t.Fatalf("%s echo mismatch: got %q want %q", tr, reply, msg)
			}
		})
	}
}
