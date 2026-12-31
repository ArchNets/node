package relay

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/archnets/node/core/relay/routing"
)

func startUDPEcho(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close(); <-done }
}

func TestKCPGamingUDPDatagramFastPathEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()
	echoUDP, _ := net.ResolveUDPAddr("udp4", echoAddr)
	carrierPort := getFreeUDPPort(t)
	fwdPort := getFreeUDPPort(t)
	for fwdPort == carrierPort {
		fwdPort = getFreeUDPPort(t)
	}

	entry := NewEngine(Config{
		TunnelID:           411,
		Role:               "entry",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		Password:           "kcp-gaming-datagram-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
		KCPFECDisabled:     true,
		Forwarders: []routing.ForwarderRule{{
			ID:         1,
			Protocol:   "udp",
			ListenIP:   "127.0.0.1",
			ListenPort: fwdPort,
			TargetIP:   "127.0.0.1",
			TargetPort: echoUDP.Port,
			GamingMode: true,
			FlowMode:   "bidirectional",
		}},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("start entry: %v", err)
	}
	defer entry.Close()

	exit := NewEngine(Config{
		TunnelID:           411,
		Role:               "exit",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           "kcp-gaming-datagram-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
		KCPFECDisabled:     true,
	})
	if err := exit.Start(); err != nil {
		t.Fatalf("start exit: %v", err)
	}
	defer exit.Close()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if entry.Stats.PoolIdleConnections.Load() > 0 && exit.getKCPDatagram() != nil && entry.getKCPDatagram() != nil && entry.getKCPDatagram().PeerCount() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if entry.getKCPDatagram() == nil || exit.getKCPDatagram() == nil {
		t.Fatalf("kcp datagram channels did not initialize")
	}

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: fwdPort})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	msg := []byte("kcp-gaming-fast-path-echo")
	got := make([]byte, len(msg))
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := client.Write(msg); err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := client.Read(got)
		if err == nil {
			if string(got[:n]) != string(msg) {
				t.Fatalf("unexpected UDP payload: %q", got[:n])
			}
			return
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no UDP fast-path echo after retries: %v (entry peers=%d exit peers=%d)", lastErr, entry.getKCPDatagram().PeerCount(), exit.getKCPDatagram().PeerCount())
}

func TestKCPGamingUDPDatagramFECEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()
	echoUDP, _ := net.ResolveUDPAddr("udp4", echoAddr)
	carrierPort := getFreeUDPPort(t)
	fwdPort := getFreeUDPPort(t)
	for fwdPort == carrierPort {
		fwdPort = getFreeUDPPort(t)
	}
	entry := NewEngine(Config{
		TunnelID:           412,
		Role:               "entry",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		Password:           "kcp-gaming-datagram-fec-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
		KCPDatagram:        true,
		KCPDataShards:      10,
		KCPParityShards:    2,
		Forwarders: []routing.ForwarderRule{{
			ID:         1,
			Protocol:   "udp",
			ListenIP:   "127.0.0.1",
			ListenPort: fwdPort,
			TargetIP:   "127.0.0.1",
			TargetPort: echoUDP.Port,
			GamingMode: true,
			FlowMode:   "bidirectional",
		}},
	})
	if err := entry.Start(); err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	exit := NewEngine(Config{
		TunnelID:           412,
		Role:               "exit",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           "kcp-gaming-datagram-fec-secret",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
		KCPDatagram:        true,
		KCPDataShards:      10,
		KCPParityShards:    2,
	})
	if err := exit.Start(); err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if entry.getKCPDatagram() != nil && entry.getKCPDatagram().PeerCount() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: fwdPort})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	msg := []byte(fmt.Sprintf("fec-echo-%d", time.Now().UnixNano()))
	got := make([]byte, len(msg))
	for attempt := 0; attempt < 20; attempt++ {
		_, _ = client.Write(msg)
		_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := client.Read(got); err == nil {
			if string(got[:n]) != string(msg) {
				t.Fatalf("bad echo: %q", got[:n])
			}
			if !entry.getKCPDatagram().HasFEC() {
				t.Fatalf("expected FEC enabled for gaming profile with kcp_datagram")
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("no FEC fast-path UDP echo")
}

func TestKCPGamingUDPDatagramDuplicateFECMultiFlow(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()
	echoUDP, _ := net.ResolveUDPAddr("udp4", echoAddr)
	carrierPort := getFreeUDPPort(t)
	fwdPort := getFreeUDPPort(t)
	for fwdPort == carrierPort {
		fwdPort = getFreeUDPPort(t)
	}
	entry := NewEngine(Config{
		TunnelID:           413,
		Role:               "entry",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		ListenIP:           "127.0.0.1",
		Password:           "kcp-gaming-dup-multi",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
		Forwarders: []routing.ForwarderRule{{
			ID:         1,
			Protocol:   "udp",
			ListenIP:   "127.0.0.1",
			ListenPort: fwdPort,
			TargetIP:   "127.0.0.1",
			TargetPort: echoUDP.Port,
			GamingMode: true,
			Duplicate:  2,
			FlowMode:   "bidirectional",
		}},
	})
	if err := entry.Start(); err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	exit := NewEngine(Config{
		TunnelID:           413,
		Role:               "exit",
		Transport:          "kcp",
		CarrierPort:        carrierPort,
		EntryServerIP:      "127.0.0.1",
		TargetIP:           "127.0.0.1",
		Password:           "kcp-gaming-dup-multi",
		UseHalfDuplex:      false,
		UseFisher:          false,
		MinHeldConnections: 4,
		KCPProfile:         "gaming",
	})
	if err := exit.Start(); err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if entry.getKCPDatagram() != nil && entry.getKCPDatagram().PeerCount() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Warm-up until first echo succeeds
	clients := make([]*net.UDPConn, 4)
	for i := range clients {
		c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: fwdPort})
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = c
		defer c.Close()
	}
	msg := []byte("dup-fec-multiflow-0123456789abcdef")
	okWarm := false
	for attempt := 0; attempt < 40; attempt++ {
		_, _ = clients[0].Write(msg)
		_ = clients[0].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, len(msg))
		if n, err := clients[0].Read(buf); err == nil && string(buf[:n]) == string(msg) {
			okWarm = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !okWarm {
		t.Fatalf("warmup failed (entry peers=%d exit peers=%d)", entry.getKCPDatagram().PeerCount(), exit.getKCPDatagram().PeerCount())
	}
	var wg sync.WaitGroup
	errCh := make(chan error, len(clients))
	for i, c := range clients {
		wg.Add(1)
		go func(idx int, c *net.UDPConn) {
			defer wg.Done()
			for seq := 0; seq < 25; seq++ {
				payload := []byte(fmt.Sprintf("flow%d-seq%02d-0123456789abcdef", idx, seq))
				if _, err := c.Write(payload); err != nil {
					errCh <- err
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, err := c.Read(buf)
				if err != nil {
					errCh <- fmt.Errorf("flow%d seq%d read: %w", idx, seq, err)
					return
				}
				if string(buf[:n]) != string(payload) {
					errCh <- fmt.Errorf("flow%d seq%d mismatch", idx, seq)
					return
				}
			}
		}(i, c)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
}
