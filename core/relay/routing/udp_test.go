package routing

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/archnets/node/core/relay/telemetry"
)

func TestStartUDPListenerLoop_NoPanicOnEarlyWriteFailure(t *testing.T) {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entryUDP, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer entryUDP.Close()

	// Pre-closed pipe guarantees immediate write failures on Stream/StreamTwin
	claimFn := func(timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	ctx := t.Context()
	stats := telemetry.NewStats()
	StartUDPListenerLoop(ctx, entryUDP, 6444, claimFn, stats, true)

	// Hammer packets concurrently from multiple clients so write path fails before/during pumpStream startup
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli, dErr := net.Dial("udp", entryUDP.LocalAddr().String())
			if dErr != nil {
				return
			}
			defer cli.Close()
			for j := 0; j < 20; j++ {
				_, _ = cli.Write([]byte("OPENVPN_HELLO_PACKET"))
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Wait()
}

func TestStartUDPListenerLoop_NoHeadOfLineBlocking(t *testing.T) {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entryUDP, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer entryUDP.Close()

	c1, c2 := net.Pipe()
	defer c2.Close()

	var claims atomic.Int32
	claimFn := func(timeout time.Duration) (net.Conn, error) {
		n := claims.Add(1)
		if n == 1 {
			return c1, nil
		}
		// Simulate slow failing reverse-pool claim for a second client/scanner
		time.Sleep(300 * time.Millisecond)
		return nil, errors.New("pool empty")
	}

	ctx := t.Context()
	stats := telemetry.NewStats()
	StartUDPListenerLoop(ctx, entryUDP, 27011, claimFn, stats, false)

	// Drain client 1's stream on the exit side
	var received atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		// Read 3B routing header first
		_, _ = io.ReadFull(c2, buf[:3])
		for {
			if _, err := io.ReadFull(c2, buf[:2]); err != nil {
				return
			}
			fl := int(buf[0])<<8 | int(buf[1])
			if _, err := io.ReadFull(c2, buf[:fl]); err != nil {
				return
			}
			received.Add(1)
		}
	}()

	cli1, err := net.Dial("udp", entryUDP.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli1.Close()
	_, _ = cli1.Write([]byte("INIT"))
	time.Sleep(40 * time.Millisecond)

	// Trigger a blocking 300ms claim from cli2, and immediately verify cli1 packets still flow in <100ms
	cli2, err := net.Dial("udp", entryUDP.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()
	_, _ = cli2.Write([]byte("SCANNER"))

	start := time.Now()
	for i := 0; i < 10; i++ {
		_, _ = cli1.Write([]byte("FAST_PKT"))
		time.Sleep(5 * time.Millisecond)
	}
	deadline := time.Now().Add(150 * time.Millisecond)
	for received.Load() < 11 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if received.Load() < 11 {
		t.Fatalf("expected >=11 packets delivered for cli1 without head-of-line blocking, got %d in %v", received.Load(), time.Since(start))
	}
}
