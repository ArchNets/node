package routing

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRelayClientEndpointResolution(t *testing.T) {
	RegisterRelayClientEndpoint(45855, "::ffff:5.112.99.10")
	defer UnregisterRelayClientEndpoint(45855)

	if got := ResolveRelayClientIP("127.0.0.1", 45855); got != "5.112.99.10" {
		t.Fatalf("expected loopback port 45855 to resolve to 5.112.99.10, got %q", got)
	}
	if got := ResolveRelayClientIP("10.10.9.1", 45855); got != "5.112.99.10" {
		t.Fatalf("expected antun IP 10.10.9.1:45855 to resolve to 5.112.99.10, got %q", got)
	}
	// Non-internal public IPs must never be overridden
	if got := ResolveRelayClientIP("89.199.124.239", 45855); got != "89.199.124.239" {
		t.Fatalf("expected direct public IP to remain 89.199.124.239, got %q", got)
	}

	UnregisterRelayClientEndpoint(45855)
	if got := ResolveRelayClientIP("127.0.0.1", 45855); got != "127.0.0.1" {
		t.Fatalf("expected unregistered port to fall back to 127.0.0.1, got %q", got)
	}
}

func TestL3ClientHintListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Verify hint packet encoding/decoding round-trip on loopback
	StartL3ClientHintListener(ctx, "127.0.0.1")
	time.Sleep(30 * time.Millisecond)

	SendL3ClientHint("127.0.0.1", "127.0.0.1", 51234, net.ParseIP("2.147.88.19"))
	defer UnregisterRelayClientEndpoint(51234)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := LookupRelayClientEndpoint(51234); got == "2.147.88.19" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for L3ClientHintListener to register 51234 -> 2.147.88.19 (got %q)", LookupRelayClientEndpoint(51234))
}
