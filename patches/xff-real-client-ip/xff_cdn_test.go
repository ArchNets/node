package http_test

import (
	gonet "net"
	"net/http"
	"testing"

	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/common/protocol/http"
)

// Behind Cloudflare the client can prepend anything to X-Forwarded-For; CF appends the
// real address after it. CF-Connecting-IP is overwritten by CF and cannot be extended,
// so it must win — otherwise device_limit is trivially bypassed.
func TestApplyTrustedXForwardedFor_CFConnectingIPWins(t *testing.T) {
	remoteAddr := &gonet.TCPAddr{IP: gonet.ParseIP("172.71.12.198"), Port: 10814}

	header := http.Header{}
	header.Add("X-Forwarded-For", "1.2.3.4, 5.6.7.8") // 1.2.3.4 is client-supplied
	header.Add("CF-Connecting-IP", "203.0.113.7")     // real client, set by CF

	addr := ApplyTrustedXForwardedFor(header, []string{"CF-Connecting-IP"}, remoteAddr)
	if addr.String() != "203.0.113.7:0" {
		t.Fatalf("want CF-Connecting-IP 203.0.113.7:0, got %v", addr)
	}
}

// No X-Forwarded-For at all, single-value header present: still resolves.
func TestApplyTrustedXForwardedFor_CFConnectingIPOnly(t *testing.T) {
	remoteAddr := &gonet.TCPAddr{IP: gonet.ParseIP("172.71.12.198"), Port: 10814}

	header := http.Header{}
	header.Add("CF-Connecting-IP", "203.0.113.7")

	addr := ApplyTrustedXForwardedFor(header, []string{"CF-Connecting-IP"}, remoteAddr)
	if addr.String() != "203.0.113.7:0" {
		t.Fatalf("want 203.0.113.7:0, got %v", addr)
	}
}

// Garbage in the single-value header must not fall back to the spoofable XFF list.
func TestApplyTrustedXForwardedFor_UnparsableSingleValueHeader(t *testing.T) {
	remoteAddr := &gonet.TCPAddr{IP: gonet.ParseIP("172.71.12.198"), Port: 10814}

	header := http.Header{}
	header.Add("X-Forwarded-For", "1.2.3.4")
	header.Add("CF-Connecting-IP", "not-an-ip")

	addr := ApplyTrustedXForwardedFor(header, []string{"CF-Connecting-IP"}, remoteAddr)
	if addr != remoteAddr {
		t.Fatalf("want fallback to peer, got %v", addr)
	}
}

// A non-CDN deployment (plain nginx, X-Real-IP) resolves the same way.
func TestApplyTrustedXForwardedFor_XRealIP(t *testing.T) {
	remoteAddr := &gonet.TCPAddr{IP: gonet.ParseIP("10.0.0.5"), Port: 443}

	header := http.Header{}
	header.Add("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
	header.Add("X-Real-IP", "203.0.113.7")

	addr := ApplyTrustedXForwardedFor(header, []string{"X-Real-IP"}, remoteAddr)
	if addr.String() != "203.0.113.7:0" {
		t.Fatalf("want 203.0.113.7:0, got %v", addr)
	}
}

// Regression guard: unlisted single-value headers are not trusted.
func TestApplyTrustedXForwardedFor_SingleValueHeaderNotTrusted(t *testing.T) {
	remoteAddr := &gonet.TCPAddr{IP: gonet.ParseIP("172.71.12.198"), Port: 10814}

	header := http.Header{}
	header.Add("CF-Connecting-IP", "1.2.3.4")

	addr := ApplyTrustedXForwardedFor(header, []string{"X-Trusted-CDN"}, remoteAddr)
	if addr != remoteAddr {
		t.Fatalf("want peer address, got %v", addr)
	}
}

var _ = net.ParseAddress
