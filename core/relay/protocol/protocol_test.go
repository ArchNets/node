package protocol

import (
	"bytes"
	"net"
	"testing"
)

func TestRoutingHeaderClientIPPropagation(t *testing.T) {
	var buf4 bytes.Buffer
	ip4 := net.ParseIP("5.112.44.88")
	if err := WriteRoutingHeader(&buf4, RouteProtoUDPGaming, 4500, ip4); err != nil {
		t.Fatalf("WriteRoutingHeader v4 failed: %v", err)
	}
	proto, port, gotIP, err := ReadRoutingHeaderWithClientIP(&buf4)
	if err != nil {
		t.Fatalf("ReadRoutingHeaderWithClientIP v4 failed: %v", err)
	}
	if proto != RouteProtoUDPGaming || port != 4500 || gotIP != "5.112.44.88" {
		t.Fatalf("unexpected decoded v4 header: proto=%d port=%d ip=%q", proto, port, gotIP)
	}

	var buf6 bytes.Buffer
	ip6 := net.ParseIP("2001:db8::42")
	if err := WriteRoutingHeader(&buf6, RouteProtoUDP, 500, ip6); err != nil {
		t.Fatalf("WriteRoutingHeader v6 failed: %v", err)
	}
	proto6, port6, gotIP6, err := ReadRoutingHeaderWithClientIP(&buf6)
	if err != nil {
		t.Fatalf("ReadRoutingHeaderWithClientIP v6 failed: %v", err)
	}
	if proto6 != RouteProtoUDP || port6 != 500 || gotIP6 != "2001:db8::42" {
		t.Fatalf("unexpected decoded v6 header: proto=%d port=%d ip=%q", proto6, port6, gotIP6)
	}

	// Without client IP, ReadRoutingHeaderWithClientIP returns empty clientIP
	var bufNoIP bytes.Buffer
	if err := WriteRoutingHeader(&bufNoIP, RouteProtoTCP, 443); err != nil {
		t.Fatalf("WriteRoutingHeader without IP failed: %v", err)
	}
	pNo, portNo, ipNo, err := ReadRoutingHeaderWithClientIP(&bufNoIP)
	if err != nil || pNo != RouteProtoTCP || portNo != 443 || ipNo != "" {
		t.Fatalf("unexpected decoded no-IP header: proto=%d port=%d ip=%q err=%v", pNo, portNo, ipNo, err)
	}
}
