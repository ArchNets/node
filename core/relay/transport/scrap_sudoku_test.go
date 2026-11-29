package transport

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestScrapRoundtripAndNginxDecoy(t *testing.T) {
	password := "scrap-test-password-2026"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// 1. Authenticated Scrap client -> server roundtrip
	serverDone := make(chan error, 1)
	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			serverDone <- aErr
			return
		}
		action, sConn, iErr := InspectScrapTraffic(raw, password, false)
		if iErr != nil || action != ActionReverseCarrier {
			serverDone <- iErr
			return
		}
		defer sConn.Close()
		buf := make([]byte, 128)
		n, rErr := io.ReadFull(sConn, buf[:11])
		if rErr != nil {
			serverDone <- rErr
			return
		}
		if string(buf[:n]) != "HELLO_SCRAP" {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		_, wErr := sConn.Write([]byte("WORLD_SCRAP"))
		serverDone <- wErr
	}()

	cConn, err := DialScrapCarrier(func() (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}, "cdn.example.com", password)
	if err != nil {
		t.Fatalf("DialScrapCarrier failed: %v", err)
	}
	defer cConn.Close()

	if _, err := cConn.Write([]byte("HELLO_SCRAP")); err != nil {
		t.Fatalf("cConn.Write failed: %v", err)
	}
	reply := make([]byte, 11)
	if _, err := io.ReadFull(cConn, reply); err != nil {
		t.Fatalf("cConn.Read failed: %v", err)
	}
	if string(reply) != "WORLD_SCRAP" {
		t.Fatalf("unexpected reply %q", reply)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server err: %v", err)
	}

	// 2. Unauthenticated browser GET probe receives nginx decoy 200/404
	probeErrCh := make(chan error, 1)
	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			probeErrCh <- aErr
			return
		}
		action, _, _ := InspectScrapTraffic(raw, password, false)
		if action != ActionDPIProbe {
			probeErrCh <- io.ErrUnexpectedEOF
			return
		}
		probeErrCh <- nil
	}()

	pConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pConn.Close()
	_, _ = pConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(pConn), nil)
	if err != nil {
		t.Fatalf("expected valid HTTP decoy response, got err: %v", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Server"), "nginx") {
		t.Fatalf("unexpected decoy response status=%d server=%q", resp.StatusCode, resp.Header.Get("Server"))
	}
	if err := <-probeErrCh; err != nil {
		t.Fatalf("probe inspection err: %v", err)
	}
}

func TestScrapVerifyInitiatorAndReplayProtection(t *testing.T) {
	password := "scrap-replay-key"
	head, err := buildScrapRequestHead(password, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyScrapInitiator(password, head) {
		t.Fatal("VerifyScrapInitiator should accept freshly built request")
	}
	if VerifyScrapInitiator("wrong-password", head) {
		t.Fatal("VerifyScrapInitiator should reject wrong password")
	}
	// Verify replay nonce rejection inside scrapAuthorised
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		t.Fatal(err)
	}
	if !scrapAuthorised(req, password) {
		t.Fatal("first scrapAuthorised must succeed")
	}
	if scrapAuthorised(req, password) {
		t.Fatal("replayed sid cookie must be rejected")
	}
}

func TestSudokuPrintableASCIIRoundtrip(t *testing.T) {
	password := "sudoku-test-password-2026"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Tap raw wire bytes to prove 100% printable ASCII on the wire
	wireCh := make(chan []byte, 1)
	serverDone := make(chan error, 1)

	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			serverDone <- aErr
			return
		}
		// Sniff first 256 bytes before forwarding to InspectSudokuTraffic
		peek := make([]byte, 256)
		_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rErr := raw.Read(peek)
		_ = raw.SetReadDeadline(time.Time{})
		if rErr != nil && n == 0 {
			serverDone <- rErr
			return
		}
		wireCh <- append([]byte(nil), peek[:n]...)

		action, sConn, iErr := InspectSudokuTraffic(NewPrefixConn(raw, peek[:n]), password, false)
		if iErr != nil || action != ActionReverseCarrier {
			serverDone <- iErr
			return
		}
		defer sConn.Close()
		payload := make([]byte, 4096)
		if _, err := io.ReadFull(sConn, payload); err != nil {
			serverDone <- err
			return
		}
		_, wErr := sConn.Write(payload)
		serverDone <- wErr
	}()

	cConn, err := DialSudokuCarrier(func() (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}, password)
	if err != nil {
		t.Fatalf("DialSudokuCarrier failed: %v", err)
	}
	defer cConn.Close()

	wire := <-wireCh
	for i, b := range wire {
		if b != '\n' && (b < 0x20 || b > 0x7e) {
			t.Fatalf("non-printable wire byte at %d: 0x%02x", i, b)
		}
	}
	if !VerifySudokuInitiator(password, wire) {
		t.Fatal("VerifySudokuInitiator failed to recognize valid Sudoku handshake bytes")
	}

	sent := make([]byte, 4096)
	_, _ = rand.Read(sent)
	if _, err := cConn.Write(sent); err != nil {
		t.Fatalf("cConn.Write failed: %v", err)
	}
	echoed := make([]byte, 4096)
	if _, err := io.ReadFull(cConn, echoed); err != nil {
		t.Fatalf("cConn.Read failed: %v", err)
	}
	if !bytes.Equal(sent, echoed) {
		t.Fatal("Sudoku roundtrip payload mismatch")
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server err: %v", err)
	}
}
