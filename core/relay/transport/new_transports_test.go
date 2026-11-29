package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestENetPacketFramingAndSessionRoundtrip(t *testing.T) {
	password := "enet-test-secret-2026"
	ln, uConn, err := ListenENetCarrier("127.0.0.1:0", password, 55000)
	if err != nil {
		t.Fatalf("ListenENetCarrier failed: %v", err)
	}
	defer ln.Close()

	// Verify wire bytes match ENet 1.3.18 ProtocolHeader + SendReliable (0x86)
	rawProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawProbe.Close()
	wrapped := NewENetPacketConn(rawProbe, password, false)
	if _, err := wrapped.WriteTo([]byte("ENET_TEST"), rawProbe.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var wire [64]byte
	n, _, err := rawProbe.ReadFrom(wire[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != enetHeaderLen+9 || wire[4] != enetCmdSendReliable || binary.BigEndian.Uint16(wire[8:10]) != 9 {
		t.Fatalf("unexpected ENet 1.3.18 wire header: len=%d cmd=0x%02x dataLen=%d", n, wire[4], binary.BigEndian.Uint16(wire[8:10]))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverDone := make(chan error, 1)
	go func() {
		sConn, aErr := ln.Accept(ctx)
		if aErr != nil {
			serverDone <- aErr
			return
		}
		defer sConn.Close()
		buf := make([]byte, 128)
		if _, rErr := io.ReadFull(sConn, buf[:10]); rErr != nil {
			serverDone <- rErr
			return
		}
		_, wErr := sConn.Write(buf[:10])
		serverDone <- wErr
	}()

	cConn, err := DialENetCarrier(ctx, uConn.LocalAddr().String(), password, 55000)
	if err != nil {
		t.Fatalf("DialENetCarrier failed: %v", err)
	}
	defer cConn.Close()

	msg := []byte("HELLO_ENET")
	if _, err := cConn.Write(msg); err != nil {
		t.Fatalf("cConn.Write: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(cConn, reply); err != nil {
		t.Fatalf("cConn.Read: %v", err)
	}
	if !bytes.Equal(msg, reply) {
		t.Fatalf("ENet reply mismatch: got %q", reply)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server err: %v", err)
	}
}

func TestRTMPCarrierRoundtripAndTLS(t *testing.T) {
	password := "rtmp-test-secret-2026"
	tlsCfg, err := GenerateSelfSignedTLSConfig("live.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLSConfig: %v", err)
	}

	for _, useTLS := range []bool{false, true} {
		name := "rtmp"
		if useTLS {
			name = "rtmps"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverDone := make(chan error, 1)
			go func() {
				raw, aErr := ln.Accept()
				if aErr != nil {
					serverDone <- aErr
					return
				}
				var srvTLS = tlsCfg
				if !useTLS {
					srvTLS = nil
				}
				action, sConn, iErr := InspectRTMPTraffic(raw, srvTLS, "live.example.com", password, false)
				if iErr != nil || action != ActionReverseCarrier {
					serverDone <- iErr
					return
				}
				defer sConn.Close()
				buf := make([]byte, 4096)
				if _, rErr := io.ReadFull(sConn, buf); rErr != nil {
					serverDone <- rErr
					return
				}
				_, wErr := sConn.Write(buf)
				serverDone <- wErr
			}()

			cConn, err := DialRTMPCarrier(func() (net.Conn, error) {
				return net.Dial("tcp", ln.Addr().String())
			}, useTLS, "live.example.com", password)
			if err != nil {
				t.Fatalf("DialRTMPCarrier (%s) failed: %v", name, err)
			}
			defer cConn.Close()

			payload := make([]byte, 4096)
			_, _ = rand.Read(payload)
			if _, err := cConn.Write(payload); err != nil {
				t.Fatalf("cConn.Write: %v", err)
			}
			echoed := make([]byte, 4096)
			if _, err := io.ReadFull(cConn, echoed); err != nil {
				t.Fatalf("cConn.Read: %v", err)
			}
			if !bytes.Equal(payload, echoed) {
				t.Fatalf("%s roundtrip payload mismatch", name)
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("server err: %v", err)
			}
		})
	}
}

func TestConnectionStripeOrderedReassembly(t *testing.T) {
	password := "stripe-test-secret-2026"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	assembler := NewStripeAssembler()
	readyConnCh := make(chan *StripeConn, 1)

	go func() {
		for {
			raw, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				action, sConn, err := InspectStealthTraffic(c, password, false)
				if err != nil || action != ActionReverseCarrier {
					return
				}
				sc, err := assembler.AcceptAuthenticatedLane(sConn)
				if err != nil {
					_ = sConn.Close()
					return
				}
				if sc != nil {
					readyConnCh <- sc
				}
			}(raw)
		}
	}()

	cConn, err := DialStripeCarrier(func() (net.Conn, error) {
		return DialStealthCarrier(func() (net.Conn, error) {
			return net.Dial("tcp", ln.Addr().String())
		}, password)
	}, 4)
	if err != nil {
		t.Fatalf("DialStripeCarrier failed: %v", err)
	}
	defer cConn.Close()

	var sConn *StripeConn
	select {
	case sConn = <-readyConnCh:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for StripeAssembler")
	}
	defer sConn.Close()

	// Send 128 KiB across 4 parallel lanes -> must reassemble strictly in order
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		_, wErr := cConn.Write(payload)
		errCh <- wErr
	}()

	received := make([]byte, len(payload))
	if _, err := io.ReadFull(sConn, received); err != nil {
		t.Fatalf("sConn.ReadFull: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("cConn.Write: %v", wErr)
	}
	if !bytes.Equal(payload, received) {
		t.Fatal("ConnectionStripe 4-lane ordered reassembly payload mismatch")
	}
}
