package transport

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
)

func TestEncryptionModesNoneXORStealth(t *testing.T) {
	pw := "enc-mode-secret-2026"
	for _, mode := range []string{EncNone, EncXOR, EncStealth} {
		t.Run(mode, func(t *testing.T) {
			cRaw, sRaw := net.Pipe()
			defer cRaw.Close()
			defer sRaw.Close()

			srvErr := make(chan error, 1)
			go func() {
				sConn, err := HandshakeInnerStreamServer(sRaw, mode, pw, true, false)
				if err != nil {
					srvErr <- err
					return
				}
				buf := make([]byte, 2048)
				if _, err := io.ReadFull(sConn, buf); err != nil {
					srvErr <- err
					return
				}
				_, err = sConn.Write(buf)
				srvErr <- err
			}()

			cConn, err := HandshakeInnerStreamClient(cRaw, mode, pw, true, false)
			if err != nil {
				t.Fatalf("HandshakeInnerStreamClient (%s): %v", mode, err)
			}

			msg := make([]byte, 2048)
			_, _ = rand.Read(msg)
			if _, err := cConn.Write(msg); err != nil {
				t.Fatalf("cConn.Write: %v", err)
			}
			reply := make([]byte, 2048)
			if _, err := io.ReadFull(cConn, reply); err != nil {
				t.Fatalf("cConn.Read: %v", err)
			}
			if !bytes.Equal(msg, reply) {
				t.Fatalf("payload mismatch for mode=%s", mode)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server err (%s): %v", mode, err)
			}
		})
	}
}

func TestAsymmetricHalfDuplexPair(t *testing.T) {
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

	matcher := NewHalfDuplexMatcher()
	defer matcher.Close()

	pairedCh := make(chan *HalfDuplexConn, 1)
	acceptFrom := func(ln net.Listener) {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				hd, hErr := matcher.AcceptHalf(conn)
				if hErr == nil && hd != nil {
					pairedCh <- hd
				}
			}(c)
		}
	}
	go acceptFrom(upLn)
	go acceptFrom(downLn)

	cliHD, err := DialAsymmetricHalfDuplexPair(
		func() (net.Conn, error) { return net.Dial("tcp", upLn.Addr().String()) },
		func() (net.Conn, error) { return net.Dial("tcp", downLn.Addr().String()) },
	)
	if err != nil {
		t.Fatalf("DialAsymmetricHalfDuplexPair failed: %v", err)
	}
	defer cliHD.Close()

	srvHD := <-pairedCh
	defer srvHD.Close()

	// Verify Exit (cliHD) -> Entry (srvHD) and Entry -> Exit across the two separate listeners
	go func() {
		buf := make([]byte, 16)
		if _, rErr := io.ReadFull(cliHD, buf); rErr == nil {
			_, _ = cliHD.Write([]byte("DOWN_FROM_443__!"))
		}
	}()

	if _, err := srvHD.Write([]byte("UP_OVER_RTMP1935")); err != nil {
		t.Fatalf("srvHD.Write: %v", err)
	}
	got := make([]byte, 16)
	if _, err := io.ReadFull(srvHD, got); err != nil {
		t.Fatalf("srvHD.Read: %v", err)
	}
	if string(got) != "DOWN_FROM_443__!" {
		t.Fatalf("expected DOWN_FROM_443__!, got %q", got)
	}
}
