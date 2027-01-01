package transport

import (
	"io"
	"net"
	"strings"
	"testing"
)

func TestDialTCPCarrierErrorMessages(t *testing.T) {
	t.Run("eof waiting ack", func(t *testing.T) {
		client, server := net.Pipe()
		go func() {
			var token [32]byte
			_, _ = io.ReadFull(server, token[:])
			_ = server.Close()
		}()
		_, err := DialTCPCarrier(func() (net.Conn, error) { return client, nil }, "test-password")
		if err == nil || !strings.Contains(err.Error(), "tcp carrier auth ack failed") {
			t.Fatalf("expected ack failed error, got %v", err)
		}
	})

	t.Run("invalid ack byte", func(t *testing.T) {
		client, server := net.Pipe()
		go func() {
			var token [32]byte
			_, _ = io.ReadFull(server, token[:])
			_, _ = server.Write([]byte{0x01})
			_ = server.Close()
		}()
		_, err := DialTCPCarrier(func() (net.Conn, error) { return client, nil }, "test-password")
		if err == nil || !strings.Contains(err.Error(), "tcp carrier auth ack invalid: got 0x01 want 0xa5") {
			t.Fatalf("expected invalid ack error, got %v", err)
		}
	})
}
