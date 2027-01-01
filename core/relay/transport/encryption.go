package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	EncDefault = ""
	EncNone    = "none"
	EncXOR     = "xor"
	EncStealth = "stealth"
)

// NormalizeEncryptionMode normalizes user/config encryption names to "", "none", "xor", or "stealth".
func NormalizeEncryptionMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "default":
		return EncDefault
	case "none", "plain", "off", "false":
		return EncNone
	case "xor", "obfs":
		return EncXOR
	case "stealth", "noise", "nnpsk0", "aead":
		return EncStealth
	default:
		return EncDefault
	}
}

func resolveEffectiveEncryption(mode string, defaultStealth bool) string {
	norm := NormalizeEncryptionMode(mode)
	if norm != EncDefault {
		return norm
	}
	if defaultStealth {
		return EncStealth
	}
	return EncNone
}

// xorConn wraps a net.Conn with a fast 32-byte rolling XOR mask derived via HMAC-SHA256 from password.
// Matches WaterWall's ObfuscatorClient/Server (XOR) pattern with near-zero CPU overhead.
type xorConn struct {
	net.Conn
	key      [32]byte
	writeMu  sync.Mutex
	writePos uint64
	writeBuf []byte
	readMu   sync.Mutex
	readPos  uint64
}

// NewXORConn wraps conn in a keyed rolling XOR stream obfuscation layer.
func NewXORConn(conn net.Conn, password string) net.Conn {
	if password == "" {
		password = "archnet-default-secret"
	}
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write([]byte("archnet-xor-obfs-v1"))
	sum := mac.Sum(nil)
	xc := &xorConn{Conn: conn}
	copy(xc.key[:], sum[:32])
	return xc
}

func (c *xorConn) NetConn() net.Conn { return c.Conn }

func (c *xorConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if cap(c.writeBuf) < len(p) {
		c.writeBuf = make([]byte, len(p))
	}
	out := c.writeBuf[:len(p)]
	pos := c.writePos
	for i, b := range p {
		out[i] = b ^ c.key[(pos+uint64(i))&31]
	}
	n, err := c.Conn.Write(out)
	c.writePos += uint64(n)
	return n, err
}

func (c *xorConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.Conn.Read(p)
	if n > 0 {
		pos := c.readPos
		for i := 0; i < n; i++ {
			p[i] ^= c.key[(pos+uint64(i))&31]
		}
		c.readPos += uint64(n)
	}
	return n, err
}

// AuthenticateStreamClient sends the 32-byte PoolNonce HMAC token and waits for the 1-byte ACK.
func AuthenticateStreamClient(conn net.Conn, password string) (net.Conn, error) {
	key, err := DeriveRealityKey(password, "archnet-tcp-pool")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	token, err := GenerateRealityToken(key, tcpAuthMagic)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(token[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("stream carrier auth ack failed: %w", err)
	}
	if ack[0] != tcpAuthAckByte {
		_ = conn.Close()
		return nil, fmt.Errorf("stream carrier auth ack invalid: got 0x%02x want 0x%02x", ack[0], tcpAuthAckByte)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// AuthenticateStreamServer validates the 32-byte PoolNonce HMAC token and sends the 1-byte ACK.
func AuthenticateStreamServer(conn net.Conn, password string) (net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var token [32]byte
	if _, err := io.ReadFull(conn, token[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	key, err := DeriveRealityKey(password, "archnet-tcp-pool")
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("stream carrier auth key derive failed: %w", err)
	}
	if !VerifyRealityToken(key, token[:], tcpAuthMagic) {
		_ = conn.Close()
		return nil, errors.New("stream carrier auth token invalid or expired")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{tcpAuthAckByte}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// HandshakeInnerStreamClient applies the requested encryption mode ("none", "xor", or "stealth")
// on a carrier stream. If outerAuthenticated is false, "none" and "xor" perform the fast 32-byte
// HMAC token exchange so unauthenticated probes cannot inject streams.
func HandshakeInnerStreamClient(conn net.Conn, encMode, password string, defaultStealth, outerAuthenticated bool) (net.Conn, error) {
	mode := resolveEffectiveEncryption(encMode, defaultStealth)
	switch mode {
	case EncStealth:
		return HandshakeStealthClientConn(conn, password)
	case EncXOR:
		if !outerAuthenticated {
			var err error
			conn, err = AuthenticateStreamClient(conn, password)
			if err != nil {
				return nil, err
			}
		}
		_ = conn.SetDeadline(time.Time{})
		return NewXORConn(conn, password), nil
	default: // EncNone
		if !outerAuthenticated {
			return AuthenticateStreamClient(conn, password)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

// HandshakeInnerStreamServer applies the responder side of HandshakeInnerStreamClient.
func HandshakeInnerStreamServer(conn net.Conn, encMode, password string, defaultStealth, outerAuthenticated bool) (net.Conn, error) {
	mode := resolveEffectiveEncryption(encMode, defaultStealth)
	switch mode {
	case EncStealth:
		return HandshakeStealthServerConn(conn, password)
	case EncXOR:
		if !outerAuthenticated {
			var err error
			conn, err = AuthenticateStreamServer(conn, password)
			if err != nil {
				return nil, err
			}
		}
		_ = conn.SetDeadline(time.Time{})
		return NewXORConn(conn, password), nil
	default: // EncNone
		if !outerAuthenticated {
			return AuthenticateStreamServer(conn, password)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}
