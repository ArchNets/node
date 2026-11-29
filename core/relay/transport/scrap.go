package transport

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Scrap (ported from BackPack) disguises every tunnel connection as an ordinary Chrome
// HTTP/1.1 chunked POST upload to an API endpoint, carrying Noise NNpsk0 Stealth inside
// the chunked request/response bodies.
//
// Each request proves possession of the tunnel password via a replay-protected HMAC cookie
// (`sid=<16B nonce><16B HMAC>`). Unauthenticated probes receive a stock nginx 404 or 400.

const (
	scrapHeadMax  = 8 << 10
	scrapSkew     = 3 // minutes either way a cookie is accepted
	scrapNonceLen = 16
	scrapMACLen   = 16
	scrapCookie   = "sid"
	scrapChunkMax = 32 << 10
	scrapUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var scrapPaths = []string{
	"/upload",
	"/api/v1/sync",
	"/api/upload",
	"/v2/stream",
	"/collect",
	"/api/v1/events",
}

func scrapMAC(password string, nonce []byte, minute int64) []byte {
	if password == "" {
		password = "archnet-default-secret"
	}
	m := hmac.New(sha256.New, []byte(password))
	m.Write([]byte("archnet-scrap-v1"))
	m.Write(nonce)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(minute))
	m.Write(b[:])
	return m.Sum(nil)[:scrapMACLen]
}

func buildScrapRequestHead(password, host string) ([]byte, error) {
	nonce := make([]byte, scrapNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	cookie := base64.RawURLEncoding.EncodeToString(append(nonce, scrapMAC(password, nonce, time.Now().Unix()/60)...))
	host = CleanCustomTLSSNI(host)
	if host == "" {
		host = "cdn.cloudflare.net"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", scrapPaths[mrand.IntN(len(scrapPaths))])
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	b.WriteString("Connection: keep-alive\r\n")
	b.WriteString("User-Agent: " + scrapUA + "\r\n")
	b.WriteString("Accept: */*\r\n")
	b.WriteString("Accept-Encoding: gzip, deflate\r\n")
	b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	b.WriteString("Content-Type: application/octet-stream\r\n")
	fmt.Fprintf(&b, "Cookie: %s=%s\r\n", scrapCookie, cookie)
	b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	return []byte(b.String()), nil
}

var scrapSeen = struct {
	sync.Mutex
	m    map[string]time.Time
	last time.Time
}{m: make(map[string]time.Time)}

func scrapFresh(nonce []byte) bool {
	now := time.Now()
	scrapSeen.Lock()
	defer scrapSeen.Unlock()
	if now.Sub(scrapSeen.last) > time.Minute {
		for k, until := range scrapSeen.m {
			if now.After(until) {
				delete(scrapSeen.m, k)
			}
		}
		scrapSeen.last = now
	}
	k := string(nonce)
	if _, dup := scrapSeen.m[k]; dup {
		return false
	}
	scrapSeen.m[k] = now.Add((2*scrapSkew + 1) * time.Minute)
	return true
}

func verifyScrapCookie(cookieVal, password string, consumeNonce bool) bool {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cookieVal))
	if err != nil || len(raw) != scrapNonceLen+scrapMACLen {
		return false
	}
	nonce, mac := raw[:scrapNonceLen], raw[scrapNonceLen:]
	now := time.Now().Unix() / 60
	for d := int64(-scrapSkew); d <= scrapSkew; d++ {
		if hmac.Equal(mac, scrapMAC(password, nonce, now+d)) {
			if !consumeNonce {
				return true
			}
			return scrapFresh(nonce)
		}
	}
	return false
}

func scrapAuthorised(req *http.Request, password string) bool {
	if req.Method != http.MethodPost {
		return false
	}
	c, err := req.Cookie(scrapCookie)
	if err != nil {
		return false
	}
	return verifyScrapCookie(c.Value, password, true)
}

// VerifyScrapInitiator inspects raw HTTP header bytes on a shared-port demuxer without consuming the replay nonce.
func VerifyScrapInitiator(password string, data []byte) bool {
	if !bytes.HasPrefix(data, []byte("POST ")) {
		return false
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		return false
	}
	c, err := req.Cookie(scrapCookie)
	if err != nil {
		return false
	}
	return verifyScrapCookie(c.Value, password, false)
}

const scrapOKTemplate = "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: %s\r\nContent-Type: application/octet-stream\r\n" +
	"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\nCache-Control: no-store\r\n\r\n"

const scrapBadRequestBody = "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

func scrapBadRequestPage() []byte {
	return []byte(fmt.Sprintf(
		"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat), len(scrapBadRequestBody), scrapBadRequestBody,
	))
}

// DialScrapCarrier dials TCP via dialCtx, sends an HTTP/1.1 chunked POST disguise header,
// and applies optional inner encryption ("stealth" default, "xor", or "none") inside the chunked body.
func DialScrapCarrier(dialCtx CarrierDialer, host, password string, encMode ...string) (net.Conn, error) {
	head, err := buildScrapRequestHead(password, host)
	if err != nil {
		return nil, err
	}
	conn, err := dialCtx()
	if err != nil {
		return nil, err
	}
	TuneTCPConn(conn)
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(head); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ch := &scrapChunkConn{
		Conn:      conn,
		r:         bufio.NewReaderSize(conn, 8192),
		awaitHead: true,
	}
	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	w, err := HandshakeInnerStreamClient(ch, enc, password, true, true)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return w, nil
}

// InspectScrapTraffic inspects an incoming connection on Entry for a valid Scrap HTTP/1.1 POST cookie.
// Authenticated tunnels proceed with optional inner encryption inside chunked HTTP bodies; unauthenticated scanners
// receive a deterministic nginx 404/400 decoy response (or are forwarded if hasUserForwarder is true).
func InspectScrapTraffic(conn net.Conn, password string, hasUserForwarder bool, encMode ...string) (InspectAction, net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var captured bytes.Buffer
	tee := io.TeeReader(io.LimitReader(conn, scrapHeadMax), &captured)
	br := bufio.NewReaderSize(tee, scrapHeadMax)
	req, err := http.ReadRequest(br)
	if err != nil {
		raw := captured.Bytes()
		if hasUserForwarder && len(raw) > 0 {
			_ = conn.SetReadDeadline(time.Time{})
			return ActionUserClient, NewPrefixConn(conn, raw), nil
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write(scrapBadRequestPage())
		}
		_ = conn.Close()
		return ActionDPIProbe, nil, errors.New("scrap: invalid http request")
	}

	if !scrapAuthorised(req, password) {
		raw := captured.Bytes()
		if hasUserForwarder && len(raw) > 0 {
			_ = conn.SetReadDeadline(time.Time{})
			return ActionUserClient, NewPrefixConn(conn, raw), nil
		}
		reqHead := string(raw)
		ServeDecoyHTTP(conn, reqHead, password)
		return ActionDPIProbe, nil, errors.New("scrap: unauthorized http probe")
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(fmt.Sprintf(scrapOKTemplate, time.Now().UTC().Format(http.TimeFormat)))); err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}

	// Preserve any body bytes already read by br during http.ReadRequest
	var reader io.Reader = conn
	if buffered := br.Buffered(); buffered > 0 {
		rem := make([]byte, buffered)
		n, _ := io.ReadFull(br, rem)
		if n > 0 {
			reader = io.MultiReader(bytes.NewReader(rem[:n]), conn)
		}
	}
	ch := &scrapChunkConn{
		Conn: conn,
		r:    bufio.NewReaderSize(reader, 8192),
	}
	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	sConn, err := HandshakeInnerStreamServer(ch, enc, password, true, true)
	if err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}
	return ActionReverseCarrier, sConn, nil
}

type scrapChunkConn struct {
	net.Conn
	r         *bufio.Reader
	awaitHead bool

	wmu sync.Mutex
	wb  []byte

	rmu  sync.Mutex
	left int
}

func (c *scrapChunkConn) NetConn() net.Conn { return c.Conn }

func (c *scrapChunkConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > scrapChunkMax {
			n = scrapChunkMax
		}
		c.wb = strconv.AppendInt(c.wb[:0], int64(n), 16)
		c.wb = append(c.wb, '\r', '\n')
		c.wb = append(c.wb, p[:n]...)
		c.wb = append(c.wb, '\r', '\n')
		if _, err := c.Conn.Write(c.wb); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *scrapChunkConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.awaitHead {
		resp, err := http.ReadResponse(c.r, nil)
		if err != nil {
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("scrap: unexpected status %s", resp.Status)
		}
		c.awaitHead = false
	}
	for c.left == 0 {
		line, err := c.r.ReadSlice('\n')
		if err != nil {
			return 0, err
		}
		size := strings.TrimSpace(string(line))
		if i := strings.IndexByte(size, ';'); i >= 0 {
			size = size[:i]
		}
		n, err := strconv.ParseInt(size, 16, 32)
		if err != nil || n < 0 || n > scrapChunkMax {
			return 0, fmt.Errorf("scrap: invalid chunk header %q", size)
		}
		if n == 0 {
			return 0, io.EOF
		}
		c.left = int(n)
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= n
	if c.left == 0 && err == nil {
		var crlf [2]byte
		if _, err = io.ReadFull(c.r, crlf[:]); err == nil && (crlf[0] != '\r' || crlf[1] != '\n') {
			err = errors.New("scrap: malformed chunk trailer")
		}
	}
	return n, err
}
