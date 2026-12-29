package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/http2"
)

// OutboundTestOutcome is the result of testing one outbound against an HTTP(S)
// URL through the node's running Xray instance (or an isolated draft core).
type OutboundTestOutcome struct {
	Status    string // ok, degraded, failed, not_present
	HTTPCode  int
	ConnectMs int64
	TTFBMs    int64
	TotalMs   int64
	ExitIP    string
	Error     string
}

// TestOutbound dials testURL through the live outbound handler identified by
// tag and reports timing, HTTP status and (for /cdn-cgi/trace) the exit IP.
func (c *XrayCore) TestOutbound(ctx context.Context, tag string, testURL string) OutboundTestOutcome {
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	if c == nil || c.ohm == nil || c.ohm.GetHandler(tag) == nil {
		return OutboundTestOutcome{
			Status: "not_present",
			Error:  "outbound handler is not present on this node (check server_ids and confirm the node applied the latest config)",
		}
	}

	baseDial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		targetAddr := addr
		if splitErr == nil && net.ParseIP(host) == nil {
			// Resolve target hostnames to IPv4 first, matching the service probe
			// behaviour and avoiding IPv6 gateway blackholes on VPS nodes.
			if ips, lerr := net.DefaultResolver.LookupIP(dctx, "ip4", host); lerr == nil && len(ips) > 0 {
				targetAddr = net.JoinHostPort(ips[0].String(), port)
			}
		}
		dest, perr := xnet.ParseDestination(network + ":" + targetAddr)
		if perr != nil {
			return nil, perr
		}
		return c.DialOutbound(dctx, tag, dest)
	}

	return runOutboundHTTPProbe(ctx, testURL, baseDial)
}

// runOutboundHTTPProbe performs an HTTP GET to testURL using the provided dial
// function (live handler or isolated draft core) and classifies the result.
func runOutboundHTTPProbe(ctx context.Context, testURL string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) OutboundTestOutcome {
	parsedURL, err := url.Parse(testURL)
	if err != nil {
		return OutboundTestOutcome{Status: "failed", Error: "invalid test_url: " + err.Error()}
	}

	start := time.Now()
	var connectMs int64
	dialer := func(dctx context.Context, network, addr string) (net.Conn, error) {
		conn, derr := dial(dctx, network, addr)
		if derr == nil && connectMs == 0 {
			connectMs = time.Since(start).Milliseconds()
		}
		return conn, derr
	}

	transport := &http.Transport{
		DialContext:         dialer,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 8 * time.Second,
		TLSClientConfig: &tls.Config{
			ServerName: parsedURL.Hostname(),
			MinVersion: tls.VersionTLS12,
		},
	}
	_ = http2.ConfigureTransport(transport)

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return OutboundTestOutcome{Status: "failed", Error: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	ttfbMs := time.Since(start).Milliseconds()
	if err != nil {
		return OutboundTestOutcome{
			Status:    "failed",
			ConnectMs: connectMs,
			TTFBMs:    ttfbMs,
			TotalMs:   time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	totalMs := time.Since(start).Milliseconds()

	status, statusMsg := classifyOutboundTestHTTP(resp.StatusCode)
	outcome := OutboundTestOutcome{
		Status:    status,
		HTTPCode:  resp.StatusCode,
		ConnectMs: connectMs,
		TTFBMs:    ttfbMs,
		TotalMs:   totalMs,
		Error:     statusMsg,
	}
	if strings.HasSuffix(parsedURL.Path, "/cdn-cgi/trace") {
		outcome.ExitIP = parseCloudflareTraceExitIP(body)
	} else if exitIP := parseJSONIPBody(body); exitIP != "" {
		outcome.ExitIP = exitIP
	}
	return outcome
}

// parseJSONIPBody extracts the "ip" field from JSON endpoints such as
// https://api.ipify.org?format=json.
func parseJSONIPBody(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.IP)
}

func classifyOutboundTestHTTP(code int) (string, string) {
	switch {
	case code >= 200 && code < 400:
		return "ok", ""
	case code == 403 || code == 429:
		return "degraded", "challenge/captcha"
	case code == 451 || code >= 500:
		return "degraded", "geo-blocked or service error"
	default:
		// 400/401/404 are normal for endpoints that require auth/tokens.
		return "ok", ""
	}
}

func parseCloudflareTraceExitIP(body []byte) string {
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		}
	}
	return ""
}
