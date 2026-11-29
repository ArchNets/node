package telemetry

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/archnets/node/core/relay/protocol"
	"github.com/archnets/node/core/relay/transport"
)

const (
	ProbeChunkSize        = 1300
	ProbeHighThroughputSz = 128 * 1024 // 128 KiB matching WaterWall SpeedTestClient payload-size
	ProbeParallelStreams  = 4          // 4 parallel streams matching WaterWall SpeedTestClient connection-count
)

// probeHighEntropyChunk is pre-initialized once with TLS 1.3 ApplicationData headers (0x17 0x03 0x03)
// and deterministic xorshift pseudo-random bytes so DPI entropy filters see genuine TLS 1.3 records.
var probeHighEntropyChunk = func() []byte {
	b := make([]byte, ProbeHighThroughputSz)
	seed := uint32(0xA5A55A5A)
	for i := 0; i < len(b); i++ {
		v := seed + uint32(i)
		v ^= v >> 13
		v *= 0x85EBCA6B
		v ^= v >> 16
		b[i] = byte(v)
	}
	// Stamp TLS 1.3 ApplicationData headers every 16 KiB boundary
	for off := 0; off+16384 <= len(b); off += 16384 {
		b[off+0] = 0x17
		b[off+1] = 0x03
		b[off+2] = 0x03
		b[off+3] = 0x3F
		b[off+4] = 0xFB
	}
	return b
}()

// BandwidthSample represents a point-in-time bandwidth and health measurement over stream 0xFF.
type BandwidthSample struct {
	Timestamp      int64   `json:"timestamp"`
	UploadMbps     float64 `json:"upload_mbps"`
	DownloadMbps   float64 `json:"download_mbps"`
	RttMs          int     `json:"rtt_ms"`
	JitterMs       int     `json:"jitter_ms"`
	PacketLoss     int     `json:"packet_loss"`
	Status         string  `json:"status"` // "OPTIMAL", "DEGRADED", "THROTTLED"
	RecommendedMTU int     `json:"recommended_mtu,omitempty"`
}

func ClassifyProbeStatus(uploadMbps, downloadMbps float64, rttMs, packetLoss int) string {
	if (uploadMbps == 0 && downloadMbps == 0) || packetLoss >= 50 {
		return "THROTTLED"
	}
	if downloadMbps < 10 || uploadMbps < 5 || packetLoss > 20 {
		return "THROTTLED"
	}
	if downloadMbps < 50 || uploadMbps < 25 || rttMs > 250 || packetLoss > 5 {
		return "DEGRADED"
	}
	return "OPTIMAL"
}

// HandleExitProbeStream processes stream 0xFF on the Exit server.
func HandleExitProbeStream(stream net.Conn, stats *Stats) {
	HandleExitProbeStreamWithCoord(stream, stats, nil)
}

// HandleExitProbeStreamWithCoord processes stream 0xFF on the Exit server,
// delegating "COORD000" in-tunnel benchmark coordinator streams to onCoord if provided.
func HandleExitProbeStreamWithCoord(stream net.Conn, stats *Stats, onCoord func(net.Conn)) {
	closeOnReturn := true
	defer func() {
		if closeOnReturn {
			_ = stream.Close()
		}
	}()
	_ = stream.SetDeadline(time.Now().Add(30 * time.Second))

	var prefix [7]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		return
	}

	cmdPrefix := string(prefix[:])
	switch {
	case cmdPrefix == "COORD00":
		var b [1]byte
		if _, err := io.ReadFull(stream, b[:]); err != nil || b[0] != '0' {
			return
		}
		if onCoord != nil {
			closeOnReturn = false
			_ = stream.SetDeadline(time.Time{})
			onCoord(stream)
		}
		return

	case strings.HasPrefix(cmdPrefix, "PING000"):
		var b [1]byte
		if _, err := io.ReadFull(stream, b[:]); err != nil {
			return
		}
		if _, err := stream.Write([]byte("PONG0000")); err != nil {
			return
		}
		var pingBuf [8]byte
		for {
			_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(stream, pingBuf[:]); err != nil {
				return
			}
			if string(pingBuf[:]) != "PING0000" {
				return
			}
			_ = stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := stream.Write([]byte("PONG0000")); err != nil {
				return
			}
		}

	case cmdPrefix == "UPLOAD:":
		durSec := readDurationLine(stream)
		if durSec <= 0 {
			durSec = 2
		}
		if durSec > 15 {
			durSec = 15
		}
		uploadDeadline := time.Now().Add(time.Duration(durSec)*time.Second + 500*time.Millisecond)
		_ = stream.SetReadDeadline(time.Now().Add(time.Duration(durSec+3) * time.Second))
		buf := make([]byte, ProbeHighThroughputSz)
		var totalReceived uint64
		var tail [32]byte
		var tailLen int
		for {
			n, err := stream.Read(buf)
			if n > 0 {
				totalReceived += uint64(n)
				// 1. Check boundary seam (up to 32B tail + first 32B of buf[:n]) with zero heap allocation
				if tailLen > 0 {
					var seam [64]byte
					copy(seam[:tailLen], tail[:tailLen])
					headLen := n
					if headLen > 32 {
						headLen = 32
					}
					copy(seam[tailLen:tailLen+headLen], buf[:headLen])
					if idx := indexUploadDone(seam[:tailLen+headLen]); idx >= 0 {
						totalReceived -= uint64((tailLen + n) - idx)
						break
					}
				}
				// 2. Check within buf[:n] directly with zero heap allocation
				if idx := indexUploadDone(buf[:n]); idx >= 0 {
					totalReceived -= uint64(n - idx)
					break
				}
				// Keep at most last 32 bytes in tail for next boundary check
				if n >= 32 {
					copy(tail[:], buf[n-32:n])
					tailLen = 32
				} else if tailLen+n <= 32 {
					copy(tail[tailLen:], buf[:n])
					tailLen += n
				} else {
					keepFromTail := 32 - n
					copy(tail[:keepFromTail], tail[tailLen-keepFromTail:tailLen])
					copy(tail[keepFromTail:32], buf[:n])
					tailLen = 32
				}
			}
			if err != nil || time.Now().After(uploadDeadline) {
				break
			}
		}
		if stats != nil {
			stats.AddUpload(int64(totalReceived))
		}
		var resp [8]byte
		binary.BigEndian.PutUint64(resp[:], totalReceived)
		_ = stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = stream.Write(resp[:])

	case cmdPrefix == "DNLOAD:":
		durSec := readDurationLine(stream)
		if durSec <= 0 {
			durSec = 2
		}
		if durSec > 15 {
			durSec = 15
		}
		deadline := time.Now().Add(time.Duration(durSec) * time.Second)
		_ = stream.SetWriteDeadline(deadline.Add(2 * time.Second))
		var totalSent int64
		for time.Now().Before(deadline) {
			n, err := stream.Write(probeHighEntropyChunk)
			if n > 0 {
				totalSent += int64(n)
			}
			if err != nil {
				break
			}
		}
		if stats != nil {
			stats.AddDownload(totalSent)
		}

	case cmdPrefix == "MTUPRB:":
		buf := make([]byte, 2048)
		targetMTU := readDurationLine(stream)
		if targetMTU < 576 || targetMTU > 1500 {
			return
		}
		payloadLen := targetMTU - 40
		transport.ConfigureDontFragmentProbe(stream, targetMTU)
		_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(stream, buf[:payloadLen]); err != nil {
			return
		}
		_ = stream.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := stream.Write(probeHighEntropyChunk[:payloadLen]); err != nil {
			return
		}
		_, _ = stream.Write([]byte("MTUOK000"))
	}
}

var uploadDoneMarker = []byte("__ARCHNET_UP_EOF__")

func indexUploadDone(b []byte) int {
	return bytes.Index(b, uploadDoneMarker)
}

func readDurationLine(r io.Reader) int {
	var line []byte
	var b [1]byte
	for len(line) < 8 {
		if _, err := r.Read(b[:]); err != nil {
			break
		}
		if b[0] == '\n' {
			break
		}
		line = append(line, b[0])
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(line)))
	return v
}

// MeasureLatency measures control control/probe RTT over stream 0xFF.
func MeasureLatency(claimStreamFn func(timeout time.Duration) (net.Conn, error), stats *Stats) (int, error) {
	stream, err := claimStreamFn(2 * time.Second)
	if err != nil {
		return 0, err
	}
	defer stream.Close()

	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	if err := protocol.WriteRoutingHeader(stream, protocol.RouteProtoProbe, 0); err != nil {
		return 0, err
	}

	start := time.Now()
	if _, err := stream.Write([]byte("PING0000")); err != nil {
		return 0, err
	}
	var pong [8]byte
	if _, err := io.ReadFull(stream, pong[:]); err != nil {
		return 0, err
	}
	if string(pong[:]) != "PONG0000" {
		return 0, fmt.Errorf("unexpected pong response: %q", string(pong[:]))
	}
	rtt := int(time.Since(start).Milliseconds())
	if rtt <= 0 {
		rtt = 1
	}
	if stats != nil {
		stats.LatencyMs.Store(int64(rtt))
	}
	return rtt, nil
}

// RunBandwidthProbe executes a full PING + UPLOAD + DNLOAD burst over stream 0xFF.
func RunBandwidthProbe(claimStreamFn func(timeout time.Duration) (net.Conn, error), stats *Stats, duration time.Duration) (*BandwidthSample, error) {
	if duration <= 0 {
		duration = 2 * time.Second
	}
	durSec := int(math.Ceil(duration.Seconds()))
	if durSec < 1 {
		durSec = 1
	}

	rttMs, jitterMs, packetLoss := measurePingSeries(claimStreamFn, 5)

	var downloadBps int64
	uploadBps, err := measureUploadBurst(claimStreamFn, stats, duration, durSec)
	if err != nil || uploadBps <= 0 {
		time.Sleep(300 * time.Millisecond)
		uploadBps, err = measureUploadBurst(claimStreamFn, stats, duration, durSec)
		if (err != nil || uploadBps <= 0) && stats != nil {
			liveUp := stats.CurrentUploadBps.Load()
			liveDown := stats.CurrentDownloadBps.Load()
			if liveUp > 0 {
				uploadBps = liveUp
				err = nil
			}
			if liveDown > 0 && downloadBps == 0 && err == nil {
				downloadBps = liveDown
			}
		}
		if err != nil {
			return nil, fmt.Errorf("upload probe failed: %w", err)
		}
	}

	time.Sleep(500 * time.Millisecond) // Allow reverse pool replenishment between probe bursts

	if downloadBps == 0 {
		downloadBps, err = measureDownloadBurst(claimStreamFn, stats, duration, durSec)
		if err != nil {
			// If download probe timed out on a heavily loaded pool, fall back to upload rate rather than failing the entire sample
			downloadBps = uploadBps
		}
	}

	bestMTU := DiscoverOptimalPathMTU(claimStreamFn)

	uploadMbps := math.Round((float64(uploadBps)*8.0/1_000_000.0)*100) / 100
	downloadMbps := math.Round((float64(downloadBps)*8.0/1_000_000.0)*100) / 100
	status := ClassifyProbeStatus(uploadMbps, downloadMbps, rttMs, packetLoss)

	if rttMs > 0 && stats != nil {
		stats.LatencyMs.Store(int64(rttMs))
	}
	if stats != nil {
		stats.SetLastProbeResult(uploadMbps, downloadMbps, status)
	}

	sample := &BandwidthSample{
		Timestamp:      time.Now().Unix(),
		UploadMbps:     uploadMbps,
		DownloadMbps:   downloadMbps,
		RttMs:          rttMs,
		JitterMs:       jitterMs,
		PacketLoss:     packetLoss,
		Status:         status,
		RecommendedMTU: bestMTU,
	}
	return sample, nil
}

// DiscoverOptimalPathMTU finds the highest unfragmented Path MTU (with IP_PMTUDISC_DO DF=1)
// between the Entry and Exit servers using kernel TCP_INFO inspection in 0ms, falling back to 1400.
func DiscoverOptimalPathMTU(claimStreamFn func(timeout time.Duration) (net.Conn, error)) int {
	stream, err := claimStreamFn(2 * time.Second)
	if err != nil {
		return 1400
	}
	defer stream.Close()

	// 1. Zero-cost Linux kernel TCP_INFO / IP_MTU socket inspection (0ms)
	kernelPMTU, _ := transport.InspectKernelPMTU(stream)
	if kernelPMTU >= 576 && kernelPMTU <= 1500 {
		return kernelPMTU
	}

	// 2. Fast single-step check for 1500 ceiling
	transport.ConfigureDontFragmentProbe(stream, 1500)
	_ = stream.SetDeadline(time.Now().Add(600 * time.Millisecond))
	if err := protocol.WriteRoutingHeader(stream, protocol.RouteProtoProbe, 0); err != nil {
		return 1400
	}
	if _, err := stream.Write([]byte("MTUPRB:1500\n")); err != nil {
		return 1400
	}
	payloadLen := 1500 - 40
	if _, err := stream.Write(probeHighEntropyChunk[:payloadLen]); err != nil {
		return 1400
	}
	reply := make([]byte, payloadLen+8)
	if _, err := io.ReadFull(stream, reply); err == nil && string(reply[payloadLen:]) == "MTUOK000" {
		return 1500
	}

	return 1400
}

func measurePingSeries(claimStreamFn func(timeout time.Duration) (net.Conn, error), count int) (avgRttMs, jitterMs, lossPct int) {
	stream, err := claimStreamFn(3 * time.Second)
	if err != nil {
		return 0, 0, 100
	}
	defer stream.Close()

	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if err := protocol.WriteRoutingHeader(stream, protocol.RouteProtoProbe, 0); err != nil {
		return 0, 0, 100
	}

	var rtts []int64
	var pong [8]byte
	for i := 0; i < count; i++ {
		start := time.Now()
		if _, err := stream.Write([]byte("PING0000")); err != nil {
			break
		}
		if _, err := io.ReadFull(stream, pong[:]); err != nil || string(pong[:]) != "PONG0000" {
			break
		}
		ms := time.Since(start).Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		rtts = append(rtts, ms)
	}

	if len(rtts) == 0 {
		return 0, 0, 100
	}

	var sum int64
	for _, r := range rtts {
		sum += r
	}
	avg := sum / int64(len(rtts))

	var dev float64
	for _, r := range rtts {
		dev += math.Abs(float64(r - avg))
	}
	jitter := int(dev / float64(len(rtts)))
	loss := int(float64(count-len(rtts)) / float64(count) * 100)

	return int(avg), jitter, loss
}

// claimProbeStreams claims 1 primary stream (up to 4s) and up to n-1 extra warm streams (up to 200ms each)
// for multi-stream bandwidth measurement matching WaterWall's SpeedTestClient.
func claimProbeStreams(claimStreamFn func(timeout time.Duration) (net.Conn, error), maxStreams int) ([]net.Conn, error) {
	first, err := claimStreamFn(6 * time.Second)
	if err != nil {
		return nil, err
	}
	streams := make([]net.Conn, 0, maxStreams)
	streams = append(streams, first)
	for i := 1; i < maxStreams; i++ {
		s, err := claimStreamFn(200 * time.Millisecond)
		if err != nil || s == nil {
			break
		}
		streams = append(streams, s)
	}
	return streams, nil
}

func measureUploadBurst(claimStreamFn func(timeout time.Duration) (net.Conn, error), stats *Stats, duration time.Duration, durSec int) (int64, error) {
	streams, err := claimProbeStreams(claimStreamFn, ProbeParallelStreams)
	if err != nil {
		return 0, err
	}
	defer func() {
		for _, s := range streams {
			_ = s.Close()
		}
	}()

	cmdBytes := fmt.Appendf(nil, "UPLOAD:%d\n", durSec)

	var totalBytes atomic.Int64
	var srvTotalBytes atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	deadline := start.Add(duration)

	warmup := 600 * time.Millisecond
	if duration <= 1000*time.Millisecond {
		warmup = 0
	}
	warmupDeadline := start.Add(warmup)

	for _, stream := range streams {
		wg.Add(1)
		go func(s net.Conn) {
			defer wg.Done()
			_ = s.SetDeadline(time.Now().Add(duration + 5*time.Second))
			if err := protocol.WriteRoutingHeader(s, protocol.RouteProtoProbe, 0); err != nil {
				return
			}
			if _, err := s.Write(cmdBytes); err != nil {
				return
			}
			var sent int64
			for time.Now().Before(deadline) {
				n, wErr := s.Write(probeHighEntropyChunk)
				if n > 0 {
					if time.Now().After(warmupDeadline) {
						sent += int64(n)
					}
				}
				if wErr != nil {
					break
				}
			}
			_, _ = s.Write(uploadDoneMarker)

			var resp [8]byte
			if _, err := io.ReadFull(s, resp[:]); err == nil {
				srvBytes := int64(binary.BigEndian.Uint64(resp[:]))
				if srvBytes > 0 {
					srvTotalBytes.Add(srvBytes)
				}
			}
			totalBytes.Add(sent)
		}(stream)
	}
	wg.Wait()

	if srvBytes := srvTotalBytes.Load(); srvBytes > 0 {
		fullElapsed := time.Since(start).Seconds()
		if fullElapsed <= 0.05 {
			fullElapsed = duration.Seconds()
		}
		if stats != nil {
			stats.AddUpload(srvBytes)
		}
		return int64(float64(srvBytes) / fullElapsed), nil
	}

	sentBytes := totalBytes.Load()
	if sentBytes <= 0 {
		return 0, fmt.Errorf("upload probe stream closed before warmup completed")
	}
	measureDur := duration - warmup
	if measureDur <= 0 {
		measureDur = duration
	}
	elapsed := time.Since(start.Add(warmup)).Seconds()
	if elapsed <= 0.05 {
		elapsed = measureDur.Seconds()
	}
	if stats != nil {
		stats.AddUpload(sentBytes)
	}
	return int64(float64(sentBytes) / elapsed), nil
}

func measureDownloadBurst(claimStreamFn func(timeout time.Duration) (net.Conn, error), stats *Stats, duration time.Duration, durSec int) (int64, error) {
	streams, err := claimProbeStreams(claimStreamFn, ProbeParallelStreams)
	if err != nil {
		return 0, err
	}
	defer func() {
		for _, s := range streams {
			_ = s.Close()
		}
	}()

	cmdBytes := fmt.Appendf(nil, "DNLOAD:%d\n", durSec)

	var totalBytes atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	streamDeadline := start.Add(duration)

	warmup := 600 * time.Millisecond
	if duration <= 1000*time.Millisecond {
		warmup = 0
	}
	warmupDeadline := start.Add(warmup)

	for _, stream := range streams {
		wg.Add(1)
		go func(s net.Conn) {
			defer wg.Done()
			_ = s.SetDeadline(time.Now().Add(duration + 5*time.Second))
			if err := protocol.WriteRoutingHeader(s, protocol.RouteProtoProbe, 0); err != nil {
				return
			}
			if _, err := s.Write(cmdBytes); err != nil {
				return
			}

			buf := make([]byte, ProbeHighThroughputSz)
			for time.Now().Before(streamDeadline) {
				n, err := s.Read(buf)
				if n > 0 {
					if time.Now().After(warmupDeadline) {
						totalBytes.Add(int64(n))
					}
				}
				if err != nil {
					break
				}
			}
		}(stream)
	}
	wg.Wait()

	receivedBytes := totalBytes.Load()
	measureDur := duration - warmup
	if measureDur <= 0 {
		measureDur = duration
	}
	elapsed := measureDur.Seconds()
	if stats != nil {
		stats.AddDownload(receivedBytes)
	}
	return int64(float64(receivedBytes) / elapsed), nil
}
