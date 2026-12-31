package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/core/relay/transport"
)

// ─── KCP gaming UDP datagram fast path ──────────────────────────────────────
// TCP streams use KCP+smux; UDP forwarders on the same KCP tunnel can instead
// travel beside KCP as encrypted, optionally FEC-protected UDP datagrams. This
// avoids KCP reliable-stream head-of-line blocking/retransmission for game UDP.

type kcpEntryFlow struct {
	id         uint64
	clientKey  string
	udpConn    *net.UDPConn
	clientAddr *net.UDPAddr
	targetPort uint16
	peer       net.Addr
	lastActive atomic.Int64
	gaming     bool
}

type kcpExitFlow struct {
	id         uint64
	udpConn    *net.UDPConn
	targetPort uint16
	copies     int
	lastActive atomic.Int64
	peerMu     sync.RWMutex
	peer       net.Addr
	closeOnce  sync.Once
}

func (f *kcpExitFlow) close() {
	f.closeOnce.Do(func() {
		if f.udpConn != nil {
			_ = f.udpConn.Close()
		}
	})
}

var kcpFlowIDSeq atomic.Uint64

func nextKCPUDPFlowID() uint64 {
	for {
		id := kcpFlowIDSeq.Add(1)
		var rb [8]byte
		_, _ = rand.Read(rb[:])
		id ^= binary.BigEndian.Uint64(rb[:])
		if id != 0 {
			return id
		}
	}
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := make(net.IP, len(a.IP))
	copy(ip, a.IP)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}

func (e *Engine) kcpDatagramEnabled() bool {
	if e.cfg.Transport != "kcp" {
		return false
	}
	if e.cfg.KCPDatagram || strings.EqualFold(strings.TrimSpace(e.cfg.KCPProfile), transport.KCPProfileGaming) {
		return true
	}
	for _, f := range e.cfg.Forwarders {
		if f.GamingMode {
			return true
		}
	}
	return false
}

func (e *Engine) getKCPDatagram() *transport.KCPDatagramChannel {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.kcpDatagram
}

func (e *Engine) startKCPDatagramListener(side net.PacketConn) error {
	cfg := e.kcpSettings()
	ch, err := transport.NewKCPDatagramChannel(side, e.cfg.Password, e.cfg.Role == "entry", nil, cfg.DataShards, cfg.ParityShards)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.kcpDatagram = ch
	e.mu.Unlock()
	e.logger.WithFields(map[string]interface{}{
		"carrierPort": e.cfg.CarrierPort,
		"transport":   e.cfg.Transport,
		"fecData":     cfg.DataShards,
		"fecParity":   cfg.ParityShards,
		"udpDatagram": true,
	}).Info("[Relay] KCP UDP datagram fast-path listener active")
	e.wg.Add(1)
	go e.kcpDatagramReadLoop()
	e.wg.Add(1)
	go e.kcpDatagramReaper()
	return nil
}

func (e *Engine) startKCPDatagramDialer() error {
	if !e.kcpDatagramEnabled() {
		return nil
	}
	if e.getKCPDatagram() != nil {
		return nil
	}
	ips := e.targetDialIPs()
	if len(ips) == 0 {
		return fmt.Errorf("kcp datagram dialer: no remote target IP configured")
	}
	remoteAddr := net.JoinHostPort(ips[0], strconv.Itoa(e.cfg.CarrierPort))
	side, raddr, err := transport.DialKCPDatagramSide(remoteAddr)
	if err != nil {
		return err
	}
	cfg := e.kcpSettings()
	ch, err := transport.NewKCPDatagramChannel(side, e.cfg.Password, e.cfg.Role == "entry", raddr, cfg.DataShards, cfg.ParityShards)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.kcpDatagram = ch
	e.mu.Unlock()
	e.logger.WithFields(map[string]interface{}{
		"remote":    remoteAddr,
		"fecData":   cfg.DataShards,
		"fecParity": cfg.ParityShards,
	}).Info("[Relay] KCP UDP datagram fast-path dialer active")
	e.wg.Add(1)
	go e.kcpDatagramReadLoop()
	e.wg.Add(1)
	go e.kcpDatagramRegisterLoop(ch, raddr)
	e.wg.Add(1)
	go e.kcpDatagramReaper()
	return nil
}

func (e *Engine) kcpDatagramRegisterLoop(ch *transport.KCPDatagramChannel, remote net.Addr) {
	defer e.wg.Done()
	send := func() {
		if err := ch.SendRegister(remote); err != nil {
			select {
			case <-e.ctx.Done():
			default:
			}
		}
	}
	send()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func (e *Engine) kcpDatagramReadLoop() {
	defer e.wg.Done()
	ch := e.getKCPDatagram()
	if ch == nil {
		return
	}
	for {
		frame, from, err := ch.ReadFrame()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !e.alive.Load() {
				return
			}
			select {
			case <-e.ctx.Done():
				return
			default:
				time.Sleep(time.Millisecond)
				continue
			}
		}
		if frame.Type != transport.KCPDatagramTypeData {
			continue
		}
		if e.cfg.Role == "entry" {
			e.handleKCPEntryDatagram(frame)
		} else {
			e.handleKCPExitDatagram(frame, from)
		}
	}
}

func (e *Engine) kcpDatagramReaper() {
	defer e.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			e.kcpUDPEntryFlows.Range(func(k, _ any) bool {
				e.kcpUDPEntryFlows.Delete(k)
				return true
			})
			e.kcpUDPClientFlows.Range(func(k, _ any) bool {
				e.kcpUDPClientFlows.Delete(k)
				return true
			})
			e.kcpUDPExitFlows.Range(func(k, v any) bool {
				if f, ok := v.(*kcpExitFlow); ok && f != nil {
					f.close()
				}
				e.kcpUDPExitFlows.Delete(k)
				return true
			})
			return
		case <-ticker.C:
			now := time.Now().Unix()
			entryIdle := int64(routing.UDPSessionIdleTime / time.Second)
			gamingIdle := int64(routing.UDPGamingSessionIdleTime / time.Second)
			e.kcpUDPEntryFlows.Range(func(k, v any) bool {
				f, ok := v.(*kcpEntryFlow)
				if !ok || f == nil {
					return true
				}
				idle := entryIdle
				if f.gaming {
					idle = gamingIdle
				}
				if now-f.lastActive.Load() > idle {
					e.kcpUDPEntryFlows.Delete(k)
					e.kcpUDPClientFlows.Delete(f.clientKey)
					e.Stats.ActiveConnections.Add(-1)
				}
				return true
			})
			e.kcpUDPExitFlows.Range(func(k, v any) bool {
				f, ok := v.(*kcpExitFlow)
				if !ok || f == nil {
					return true
				}
				if now-f.lastActive.Load() > gamingIdle {
					f.close()
					e.kcpUDPExitFlows.Delete(k)
					e.Stats.ActiveConnections.Add(-1)
				}
				return true
			})
		}
	}
}

// startKCPUDPForwarder runs the Entry-side UDP listener for the KCP datagram
// fast path. Each client flow is mapped to a 64-bit flow ID and sent beside KCP.
func (e *Engine) startKCPUDPForwarder(ctx context.Context, udpConn *net.UDPConn, listenIP string, listenPort, targetPort int, rule *routing.ForwarderRule) {
	// Keep 8 MiB max buffers for 250M bursts (kernel allocates on demand;
	// measured process RSS stays ~20-45 MiB). Reducing to 2-4 MiB dropped
	// 250M UDP bursts on this path.
	_ = udpConn.SetReadBuffer(8 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(8 * 1024 * 1024)
	gaming := rule != nil && rule.GamingMode
	if gaming {
		transport.SetSocketQoS(udpConn)
	}
	copies := 1
	if rule != nil {
		if rule.Duplicate > 1 {
			copies = rule.Duplicate
		} else if rule.GamingMode && rule.Duplicate == 0 {
			// Preserve the historical gaming=true dual-send behavior now that
			// UDP travels beside KCP (duplicate=2 defaults for game ports).
			copies = 2
		}
		if copies > 4 {
			copies = 4
		}
	}
	if ch := e.getKCPDatagram(); ch != nil && ch.HasFEC() && copies > 1 {
		e.logger.WithFields(map[string]interface{}{
			"listenPort": listenPort,
			"duplicate":  copies,
		}).Warn("[Relay] KCP UDP duplicate disabled while datagram FEC is enabled (use FEC off for duplicate mode)")
		copies = 1
	}
	e.logger.WithFields(map[string]interface{}{
		"listenPort": listenPort,
		"targetPort": targetPort,
		"gaming":     gaming,
		"duplicate":  copies,
	}).Info("[Relay] KCP UDP datagram fast-path forwarder active")

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		// Packets above KCP carrier MTU are fragmented anyway; 4 KiB handles
		// standard UDP payloads without a 64 KiB per-forwarder allocation.
		buf := make([]byte, 4096)
		for {
			n, clientAddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				select {
				case <-ctx.Done():
					return
				default:
					time.Sleep(2 * time.Millisecond)
					continue
				}
			}
			if n <= 0 || n > routing.MaxUDPFrameSize {
				continue
			}
			ch := e.getKCPDatagram()
			if ch == nil {
				continue
			}
			key := listenIP + "|" + strconv.Itoa(listenPort) + "|" + clientAddr.String()
			var flow *kcpEntryFlow
			if fv, ok := e.kcpUDPClientFlows.Load(key); ok {
				if fv2, ok2 := e.kcpUDPEntryFlows.Load(fv.(uint64)); ok2 {
					flow = fv2.(*kcpEntryFlow)
				}
			}
			if flow == nil {
				fid := nextKCPUDPFlowID()
				flow = &kcpEntryFlow{
					id:         fid,
					clientKey:  key,
					udpConn:    udpConn,
					clientAddr: cloneUDPAddr(clientAddr),
					targetPort: uint16(targetPort),
					peer:       ch.PickPeer(),
					gaming:     gaming,
				}
				flow.lastActive.Store(time.Now().Unix())
				e.kcpUDPEntryFlows.Store(fid, flow)
				e.kcpUDPClientFlows.Store(key, fid)
				e.Stats.ActiveConnections.Add(1)
			}
			flow.lastActive.Store(time.Now().Unix())
			if flow.peer != nil && !ch.IsPeerActive(flow.peer) {
				flow.peer = ch.PickPeer()
			}
			if err := ch.SendData(flow.id, flow.targetPort, buf[:n], flow.peer, copies); err == nil {
				if e.Stats != nil {
					e.Stats.AddUpload(int64(n))
				}
			} else if flow.peer == nil {
				if p := ch.PickPeer(); p != nil {
					flow.peer = p
					if err2 := ch.SendData(flow.id, flow.targetPort, buf[:n], p, copies); err2 == nil && e.Stats != nil {
						e.Stats.AddUpload(int64(n))
					}
				}
			}
		}
	}()
}

func (e *Engine) handleKCPEntryDatagram(frame transport.KCPDatagramFrame) {
	v, ok := e.kcpUDPEntryFlows.Load(frame.FlowID)
	if !ok {
		return
	}
	flow := v.(*kcpEntryFlow)
	flow.lastActive.Store(time.Now().Unix())
	if n, err := flow.udpConn.WriteToUDP(frame.Payload, flow.clientAddr); err == nil && n > 0 && e.Stats != nil {
		e.Stats.AddDownload(int64(n))
	}
}

func (e *Engine) handleKCPExitDatagram(frame transport.KCPDatagramFrame, from net.Addr) {
	var flow *kcpExitFlow
	if v, ok := e.kcpUDPExitFlows.Load(frame.FlowID); ok {
		flow = v.(*kcpExitFlow)
		flow.peerMu.Lock()
		flow.peer = from
		flow.peerMu.Unlock()
	} else {
		if frame.TargetPort == 0 {
			return
		}
		fwdRule := e.findForwarderRule(frame.TargetPort)
		targetIP := e.cfg.TargetIP
		if fwdRule != nil && strings.TrimSpace(fwdRule.TargetIP) != "" {
			targetIP = strings.TrimSpace(fwdRule.TargetIP)
		}
		if targetIP == "" {
			targetIP = "127.0.0.1"
		}
		raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetIP, strconv.Itoa(int(frame.TargetPort))))
		if err != nil {
			return
		}
		udpConn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return
		}
		// Per-flow target socket: 8 MiB max, allocated by the kernel only as
		// packets queue. 0.5-2 MiB caps caused 8-10% loss at 250M upload.
		_ = udpConn.SetReadBuffer(8 * 1024 * 1024)
		_ = udpConn.SetWriteBuffer(8 * 1024 * 1024)
		// Target sockets are loopback-local; DSCP/SO_PRIORITY marking here is not
		// needed and can perturb localhost qdisc scheduling.
		copies := int(frame.Flags&0x03) + 1
		if copies < 1 {
			copies = 1
		}
		nf := &kcpExitFlow{
			id:         frame.FlowID,
			udpConn:    udpConn,
			targetPort: frame.TargetPort,
			copies:     copies,
			peer:       from,
		}
		nf.lastActive.Store(time.Now().Unix())
		actual, loaded := e.kcpUDPExitFlows.LoadOrStore(frame.FlowID, nf)
		if loaded {
			_ = udpConn.Close()
			flow = actual.(*kcpExitFlow)
			flow.peerMu.Lock()
			flow.peer = from
			flow.peerMu.Unlock()
		} else {
			flow = nf
			e.Stats.ActiveConnections.Add(1)
			e.wg.Add(1)
			go e.kcpExitDatagramDownlink(flow)
		}
	}
	flow.lastActive.Store(time.Now().Unix())
	_ = flow.udpConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if n, err := flow.udpConn.Write(frame.Payload); err == nil && n > 0 && e.Stats != nil {
		e.Stats.AddUpload(int64(n))
	}
}

func (e *Engine) kcpExitDatagramDownlink(flow *kcpExitFlow) {
	defer e.wg.Done()
	defer func() {
		flow.close()
		e.kcpUDPExitFlows.Delete(flow.id)
		e.Stats.ActiveConnections.Add(-1)
	}()
	// Per-flow buffer kept small: KCP carrier MTU is ~1350; 2 KiB covers
	// standard 1500-byte UDP payloads with headroom and avoids 64 KiB/flow RSS.
	buf := make([]byte, 2048)
	idle := int64(routing.UDPGamingSessionIdleTime / time.Second)
	for {
		_ = flow.udpConn.SetReadDeadline(time.Now().Add(time.Minute))
		n, err := flow.udpConn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Now().Unix()-flow.lastActive.Load() > idle {
					return
				}
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		flow.lastActive.Store(time.Now().Unix())
		flow.peerMu.RLock()
		peer := flow.peer
		flow.peerMu.RUnlock()
		ch := e.getKCPDatagram()
		if ch == nil {
			continue
		}
		if err := ch.SendData(flow.id, flow.targetPort, buf[:n], peer, flow.copies); err == nil && e.Stats != nil {
			e.Stats.AddDownload(int64(n))
		}
	}
}

// cleanupKCPDatagram is called from Engine.Close while e.mu is held; do not
// re-lock e.mu here or Close deadlocks against getKCPDatagram.
func (e *Engine) cleanupKCPDatagram() {
	ch := e.kcpDatagram
	if ch != nil {
		_ = ch.Close()
		e.kcpDatagram = nil
	}
	e.kcpUDPExitFlows.Range(func(k, v any) bool {
		if f, ok := v.(*kcpExitFlow); ok && f != nil {
			f.close()
		}
		e.kcpUDPExitFlows.Delete(k)
		return true
	})
	e.kcpUDPEntryFlows.Range(func(k, _ any) bool {
		e.kcpUDPEntryFlows.Delete(k)
		return true
	})
	e.kcpUDPClientFlows.Range(func(k, _ any) bool {
		e.kcpUDPClientFlows.Delete(k)
		return true
	})
}
