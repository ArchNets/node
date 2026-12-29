//go:build linux

package core

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/archnets/node/api/panel"
	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	kernelWGMarkBase  = 5100
	kernelWGTableBase = 5100
)

// KernelWGHandle tracks a native Linux kernel WireGuard outbound interface and its policy routing rules.
type KernelWGHandle struct {
	mu             sync.Mutex
	Iface          string
	Mark           int
	Table          int
	Priority       int
	HasV4          bool
	HasV6          bool
	PeerKey        wgtypes.Key
	PSK            *wgtypes.Key
	DomainStrategy string
	closed         bool
}

func runIP(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cleanupKernelWGRules(priority int, hasV4, hasV6 bool) {
	prioStr := strconv.Itoa(priority)
	if hasV4 {
		_ = exec.Command("ip", "-4", "rule", "del", "priority", prioStr).Run()
	}
	if hasV6 {
		_ = exec.Command("ip", "-6", "rule", "del", "priority", prioStr).Run()
	}
}

// Close tears down the policy routing rules and deletes the kernel WireGuard interface.
func (h *KernelWGHandle) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	cleanupKernelWGRules(h.Priority, true, true)
	if h.Table > 0 {
		_ = exec.Command("ip", "-4", "route", "flush", "table", strconv.Itoa(h.Table)).Run()
		_ = exec.Command("ip", "-6", "route", "flush", "table", strconv.Itoa(h.Table)).Run()
	}
	if h.Iface != "" {
		_ = exec.Command("ip", "link", "del", "dev", h.Iface).Run()
	}
	return nil
}

// UpdateEndpoint updates the WireGuard peer endpoint in-kernel via wgctrl without touching Xray or dropping connections.
func (h *KernelWGHandle) UpdateEndpoint(endpoint string) error {
	if h == nil {
		return fmt.Errorf("nil kernel wireguard handle")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return fmt.Errorf("kernel wireguard handle closed")
	}
	udpAddr, err := resolveWireguardUDPAddr(endpoint, h.DomainStrategy)
	if err != nil {
		return err
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()

	keepAlive := 25 * time.Second
	_, ipAllV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, ipAllV6, _ := net.ParseCIDR("::/0")
	peerCfg := wgtypes.PeerConfig{
		PublicKey:                   h.PeerKey,
		UpdateOnly:                  true,
		Endpoint:                    udpAddr,
		PersistentKeepaliveInterval: &keepAlive,
		ReplaceAllowedIPs:           true,
		AllowedIPs:                  []net.IPNet{*ipAllV4, *ipAllV6},
	}
	if h.PSK != nil {
		peerCfg.PresharedKey = h.PSK
	}
	return client.ConfigureDevice(h.Iface, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{peerCfg},
	})
}

func resolveWireguardUDPAddr(endpoint string, strategy string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid endpoint port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	chosen := selectWireguardEndpointIP(ips, strategy)
	if chosen == nil {
		return nil, fmt.Errorf("resolve endpoint %q: no address matches domain_strategy %q", host, strategy)
	}
	return &net.UDPAddr{IP: chosen, Port: port}, nil
}

func mapFreedomDomainStrategy(wgStrategy string, hasIPv6 bool) string {
	switch strings.ToLower(strings.TrimSpace(wgStrategy)) {
	case "forceip":
		return "UseIP"
	case "forceipv4":
		return "UseIPv4"
	case "forceipv6":
		return "UseIPv6"
	case "forceipv4v6":
		return "UseIPv4v6"
	case "forceipv6v4":
		return "UseIPv6v4"
	default:
		if hasIPv6 {
			return "UseIPv4v6"
		}
		return "UseIPv4"
	}
}

// buildKernelFreedomOutbound constructs an Xray freedom outbound marked with fwmark so packets
// traverse the Linux kernel WireGuard interface with BBR, GSO/TSO, and zero gVisor heap overhead.
func buildKernelFreedomOutbound(tag string, mark int, domainStrategy string, hasIPv6 bool) (*core.OutboundHandlerConfig, error) {
	ds := mapFreedomDomainStrategy(domainStrategy, hasIPv6)
	rawSettings, _ := json.Marshal(map[string]interface{}{
		"domainStrategy": ds,
	})
	rawMsg := json.RawMessage(rawSettings)

	ob := &coreConf.OutboundDetourConfig{
		Tag:      tag,
		Protocol: "freedom",
		Settings: &rawMsg,
		StreamSetting: &coreConf.StreamConfig{
			SocketSettings: &coreConf.SocketConfig{
				Mark:           int32(mark),
				DomainStrategy: ds,
				TCPCongestion:  "bbr",
			},
		},
	}
	return ob.Build()
}

// tryBuildKernelWireguardOutbound attempts to bring up a native Linux kernel WireGuard interface
// (wgo<idx>) with fwmark policy routing and return an Xray freedom outbound bound to it.
// Returns (nil, nil, err) when unavailable (non-root, non-zero WARP reserved bytes, or missing kernel module)
// so callers cleanly fall back to Xray's userspace WireGuard outbound.
func tryBuildKernelWireguardOutbound(idx int, outbounditem panel.Outbound, endpoint string) (*core.OutboundHandlerConfig, *KernelWGHandle, error) {
	if os.Geteuid() != 0 {
		return nil, nil, fmt.Errorf("kernel wireguard outbound requires root privileges")
	}
	if hasNonZeroReserved(outbounditem.WireguardReserved) {
		return nil, nil, fmt.Errorf("non-zero wireguard_reserved requires userspace wireguard")
	}
	privKey, err := wgtypes.ParseKey(strings.TrimSpace(outbounditem.WireguardPrivateKey))
	if err != nil {
		return nil, nil, fmt.Errorf("parse private key: %w", err)
	}
	peerKey, err := wgtypes.ParseKey(strings.TrimSpace(outbounditem.WireguardPeerPublicKey))
	if err != nil {
		return nil, nil, fmt.Errorf("parse peer public key: %w", err)
	}
	var pskPtr *wgtypes.Key
	if pskStr := strings.TrimSpace(outbounditem.WireguardPeerPresharedKey); pskStr != "" {
		psk, pErr := wgtypes.ParseKey(pskStr)
		if pErr != nil {
			return nil, nil, fmt.Errorf("parse preshared key: %w", pErr)
		}
		pskPtr = &psk
	}
	udpEndpoint, err := resolveWireguardUDPAddr(endpoint, outbounditem.DomainStrategy)
	if err != nil {
		return nil, nil, err
	}

	addresses, hasIPv6 := wireguardAddresses(outbounditem.WireguardAddress)
	if len(addresses) == 0 {
		return nil, nil, fmt.Errorf("no wireguard_address configured")
	}

	iface := fmt.Sprintf("wgo%d", idx)
	mark := kernelWGMarkBase + idx
	table := kernelWGTableBase + idx
	priority := kernelWGTableBase + idx

	// Clean up any stale state from a previous ungraceful exit
	cleanupKernelWGRules(priority, true, true)
	_ = exec.Command("ip", "link", "del", "dev", iface).Run()

	if err := runIP("link", "add", "dev", iface, "type", "wireguard"); err != nil {
		return nil, nil, err
	}
	handle := &KernelWGHandle{
		Iface:          iface,
		Mark:           mark,
		Table:          table,
		Priority:       priority,
		PeerKey:        peerKey,
		PSK:            pskPtr,
		DomainStrategy: outbounditem.DomainStrategy,
	}
	cleanupOnErr := func() {
		_ = handle.Close()
	}

	wgClient, err := wgctrl.New()
	if err != nil {
		cleanupOnErr()
		return nil, nil, fmt.Errorf("wgctrl: %w", err)
	}
	defer wgClient.Close()

	keepAlive := 25 * time.Second
	_, allV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, allV6, _ := net.ParseCIDR("::/0")
	peerCfg := wgtypes.PeerConfig{
		PublicKey:                   peerKey,
		Endpoint:                    udpEndpoint,
		PersistentKeepaliveInterval: &keepAlive,
		ReplaceAllowedIPs:           true,
		AllowedIPs:                  []net.IPNet{*allV4, *allV6},
	}
	if pskPtr != nil {
		peerCfg.PresharedKey = pskPtr
	}
	if err := wgClient.ConfigureDevice(iface, wgtypes.Config{
		PrivateKey:   &privKey,
		ReplacePeers: true,
		Peers:        []wgtypes.PeerConfig{peerCfg},
	}); err != nil {
		cleanupOnErr()
		return nil, nil, fmt.Errorf("configure wg device %s: %w", iface, err)
	}

	mtu := outbounditem.WireguardMTU
	if mtu <= 0 || mtu > 1420 {
		mtu = 1280
	}

	var srcV4, srcV6 string
	for _, cidr := range addresses {
		ip, ipNet, pErr := net.ParseCIDR(cidr)
		if pErr != nil {
			ip = net.ParseIP(cidr)
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				cidr = ip.String() + "/32"
			} else {
				cidr = ip.String() + "/128"
			}
		} else {
			ip = ipNet.IP
		}
		if ip.To4() != nil {
			if err := runIP("-4", "addr", "replace", cidr, "dev", iface); err != nil {
				cleanupOnErr()
				return nil, nil, err
			}
			if srcV4 == "" {
				srcV4 = strings.Split(cidr, "/")[0]
			}
		} else {
			if err := runIP("-6", "addr", "replace", cidr, "dev", iface); err != nil {
				log.WithFields(log.Fields{"iface": iface, "cidr": cidr, "err": err}).Warn("Failed to assign IPv6 address to kernel WireGuard outbound; continuing IPv4-only")
			} else if srcV6 == "" {
				srcV6 = strings.Split(cidr, "/")[0]
			}
		}
	}

	if err := runIP("link", "set", "dev", iface, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		cleanupOnErr()
		return nil, nil, err
	}
	_ = exec.Command("sysctl", "-w", fmt.Sprintf("net.ipv4.conf.%s.rp_filter=2", iface)).Run()

	markHex := fmt.Sprintf("0x%x", mark)
	tableStr := strconv.Itoa(table)
	prioStr := strconv.Itoa(priority)

	if srcV4 != "" {
		handle.HasV4 = true
		advmss := mtu - 40
		if advmss < 536 {
			advmss = 536
		}
		if err := runIP("-4", "route", "replace", "default", "dev", iface, "src", srcV4, "advmss", strconv.Itoa(advmss), "table", tableStr); err != nil {
			cleanupOnErr()
			return nil, nil, err
		}
		if err := runIP("-4", "rule", "add", "fwmark", markHex, "lookup", tableStr, "priority", prioStr); err != nil {
			cleanupOnErr()
			return nil, nil, err
		}
	}
	if srcV6 != "" {
		handle.HasV6 = true
		if err := runIP("-6", "route", "replace", "default", "dev", iface, "src", srcV6, "table", tableStr); err != nil {
			log.WithFields(log.Fields{"iface": iface, "err": err}).Warn("Failed to add IPv6 policy route for kernel WireGuard outbound")
			handle.HasV6 = false
		} else if err := runIP("-6", "rule", "add", "fwmark", markHex, "lookup", tableStr, "priority", prioStr); err != nil {
			log.WithFields(log.Fields{"iface": iface, "err": err}).Warn("Failed to add IPv6 policy rule for kernel WireGuard outbound")
			handle.HasV6 = false
		}
	}

	if !handle.HasV4 && !handle.HasV6 {
		cleanupOnErr()
		return nil, nil, fmt.Errorf("kernel wireguard outbound %s had no valid IPv4 or IPv6 address", iface)
	}

	freedomCfg, err := buildKernelFreedomOutbound(outbounditem.Name, mark, outbounditem.DomainStrategy, hasIPv6 && handle.HasV6)
	if err != nil {
		cleanupOnErr()
		return nil, nil, err
	}

	log.WithFields(log.Fields{
		"tag":      outbounditem.Name,
		"iface":    iface,
		"endpoint": udpEndpoint.String(),
		"mtu":      mtu,
		"mark":     mark,
	}).Info("Built native Linux kernel WireGuard outbound (zero gVisor heap overhead)")

	return freedomCfg, handle, nil
}
