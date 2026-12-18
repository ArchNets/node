//go:build !freebsd

package core

import (
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WireGuardCore manages a WireGuard VPN server
type WireGuardCore struct {
	Tag           string
	Port          int
	InterfaceName string
	PrivateKey    wgtypes.Key
	PublicKey     wgtypes.Key
	Address       string // e.g., "10.0.0.1/24"
	MTU           int
	DNS           string

	wgClient   *wgctrl.Client
	peers      sync.Map // map[string]*WireGuardPeer (key: UUID)
	keyToPeer  sync.Map // map[string]*WireGuardPeer (key: PublicKey.String())
	users      *WGUserMap
	limiterRef *limiter.Limiter
	admission  *wgAdmission
	running    atomic.Bool

	// Traffic accounting
	trafficMu      sync.RWMutex
	traffic        map[int]*UserTraffic // key: uid
	lastPeerStats  map[string]*peerStats
	statsCollector *statsCollectorTask
	TProxyPort          int
	TProxySubnet        string
	TProxyBypassUDP     bool
	DropICMPUnreachable bool
	OnPeerActive        func()
}

// WireGuardPeer represents a connected peer (user)
type WireGuardPeer struct {
	PublicKey  wgtypes.Key
	AllowedIPs []net.IPNet
	UID        int
	UUID       string
	IP         string // Assigned internal IP
}

// WGUserMap stores user UUID to ID mapping
type WGUserMap struct {
	mu       sync.RWMutex
	uuidToID map[string]int // UUID -> user ID
	idToUUID map[int]string // user ID -> UUID
	ipToUID  map[string]int // assigned IP -> user ID
}

// peerStats stores the last known stats for a peer
type peerStats struct {
	ReceiveBytes  int64
	TransmitBytes int64
	LastHandshake time.Time
	LastDataTime  time.Time
}

// statsCollectorTask periodically collects stats from WireGuard
type statsCollectorTask struct {
	core     *WireGuardCore
	stopChan chan struct{}
	wg       sync.WaitGroup
}

// NewWireGuardCore creates a new WireGuard VPN server
func NewWireGuardCore(tag string, port int, address string, interfaceName string, mtu int, dns string, privateKeyStr string) (*WireGuardCore, error) {
	var privateKey wgtypes.Key
	var err error

	if privateKeyStr != "" {
		// Use provided private key
		privateKey, err = wgtypes.ParseKey(privateKeyStr)
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %w", err)
		}
	} else {
		// Generate server key pair if not provided
		privateKey, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, fmt.Errorf("failed to generate private key: %w", err)
		}
	}
	publicKey := privateKey.PublicKey()

	// Initialize WireGuard client
	wgClient, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("failed to create wgctrl client: %w", err)
	}

	if mtu == 0 {
		mtu = 1280 // Default WireGuard MTU for safe fragmentation-free tunneling
	}

	if interfaceName == "" {
		interfaceName = "wg0"
	}

	core := &WireGuardCore{
		Tag:           tag,
		Port:          port,
		InterfaceName: interfaceName,
		PrivateKey:    privateKey,
		PublicKey:     publicKey,
		Address:       address,
		MTU:           mtu,
		DNS:           dns,
		wgClient:      wgClient,
		users: &WGUserMap{
			uuidToID: make(map[string]int),
			idToUUID: make(map[int]string),
			ipToUID:  make(map[string]int),
		},
		traffic:       make(map[int]*UserTraffic),
		lastPeerStats: make(map[string]*peerStats),
		TProxyPort:    0,
	}
	core.admission = newWGAdmission(nil, tag, core.removeAdmissionPeer, core.restoreAdmissionPeer)

	return core, nil
}

// Start starts the WireGuard server
func (w *WireGuardCore) Start() error {
	// Create WireGuard interface
	if err := w.createInterface(); err != nil {
		return fmt.Errorf("failed to create interface: %w", err)
	}

	// Configure the interface
	if err := w.configureInterface(); err != nil {
		w.deleteInterface() // Cleanup on failure
		return fmt.Errorf("failed to configure interface: %w", err)
	}

	// Setup NAT/Masquerading
	if err := w.setupNAT(); err != nil {
		log.WithError(err).Warn("Failed to setup NAT for WireGuard")
		// We don't fail hard here, as basic connectivity might still work or be handled externally
	}

	w.running.Store(true)

	// Start stats collector
	w.statsCollector = &statsCollectorTask{
		core:     w,
		stopChan: make(chan struct{}),
	}
	w.statsCollector.start()

	log.WithFields(log.Fields{
		"tag":       w.Tag,
		"interface": w.InterfaceName,
		"port":      w.Port,
		"publicKey": w.PublicKey.String(),
	}).Info("WireGuard server started")

	return nil
}

// Stop stops the WireGuard server
func (w *WireGuardCore) Stop() error {
	w.running.Store(false)

	// Stop stats collector
	if w.statsCollector != nil {
		w.statsCollector.stop()
	}

	// Remove NAT rules
	w.teardownNAT()

	// Delete the interface
	if err := w.deleteInterface(); err != nil {
		log.WithError(err).Warn("Failed to delete WireGuard interface")
	}

	if w.wgClient != nil {
		w.wgClient.Close()
	}

	log.WithField("tag", w.Tag).Info("WireGuard server stopped")
	return nil
}

// AddUsers adds users as peers to the WireGuard interface
func (w *WireGuardCore) AddUsers(users []panel.UserInfo) error {
	w.users.mu.Lock()
	defer w.users.mu.Unlock()

	var newPeers []wgtypes.PeerConfig
	_, poolNet, _ := net.ParseCIDR(getPoolSubnet(w.Address))

	// Structure for parsing the JSON service_id
	type ServiceIdentity struct {
		WireGuard *struct {
			PublicKey string `json:"public_key"`
		} `json:"wireguard,omitempty"`
	}

	for _, user := range users {
		if user.ServiceId == "" {
			continue
		}

		// Parse the JSON service_id
		var identity ServiceIdentity
		if err := json.Unmarshal([]byte(user.ServiceId), &identity); err != nil {
			// Fallback: Try treating it as a raw key string (legacy support/backward compatibility)
		}

		var pubKeyStr string
		// Check for WireGuard identity
		if identity.WireGuard != nil && identity.WireGuard.PublicKey != "" {
			pubKeyStr = identity.WireGuard.PublicKey
		} else {
			// If JSON parse failed or no WG key, try raw string (if users put raw base64 in the DB field)
			pubKeyStr = user.ServiceId
		}

		peerPublicKey, err := wgtypes.ParseKey(pubKeyStr)
		if err != nil {
			// Only invalid if it's meant to be a key.
			// If ServiceId is valid JSON for OpenVPN but no WG, we just skip smoothly.
			if identity.WireGuard != nil {
				log.WithError(err).Warnf("Invalid WireGuard Public Key for user %d", user.Id)
			}
			continue
		}

		// Use Id (SubscriptionId) for unique IP generation
		assignedIP := w.assignIP(user.Id)

		// Parse allowed IPs for this peer
		_, ipnet, err := net.ParseCIDR(assignedIP + "/32")
		if err != nil {
			log.WithError(err).Errorf("Failed to parse IP for user %d", user.Id)
			continue
		}

		peer := &WireGuardPeer{
			PublicKey:  peerPublicKey,
			AllowedIPs: []net.IPNet{*ipnet},
			UID:        user.Id,
			UUID:       user.Uuid,
			IP:         assignedIP,
		}

		w.peers.Store(user.Uuid, peer)
		w.keyToPeer.Store(peer.PublicKey.String(), peer)
		w.users.uuidToID[user.Uuid] = user.Id
		w.users.idToUUID[user.Id] = user.Uuid
		w.users.ipToUID[assignedIP] = user.Id
		RegisterTunnelUser(assignedIP, user.Id, user.Uuid, w.Tag)

		keepalive := 25 * time.Second
		newPeers = append(newPeers, wgtypes.PeerConfig{
			PublicKey:                   peerPublicKey,
			AllowedIPs:                  []net.IPNet{*ipnet},
			ReplaceAllowedIPs:           true,
			PersistentKeepaliveInterval: &keepalive,
		})
		if w.running.Load() && poolNet != nil {
			if parsedIP := net.ParseIP(assignedIP); parsedIP != nil && !poolNet.Contains(parsedIP) {
				_ = execCommand(fmt.Sprintf("ip route replace %s/32 dev %s", assignedIP, w.InterfaceName))
			}
		}
	}

	// Update WireGuard configuration incrementally with ONLY the new/changed peers.
	// ReplacePeers: false ensures existing connected peers' session keys and endpoints are NOT wiped.
	if len(newPeers) > 0 {
		config := wgtypes.Config{
			Peers:        newPeers,
			ReplacePeers: false,
		}
		if err := w.wgClient.ConfigureDevice(w.InterfaceName, config); err != nil {
			log.WithError(err).Error("Failed to incrementally add WireGuard peers")
			return fmt.Errorf("configure wireguard peers: %w", err)
		}
	}

	log.WithFields(log.Fields{
		"tag":   w.Tag,
		"count": len(users),
	}).Info("WireGuard users added")
	return nil
}

// DelUsers removes users from the WireGuard interface
func (w *WireGuardCore) DelUsers(users []panel.UserInfo) {
	w.users.mu.Lock()
	defer w.users.mu.Unlock()

	var removedPeers []wgtypes.PeerConfig
	var removedPubKeys []string
	var removedUIDs []int

	for _, user := range users {
		// Get assigned IP and public key for cleanup
		assignedIP := ""
		if uuid, exists := w.users.idToUUID[user.Id]; exists {
			if peer, ok := w.peers.Load(uuid); ok {
				wgPeer := peer.(*WireGuardPeer)
				assignedIP = wgPeer.IP
				pubStr := wgPeer.PublicKey.String()
				w.keyToPeer.Delete(pubStr)
				if w.admission != nil {
					w.admission.Forget(pubStr)
				}
				removedPubKeys = append(removedPubKeys, pubStr)
				removedPeers = append(removedPeers, wgtypes.PeerConfig{
					PublicKey: wgPeer.PublicKey,
					Remove:    true,
				})
			}
		}

		// Remove from maps
		w.peers.Delete(user.Uuid)
		delete(w.users.uuidToID, user.Uuid)
		delete(w.users.idToUUID, user.Id)
		removedUIDs = append(removedUIDs, user.Id)
		if assignedIP != "" {
			delete(w.users.ipToUID, assignedIP)
			UnregisterTunnelUserIfTag(assignedIP, w.Tag)
		}
	}

	if len(removedPubKeys) > 0 || len(removedUIDs) > 0 {
		w.trafficMu.Lock()
		for _, k := range removedPubKeys {
			delete(w.lastPeerStats, k)
		}
		for _, uid := range removedUIDs {
			delete(w.traffic, uid)
		}
		w.trafficMu.Unlock()
	}

	// Remove peers incrementally without wiping remaining connected peers
	if len(removedPeers) > 0 {
		config := wgtypes.Config{
			Peers:        removedPeers,
			ReplacePeers: false,
		}
		if err := w.wgClient.ConfigureDevice(w.InterfaceName, config); err != nil {
			log.WithError(err).Error("Failed to incrementally remove WireGuard peers")
		}
	}

	log.WithFields(log.Fields{
		"tag":   w.Tag,
		"count": len(users),
	}).Info("WireGuard users removed")
}

// GetTrafficAndReset returns traffic stats and resets counters
func (w *WireGuardCore) GetTrafficAndReset() map[int]*UserTraffic {
	// Ensure latest kernel stats are collected before draining
	w.collectStats()

	w.trafficMu.Lock()
	defer w.trafficMu.Unlock()

	result := w.traffic
	w.traffic = make(map[int]*UserTraffic)
	return result
}

func normalizeWGEndpointIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return strings.TrimPrefix(ip.String(), "::ffff:")
}

const wgOnlineActiveWindow = 90 * time.Second

// filterOnlineWGPeers selects peers that have both a recent WireGuard handshake
// and actual recent payload data (ignoring empty 32-byte keepalive/handshake probes
// and never reviving disconnected peers via cumulative lifetime rx+tx counters).
func filterOnlineWGPeers(
	peers []wgtypes.Peer,
	lastPeerStats map[string]*peerStats,
	keyToPeer *sync.Map,
	now time.Time,
) []panel.OnlineUser {
	var online []panel.OnlineUser
	recentThreshold := now.Add(-wgOnlineActiveWindow)

	for _, peer := range peers {
		if peer.LastHandshakeTime.Before(recentThreshold) {
			continue
		}

		peerKey := peer.PublicKey.String()
		st, hasStats := lastPeerStats[peerKey]
		if !hasStats || st.LastDataTime.Before(recentThreshold) {
			continue
		}

		var clientIP string
		if peer.Endpoint != nil && peer.Endpoint.IP != nil {
			clientIP = routing.ResolveRelayClientIP(normalizeWGEndpointIP(peer.Endpoint.IP), peer.Endpoint.Port)
		}
		if clientIP == "" {
			continue
		}

		if val, ok := keyToPeer.Load(peerKey); ok {
			wgPeer := val.(*WireGuardPeer)
			online = append(online, panel.OnlineUser{
				UID: wgPeer.UID,
				IP:  clientIP,
			})
		}
	}

	return online
}

// GetOnlineUsers returns list of currently connected users
func (w *WireGuardCore) GetOnlineUsers() []panel.OnlineUser {
	device, err := w.wgClient.Device(w.InterfaceName)
	if err != nil {
		log.WithError(err).Error("Failed to get WireGuard device info")
		return nil
	}

	w.trafficMu.RLock()
	defer w.trafficMu.RUnlock()

	return filterOnlineWGPeers(device.Peers, w.lastPeerStats, &w.keyToPeer, time.Now())
}

// SetLimiter sets the limiter reference for device/speed limiting
func (w *WireGuardCore) SetLimiter(l *limiter.Limiter) {
	w.limiterRef = l
	if w.admission == nil {
		w.admission = newWGAdmission(l, w.Tag, w.removeAdmissionPeer, w.restoreAdmissionPeer)
		return
	}
	w.admission.limiter = l
}

func (w *WireGuardCore) removeAdmissionPeer(pubKey string) error {
	if w.wgClient == nil {
		return nil
	}
	key, err := wgtypes.ParseKey(pubKey)
	if err != nil {
		return err
	}
	return w.wgClient.ConfigureDevice(w.InterfaceName, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{PublicKey: key, Remove: true}},
	})
}

func (w *WireGuardCore) restoreAdmissionPeer(pubKey string) error {
	if w.wgClient == nil {
		return nil
	}
	val, ok := w.keyToPeer.Load(pubKey)
	if !ok {
		return fmt.Errorf("unknown peer %s", pubKey)
	}
	peer := val.(*WireGuardPeer)
	keepalive := 25 * time.Second
	return w.wgClient.ConfigureDevice(w.InterfaceName, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   peer.PublicKey,
			AllowedIPs:                  peer.AllowedIPs,
			ReplaceAllowedIPs:           true,
			PersistentKeepaliveInterval: &keepalive,
		}},
	})
}

// SetTProxyConfig sets the local Xray port to route traffic to, subnet, and routing options
func (w *WireGuardCore) SetTProxyConfig(port int, subnet string, bypassUDP bool, dropICMP bool) {
	w.TProxyPort = port
	w.TProxySubnet = subnet
	w.TProxyBypassUDP = bypassUDP
	w.DropICMPUnreachable = dropICMP
}

// createInterface creates the WireGuard network interface
func (w *WireGuardCore) createInterface() error {
	// Clean up any existing interface with the same name
	// We ignore the error here because the interface might not exist
	_ = execCommand(fmt.Sprintf("ip link delete %s", w.InterfaceName))

	// Use ip link command to create interface
	// Note: This requires root privileges
	cmd := fmt.Sprintf("ip link add %s type wireguard", w.InterfaceName)
	if err := execCommand(cmd); err != nil {
		return fmt.Errorf("failed to create interface: %w", err)
	}

	// Enable IP forwarding
	if err := execCommand("sysctl -w net.ipv4.ip_forward=1"); err != nil {
		log.WithError(err).Warn("Failed to enable IP forwarding")
	}

	// Set interface MTU
	cmd = fmt.Sprintf("ip link set %s mtu %d", w.InterfaceName, w.MTU)
	if err := execCommand(cmd); err != nil {
		return fmt.Errorf("failed to set MTU: %w", err)
	}

	return nil
}

// configureInterface configures the WireGuard interface
func (w *WireGuardCore) configureInterface() error {
	// Configure WireGuard using wgctrl
	config := wgtypes.Config{
		PrivateKey: &w.PrivateKey,
		ListenPort: &w.Port,
	}

	if err := w.wgClient.ConfigureDevice(w.InterfaceName, config); err != nil {
		return fmt.Errorf("failed to configure WireGuard device: %w", err)
	}

	// Assign IP address to interface
	cmd := fmt.Sprintf("ip addr add %s dev %s", w.Address, w.InterfaceName)
	if err := execCommand(cmd); err != nil {
		return fmt.Errorf("failed to assign IP address: %w", err)
	}

	// Bring interface up
	cmd = fmt.Sprintf("ip link set %s up", w.InterfaceName)
	if err := execCommand(cmd); err != nil {
		return fmt.Errorf("failed to bring interface up: %w", err)
	}

	// Ensure the full allocatable pool subnet is routed through this interface
	poolSubnet := getPoolSubnet(w.Address)
	_ = execCommand(fmt.Sprintf("ip route replace %s dev %s", poolSubnet, w.InterfaceName))

	return nil
}

// deleteInterface removes the WireGuard interface
func (w *WireGuardCore) deleteInterface() error {
	cmd := fmt.Sprintf("ip link delete %s", w.InterfaceName)
	return execCommand(cmd)
}

// updatePeers updates the peer configuration on the WireGuard interface
func (w *WireGuardCore) updatePeers() error {
	var peerConfigs []wgtypes.PeerConfig

	w.peers.Range(func(key, value interface{}) bool {
		peer := value.(*WireGuardPeer)
		if w.admission != nil && w.admission.IsBlocked(peer.PublicKey.String()) {
			return true
		}
		peerConfigs = append(peerConfigs, wgtypes.PeerConfig{
			PublicKey:  peer.PublicKey,
			AllowedIPs: peer.AllowedIPs,
		})
		return true
	})

	config := wgtypes.Config{
		Peers: peerConfigs,
		// ReplacePeers removes all existing peers and adds these
		ReplacePeers: true,
	}

	if err := w.wgClient.ConfigureDevice(w.InterfaceName, config); err != nil {
		return fmt.Errorf("failed to update peers: %w", err)
	}

	return nil
}

// assignIP assigns an IP address to a user based on their ID (SubscriptionId).
func (w *WireGuardCore) assignIP(id int) string {
	return assignWGPoolIP(w.Address, id)
}

// computeWGTCPMSS computes a safe TCP MSS clamp value accounting for WireGuard/AmneziaWG
// S4 transport prefix overhead so inner packets do not fragment on 1500-byte paths.
func computeWGTCPMSS(mtu, s4 int) int {
	effectiveMTU := mtu
	if maxSafe := 1440 - s4; s4 > 0 && effectiveMTU > maxSafe && maxSafe > 576 {
		effectiveMTU = maxSafe
	}
	tcpmss := effectiveMTU - 80
	if tcpmss <= 0 {
		tcpmss = 1240
	}
	return tcpmss
}

// assignWGPoolIP assigns an IP address to a user based on their ID (SubscriptionId).
// Matches Backend's CalculateWireGuardIP logic:
// - 10.0.x.x expands to 10.0.0.0/13 (~260,000 hosts across 10.0-10.7) for backward-compatibility.
// - Specific subnets (e.g. 10.8.0.1/16, 172.16.0.1/16, 192.168.10.1/24) stay strictly inside their CIDR.
// Constraints: Even IPs only (2, 4, ..., 254), giving 127 usable hosts per /24 block.
func assignWGPoolIP(address string, id int) string {
	if id <= 0 {
		return ""
	}

	first := strings.TrimSpace(strings.Split(address, ",")[0])
	baseIP, ipnet, err := net.ParseCIDR(first)
	if err != nil {
		baseIP = net.ParseIP(first)
	}
	if baseIP == nil {
		baseIP = net.ParseIP("10.0.0.1")
	}
	baseIP = baseIP.To4()
	if baseIP == nil {
		return ""
	}

	prefix := 16
	if ipnet != nil && ipnet.Mask != nil {
		if ones, bits := ipnet.Mask.Size(); bits == 32 && ones > 0 {
			prefix = ones
		}
	}

	subId := int64(id)
	// Legacy 10.0.x.x expansion: 10.0.0.0/13 covering 10.0 - 10.7 (260,096 subscribers)
	if baseIP[0] == 10 && baseIP[1] == 0 && prefix >= 13 {
		const hostCount = 8 * 256 * 127
		slot := (subId - 1) % hostCount
		dIndex := slot % 127
		upper := slot / 127
		cOffset := upper % 256
		bOffset := upper / 256
		byteD := int(dIndex*2) + 2
		return fmt.Sprintf("10.%d.%d.%d", bOffset, cOffset, byteD)
	}

	netIP := baseIP
	if ipnet != nil && ipnet.Mask != nil {
		if masked := baseIP.Mask(ipnet.Mask).To4(); masked != nil {
			netIP = masked
		}
	} else if prefix == 16 {
		netIP = net.IPv4(baseIP[0], baseIP[1], 0, 0).To4()
	}

	// /24 .. /30: only last octet varies inside the masked network
	if prefix >= 24 {
		hosts := int64(127)
		if prefix > 24 {
			if prefix > 30 {
				prefix = 30
			}
			hosts = int64(1<<(32-prefix))/2 - 1
			if hosts < 1 {
				hosts = 1
			}
		}
		slot := (subId - 1) % hosts
		byteD := int(netIP[3]) + int(slot*2) + 2
		return fmt.Sprintf("%d.%d.%d.%d", netIP[0], netIP[1], netIP[2], byteD)
	}

	// /16 .. /23: only byte 2 and byte 3 vary inside the masked network
	if prefix >= 16 {
		cBlocks := int64(1 << (24 - prefix))
		hostCount := cBlocks * 127
		slot := (subId - 1) % hostCount
		dIndex := slot % 127
		cOffset := slot / 127
		byteD := int(dIndex*2) + 2
		return fmt.Sprintf("%d.%d.%d.%d", netIP[0], netIP[1], int(netIP[2])+int(cOffset), byteD)
	}

	// /8 .. /15: byte 1, byte 2, and byte 3 vary inside the masked network
	if prefix < 8 {
		prefix = 8
	}
	bBlocks := int64(1 << (16 - prefix))
	hostCount := bBlocks * 256 * 127
	slot := (subId - 1) % hostCount
	dIndex := slot % 127
	upper := slot / 127
	cOffset := upper % 256
	bOffset := upper / 256
	byteD := int(dIndex*2) + 2

	return fmt.Sprintf("%d.%d.%d.%d", netIP[0], int(netIP[1])+int(bOffset), cOffset, byteD)
}

// collectStats collects traffic statistics from WireGuard
func (w *WireGuardCore) collectStats() {
	device, err := w.wgClient.Device(w.InterfaceName)
	if err != nil {
		log.WithError(err).Error("Failed to get WireGuard device stats")
		return
	}

	w.trafficMu.Lock()
	var newlyActive bool

	for _, peer := range device.Peers {
		// Find the user ID for this peer in O(1) time
		var uid int
		var assignedIP string
		var peerUUID string
		if val, ok := w.keyToPeer.Load(peer.PublicKey.String()); ok {
			wgPeer := val.(*WireGuardPeer)
			uid = wgPeer.UID
			assignedIP = wgPeer.IP
			peerUUID = wgPeer.UUID
		}

		if uid == 0 {
			continue // Unknown peer
		}

		// Calculate delta from last stats
		peerKey := peer.PublicKey.String()
		lastStats, exists := w.lastPeerStats[peerKey]
		if !exists {
			lastStats = &peerStats{}
			w.lastPeerStats[peerKey] = lastStats
		}

		downloadDelta := peer.ReceiveBytes - lastStats.ReceiveBytes
		uploadDelta := peer.TransmitBytes - lastStats.TransmitBytes

		// Negative delta protection (in case device counters reset)
		if downloadDelta < 0 {
			downloadDelta = peer.ReceiveBytes
		}
		if uploadDelta < 0 {
			uploadDelta = peer.TransmitBytes
		}

		// Update real client IP in tunnel registry whenever endpoint is available
		clientEndpointIP := ""
		if peer.Endpoint != nil && peer.Endpoint.IP != nil {
			clientEndpointIP = routing.ResolveRelayClientIP(normalizeWGEndpointIP(peer.Endpoint.IP), peer.Endpoint.Port)
			UpdateTunnelUserEndpoint(assignedIP, clientEndpointIP)
		}

		// Track when this peer last transferred actual payload data (> 8 KB in 10s window, ignoring keepalives and url-test probes)
		if downloadDelta+uploadDelta > 8192 {
			if lastStats.LastDataTime.IsZero() || time.Since(lastStats.LastDataTime) > wgOnlineActiveWindow {
				newlyActive = true
			}
			lastStats.LastDataTime = time.Now()
		}

		// Update last stats
		lastStats.ReceiveBytes = peer.ReceiveBytes
		lastStats.TransmitBytes = peer.TransmitBytes

		// Check if peer just connected (handshake time changed)
		if !peer.LastHandshakeTime.Equal(lastStats.LastHandshake) {
			// If previous handshake was zero or very old, log new active session
			if lastStats.LastHandshake.IsZero() || time.Since(lastStats.LastHandshake) > wgOnlineActiveWindow {
				log.WithFields(log.Fields{
					"uid":       uid,
					"ip":        assignedIP,
					"client_ip": clientEndpointIP,
				}).Info("WireGuard peer connected")
			}
		}
		lastStats.LastHandshake = peer.LastHandshakeTime

		// Entry-pool capacity gate: admit new sessions up to max_clients and keep active
		// sessions counted in the shared capacity group.
		if w.admission != nil {
			active := time.Since(peer.LastHandshakeTime) <= wgOnlineActiveWindow || downloadDelta+uploadDelta > 0
			if (!peer.LastHandshakeTime.IsZero() && active) || w.admission.HasAdmitted(peerKey) || w.admission.IsBlocked(peerKey) {
				checkIP := clientEndpointIP
				if checkIP == "" || checkIP == "127.0.0.1" || checkIP == "::1" {
					checkIP = assignedIP
				}
				if !w.admission.Allow(peerKey, peerUUID, checkIP, active) {
					continue
				}
				if active {
					w.admission.Refresh(checkIP)
				}
			}
		}

		// Add to traffic counter
		if w.traffic[uid] == nil {
			w.traffic[uid] = &UserTraffic{}
		}
		w.traffic[uid].Download += downloadDelta
		w.traffic[uid].Upload += uploadDelta
	}
	w.trafficMu.Unlock()

	if w.admission != nil {
		w.admission.Sweep(time.Now())
	}

	if newlyActive && w.OnPeerActive != nil {
		go w.OnPeerActive()
	}
}

// statsCollectorTask methods

func (t *statsCollectorTask) start() {
	t.wg.Add(1)
	go t.run()
}

func (t *statsCollectorTask) run() {
	defer t.wg.Done()

	ticker := time.NewTicker(10 * time.Second) // Collect stats every 10 seconds
	defer ticker.Stop()

	for {
		select {
		case <-t.stopChan:
			return
		case <-ticker.C:
			if t.core.running.Load() {
				t.core.collectStats()
			}
		}
	}
}

func (t *statsCollectorTask) stop() {
	close(t.stopChan)
	t.wg.Wait()
}

// setupNAT configures NAT/Masquerading for WireGuard traffic
func (w *WireGuardCore) setupNAT() error {
	// Enable IP forwarding
	if err := execCommand("sysctl -w net.ipv4.ip_forward=1"); err != nil {
		log.WithError(err).Warn("Failed to enable IP forwarding")
	}

	// Calculate pool subnet covering all possible allocatable user IPs
	subnet := getPoolSubnet(w.Address)

	defaultIface, err := getDefaultInterface()
	if err != nil {
		log.WithError(err).Warn("Failed to get default interface, defaulting to eth0")
		defaultIface = "eth0"
	}

	// Always add FORWARD ACCEPT rules for the WG interface (needed in both paths)
	// Use -I 1 so they are placed before any UFW or firewall DROP rules
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -i %s -j ACCEPT", w.InterfaceName)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -i %s -j ACCEPT", w.InterfaceName)); err != nil {
			log.WithError(err).Warn("Failed to add FORWARD input rule for WireGuard")
		}
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -o %s -j ACCEPT", w.InterfaceName)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -o %s -j ACCEPT", w.InterfaceName)); err != nil {
			log.WithError(err).Warn("Failed to add FORWARD output rule for WireGuard")
		}
	}
	// Always add INPUT ACCEPT rule for the WG interface (needed for local DNS like Technitium on 10.0.0.1:53)
	// Use -I INPUT 1 so it takes precedence over UFW/default DROP rules
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C INPUT -i %s -j ACCEPT", w.InterfaceName)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I INPUT 1 -i %s -j ACCEPT", w.InterfaceName)); err != nil {
			log.WithError(err).Warn("Failed to add INPUT rule for WireGuard")
		}
	}

	tcpmss := w.MTU - 80
	if tcpmss <= 0 {
		tcpmss = 1240
	}

	// Always add TCPMSS clamping rules to prevent MTU blackholing:
	// 1. In PREROUTING so incoming TCP SYN packets are clamped BEFORE TProxy redirects them to Xray!
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C PREROUTING -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I PREROUTING 1 -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	}
	// 2. In FORWARD for kernel forwarded packets in both directions
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName))
	}

	// Drop ICMP Destination Unreachable if enabled (prevents game disconnects during radio fades)
	// Must be inserted at head of chain (index 1) BEFORE the ACCEPT rules so they take effect
	if w.DropICMPUnreachable {
		// Allow Path MTU Discovery (ICMP fragmentation-needed) so MTU detection doesn't blackhole
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -i %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -i %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -o %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -o %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName))
		}

		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -i %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -A FORWARD -i %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -A FORWARD -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C OUTPUT -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -A OUTPUT -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
		}
	}

	tproxySubnet := w.TProxySubnet
	if tproxySubnet == "" { tproxySubnet = subnet }

	if w.TProxyPort > 0 {
		// Verify TPROXY module is available before setting up mangle rules.
		// On minimal VPS kernels without xt_TPROXY, these rules silently fail
		// and WG peers can connect but traffic goes nowhere.
		tproxyAvailable := execCommand("iptables -w 5 -t mangle -m TPROXY -h") == nil ||
			execCommand("modprobe xt_TPROXY") == nil

		if !tproxyAvailable {
			log.WithField("interface", w.InterfaceName).Warn(
				"TPROXY module not available, falling back to MASQUERADE for WireGuard NAT")
			w.TProxyPort = 0 // Reset so teardownNAT uses the correct path
			return w.setupMasquerade(subnet, defaultIface)
		}

		// Set up TPROXY rules for Xray routing
		// 1. Global IP rules & route
		ensureTProxyIpRule()

		// 2. Interface-specific mangle chain
		chainName := fmt.Sprintf("XRAY_%s", w.InterfaceName)

		// Create chain if it doesn't exist; flush if it does (clean restart)
		if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -N %s", chainName)); err != nil {
			execCommand(fmt.Sprintf("iptables -w 5 -t mangle -F %s", chainName))
		}

		// Return traffic destined to the local WG network itself (e.g. DNS)
		execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -d %s -j RETURN", chainName, tproxySubnet))

		// TPROXY capture rules
		if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p tcp -j TPROXY --on-port %d --tproxy-mark 1", chainName, w.TProxyPort)); err != nil {
			log.WithFields(log.Fields{
				"chain": chainName,
				"port":  w.TProxyPort,
				"err":   err,
			}).Error("Failed to add TPROXY TCP rule — WireGuard traffic will not be routed through Xray")
		}
		if !w.TProxyBypassUDP {
			if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p udp -j TPROXY --on-port %d --tproxy-mark 1", chainName, w.TProxyPort)); err != nil {
				log.WithFields(log.Fields{
					"chain": chainName,
					"port":  w.TProxyPort,
					"err":   err,
				}).Error("Failed to add TPROXY UDP rule — WireGuard traffic will not be routed through Xray")
			}
		} else {
			// Explicitly RETURN so UDP packets bypass mangle TPROXY and fall through to standard kernel MASQUERADE
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p udp -j RETURN", chainName))
		}

		// Apply the chain to PREROUTING for this specific interface
		checkCmd := fmt.Sprintf("iptables -w 5 -t mangle -C PREROUTING -i %s -j %s", w.InterfaceName, chainName)
		if err := execCommand(checkCmd); err != nil {
			execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A PREROUTING -i %s -j %s", w.InterfaceName, chainName))
		}

		// Add INPUT rule for TProxy marked packets (required when default INPUT policy is DROP/UFW)
		inputCheck := fmt.Sprintf("iptables -w 5 -C INPUT -i %s -s %s -m mark --mark 1 -j ACCEPT", w.InterfaceName, subnet)
		if err := execCommand(inputCheck); err != nil {
			inputAdd := fmt.Sprintf("iptables -w 5 -I INPUT 1 -i %s -s %s -m mark --mark 1 -j ACCEPT", w.InterfaceName, subnet)
			if err := execCommand(inputAdd); err != nil {
				return fmt.Errorf("add WireGuard TProxy INPUT rule: %w", err)
			}
		}

		// Also add MASQUERADE for the WG subnet so Xray outbound traffic
		// (e.g. WARP WireGuard) can reach external endpoints
		_ = w.setupMasquerade(subnet, defaultIface)
	} else {
		// Standard Masquerading flow (no TPROXY)
		return w.setupMasquerade(subnet, defaultIface)
	}

	return nil
}

// setupMasquerade adds NAT MASQUERADE rules for the WG subnet
func (w *WireGuardCore) setupMasquerade(subnet, defaultIface string) error {
	checkCmd := fmt.Sprintf("iptables -w 5 -t nat -C POSTROUTING -s %s -o %s -j MASQUERADE", subnet, defaultIface)
	if err := execCommand(checkCmd); err != nil {
		addCmd := fmt.Sprintf("iptables -w 5 -t nat -A POSTROUTING -s %s -o %s -j MASQUERADE", subnet, defaultIface)
		if err := execCommand(addCmd); err != nil {
			return fmt.Errorf("failed to add MASQUERADE rule: %w", err)
		}
	}
	return nil
}

// teardownNAT removes NAT rules invoked by setupNAT
func (w *WireGuardCore) teardownNAT() {
	subnet := getPoolSubnet(w.Address)
	tproxySubnet := w.TProxySubnet
	if tproxySubnet == "" {
		tproxySubnet = subnet
	}

	defaultIface, err := getDefaultInterface()
	if err != nil {
		defaultIface = "eth0"
	}

	tcpmss := w.MTU - 80
	if tcpmss <= 0 {
		tcpmss = 1240
	}

	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D PREROUTING -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", w.InterfaceName, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", w.InterfaceName))

	// Always clean up FORWARD and INPUT rules (added in both paths)
	_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -i %s -j ACCEPT", w.InterfaceName))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -o %s -j ACCEPT", w.InterfaceName))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -D INPUT -i %s -j ACCEPT", w.InterfaceName))

	if w.DropICMPUnreachable {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -i %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -o %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", w.InterfaceName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -i %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D OUTPUT -o %s -p icmp --icmp-type port-unreachable -j DROP", w.InterfaceName))
	}

	// Always clean up MASQUERADE (added in both paths)
	if subnet != "" {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t nat -D POSTROUTING -s %s -o %s -j MASQUERADE", subnet, defaultIface))
	}

	if w.TProxyPort > 0 {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D INPUT -i %s -s %s -m mark --mark 1 -j ACCEPT", w.InterfaceName, subnet))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D INPUT -i %s -s %s -m mark --mark 1 -j ACCEPT", w.InterfaceName, tproxySubnet))
		chainName := fmt.Sprintf("XRAY_%s", w.InterfaceName)
		// Remove PREROUTING jump
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D PREROUTING -i %s -j %s", w.InterfaceName, chainName))
		// Flush and delete custom chain
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -F %s", chainName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -X %s", chainName))

		// Note: We leave `ip rule` and `ip route` intact since other interfaces might be using them
	}
}

// getPoolSubnet returns the enclosing subnet covering the full allocation range for the given interface address.
// e.g. "10.0.0.1/24" or "10.0.0.1/16" -> "10.0.0.0/13" (10.0.0.0 - 10.7.255.255, ~260k subs)
// so that subscriptions > 32,512 (10.1.x.x+) are properly routed and masqueraded without overlapping
// OpenVPN (10.9.0.0/16) or IPsec (10.10.0.0/16).
func getPoolSubnet(address string) string {
	first := strings.TrimSpace(strings.Split(address, ",")[0])
	ip, ipnet, err := net.ParseCIDR(first)
	if err != nil {
		ip = net.ParseIP(first)
	}
	if ip == nil {
		return "10.0.0.0/13"
	}
	ip4 := ip.To4()
	if ip4 == nil {
		if ipnet != nil {
			return ipnet.String()
		}
		return "10.0.0.0/13"
	}

	// If already wider than /13 (e.g. /8, /12), respect the configured CIDR
	if ipnet != nil && ipnet.Mask != nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 13 {
			return ipnet.String()
		}
	}

	// Expand 10.0.x.x (/24 or /16) to 10.0.0.0/13 covering 10.0-10.7
	if ip4[0] == 10 && ip4[1] == 0 {
		return "10.0.0.0/13"
	}

	// Respect explicit CIDR mask for any other subnet (e.g. 10.8.0.0/16, 172.16.0.0/16, 192.168.10.0/24)
	if ipnet != nil && ipnet.Mask != nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones >= 8 && ones <= 30 {
			netIP := ip4.Mask(ipnet.Mask)
			return fmt.Sprintf("%s/%d", netIP.String(), ones)
		}
	}

	if ip4[0] == 10 {
		return fmt.Sprintf("10.%d.0.0/16", ip4[1])
	} else if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return fmt.Sprintf("172.%d.0.0/16", ip4[1])
	} else if ip4[0] == 192 && ip4[1] == 168 {
		return "192.168.0.0/16"
	}

	if ipnet != nil {
		return ipnet.String()
	}
	return "10.0.0.0/13"
}


// getDefaultInterface returns the default network interface
func getDefaultInterface() (string, error) {
	// ip route show default 0.0.0.0/0
	// Output format: default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100
	cmd := exec.Command("ip", "route", "show", "default")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}

	fields := strings.Fields(string(output))
	for i, field := range fields {
		if field == "dev" && i+1 < len(fields) {
			return fields[i+1], nil
		}
	}

	return "", fmt.Errorf("default interface not found")
}

// execMu serializes all shell-outs from this package. iptables invocations
// don't pass -w/--wait, so without this, concurrent Start()/Close() calls
// across protocol controllers (see node.Start/node.Close) can race on the
// kernel xtables lock and silently fail to add/remove a rule. These calls
// are infrequent (only at controller start/stop, not a hot path), so
// serializing them here costs nothing in practice.
var execMu sync.Mutex

// execCommand executes a shell command (helper for ip commands)
func execCommand(cmd string) error {
	execMu.Lock()
	defer execMu.Unlock()

	var command *exec.Cmd
	if strings.ContainsAny(cmd, "|><&") {
		command = exec.Command("sh", "-c", cmd)
	} else {
		parts := strings.Fields(cmd)
		if len(parts) == 0 {
			return fmt.Errorf("empty command")
		}
		command = exec.Command(parts[0], parts[1:]...)
	}

	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("command failed: %s, output: %s", err, string(output))
	}

	log.WithFields(log.Fields{
		"cmd":    cmd,
		"output": string(output),
	}).Debug("Command executed successfully")

	return nil
}
