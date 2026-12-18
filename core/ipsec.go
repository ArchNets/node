package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/format"
	"github.com/archnets/node/core/relay/routing"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
)

// IPsecConfig holds all configuration for an IPsec core instance.
type IPsecConfig struct {
	Tag              string
	Mode             string // "ikev2" or "l2tp"
	PSK              string // Pre-Shared Key for IPsec
	L2TPSharedSecret string // L2TP shared secret
	AuthMethod       string // "eap-mschapv2" or "psk"
	Domain           string // SNI domain for cert (e.g. "ik1.archlio.com")
	CertMode         string // "none", "file", "path", "http", "dns", "self"
	CertFile         string // Inline cert content (for cert_mode=file) or disk path (for cert_mode=path)
	KeyFile          string // Inline key content (for cert_mode=file) or disk path (for cert_mode=path)
	CertPath         string // Resolved certificate file path on disk (from EnsureNodeCertificate)
	KeyPath          string // Resolved private key file path on disk (from EnsureNodeCertificate)
	DNS              string // DNS servers for VPN clients (e.g. "8.8.8.8,1.1.1.1")
	Subnet           string // IP pool subnet (e.g. "10.10.0.0/16")
	MTU              int    // MTU for L2TP PPP links
	LimiterTag       string // Limiter tag registered in limiter package (defaults to Tag)
}

// IPsecCore manages strongSwan IKEv2 and xl2tpd L2TP servers.
type IPsecCore struct {
	IPsecConfig
	TProxyPort          int // Xray TPROXY port for routing traffic
	TProxySubnet        string
	TProxyBypassUDP     bool
	DropICMPUnreachable bool

	mu          sync.RWMutex
	users       map[int]*IPsecUser    // key: subscription ID
	usersByName map[string]*IPsecUser // key: EAP/CHAP username
	aliveList   map[int]int           // global active device counts by UID from panel
	limiterRef  *limiter.Limiter

	// Traffic accounting
	trafficMu        sync.Mutex
	traffic          map[int]*UserTraffic
	lastSasStats     map[string]*sasStats
	lastOnlineCounts map[int]int
	cachedOnline     []panel.OnlineUser
	statsCollector   *ipsecStatsCollector
}

// IPsecUser represents a user's IKEv2/L2TP credentials.
type IPsecUser struct {
	UID         int
	UUID        string
	Username    string
	Password    string
	DeviceLimit int
}

// NewIPsecCore creates a new IPsec core manager.
func NewIPsecCore(cfg IPsecConfig) *IPsecCore {
	if cfg.Mode == "" {
		cfg.Mode = "ikev2"
	}
	cfg.Mode = strings.ToLower(cfg.Mode)
	if cfg.AuthMethod == "" {
		cfg.AuthMethod = "eap-mschapv2"
	}
	if cfg.LimiterTag == "" {
		cfg.LimiterTag = cfg.Tag
	}
	return &IPsecCore{
		IPsecConfig:      cfg,
		users:            make(map[int]*IPsecUser),
		usersByName:      make(map[string]*IPsecUser),
		aliveList:        make(map[int]int),
		traffic:          make(map[int]*UserTraffic),
		lastSasStats:     make(map[string]*sasStats),
		lastOnlineCounts: make(map[int]int),
	}
}

// SetLimiter attaches the pool capacity limiter used to reject new SAs above max_clients.
func (c *IPsecCore) SetLimiter(l *limiter.Limiter) {
	if c == nil {
		return
	}
	c.limiterRef = l
}

// SetAliveList updates the global per-UID active device counts fetched from the panel.
func (c *IPsecCore) SetAliveList(alive map[int]int) {
	if c == nil {
		return
	}
	copied := make(map[int]int, len(alive))
	for k, v := range alive {
		copied[k] = v
	}
	c.mu.Lock()
	c.aliveList = copied
	c.mu.Unlock()
}

// getSubnet returns the configured subnet or a default based on mode.
func (c *IPsecCore) getSubnet() string {
	if c.Subnet != "" {
		return c.Subnet
	}
	if c.Mode == "l2tp" {
		return "10.11.0.0/16"
	}
	return "10.10.0.0/16"
}

// getDNS returns the configured DNS servers or defaults.
func (c *IPsecCore) getDNS() string {
	if c.DNS != "" {
		return c.DNS
	}
	return "8.8.8.8,1.1.1.1"
}

// getMTU returns the configured MTU or default 1360.
func (c *IPsecCore) getMTU() int {
	if c.MTU > 0 {
		return c.MTU
	}
	return 1360
}

// Start initializes strongSwan and xl2tpd.
func (c *IPsecCore) Start() error {
	// Enable IP forwarding, disable redirects, and allow XFRM/IPsec policy processing on loopback (lo)
	// so tunneled IPsec traffic arriving via 127.0.0.1 (Entry->Exit relay forwarder) can encrypt replies back out.
	_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.send_redirects=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.default.send_redirects=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.accept_redirects=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.default.accept_redirects=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.lo.disable_xfrm=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.lo.disable_policy=0").Run()

	if c.Mode == "l2tp" {
		_ = os.Remove(fmt.Sprintf("/tmp/archnet-ppp-%s.map", c.Tag))
	} else {
		c.writeCharonTuningConf()
	}

	// Setup NAT
	if err := c.setupNAT(); err != nil {
		log.WithError(err).Warn("Failed to setup NAT for IPsec/L2TP")
	}

	// Write configs
	if err := c.writeConfigs(); err != nil {
		return fmt.Errorf("failed to write ipsec configs: %w", err)
	}

	// Restart strongSwan
	if err := c.reloadStrongSwan(); err != nil {
		return fmt.Errorf("failed to start strongSwan: %w", err)
	}

	// Start xl2tpd if mode is l2tp
	if c.Mode == "l2tp" {
		c.restartXl2tpd()
	}

	// Start stats collector
	c.statsCollector = &ipsecStatsCollector{
		core:     c,
		stopChan: make(chan struct{}),
	}
	c.statsCollector.start()

	log.WithFields(log.Fields{
		"tag":  c.Tag,
		"mode": c.Mode,
	}).Info("IPsec core started")
	return nil
}

// Stop stops strongSwan and xl2tpd.
func (c *IPsecCore) Stop() {
	if c.statsCollector != nil {
		c.statsCollector.stop()
	}
	_ = exec.Command("swanctl", "--terminate", "--ike", c.Tag).Run()

	// Cleanup config files
	os.Remove(fmt.Sprintf("/etc/swanctl/conf.d/%s.conf", c.Tag))
	os.Remove(fmt.Sprintf("/etc/swanctl/conf.d/%s-secrets.conf", c.Tag))

	if c.Mode == "l2tp" {
		c.stopXl2tpd()
		os.Remove(fmt.Sprintf("/etc/xl2tpd/%s.conf", c.Tag))
		os.Remove(fmt.Sprintf("/etc/ppp/options.xl2tpd.%s", c.Tag))
		_ = removeTaggedChapSecrets("/etc/ppp/chap-secrets", c.Tag)
		os.Remove(fmt.Sprintf("/etc/ppp/ip-up.d/%s", c.Tag))
		os.Remove(fmt.Sprintf("/etc/ppp/ip-down.d/%s", c.Tag))
		os.Remove(fmt.Sprintf("/tmp/archnet-ppp-%s.map", c.Tag))
		os.Remove(fmt.Sprintf("/run/xl2tpd-%s.pid", c.Tag))
		os.Remove(fmt.Sprintf("/run/xl2tpd-%s.control", c.Tag))
	}

	// Unregister any active tunnel user IPs owned by this IPsecCore
	c.trafficMu.Lock()
	for sk, st := range c.lastSasStats {
		if st != nil && st.VirtualIP != "" {
			UnregisterTunnelUserIfTag(st.VirtualIP, c.effectiveLimiterTag())
		}
		delete(c.lastSasStats, sk)
	}
	c.trafficMu.Unlock()

	c.teardownNAT()

	log.WithFields(log.Fields{
		"tag":  c.Tag,
		"mode": c.Mode,
	}).Info("IPsec core stopped")
}

// writeCharonTuningConf tunes strongSwan charon hash tables and worker threads for many concurrent users.
func (c *IPsecCore) writeCharonTuningConf() {
	const dir = "/etc/strongswan.d/charon"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	tuning := `# Managed by ArchNet IPsecCore for high-concurrency IPsec scaling
charon {
    threads = 32
    ikesa_table_size = 128
    ikesa_table_segments = 16
    half_open_timeout = 30
    dos_protection = yes
}
`
	_ = os.WriteFile(filepath.Join(dir, "archnet-tuning.conf"), []byte(tuning), 0644)
}
// SyncUsers atomically applies user deletions and additions in one batched write & reload.
func (c *IPsecCore) SyncUsers(added, deleted []panel.UserInfo) {
	if len(added) == 0 && len(deleted) == 0 {
		return
	}
	type VPNIdentity struct {
		IKEv2 *struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"ikev2,omitempty"`
	}

	removedNames := make(map[string]bool)

	c.mu.Lock()
	for _, user := range deleted {
		if existing, ok := c.users[user.Id]; ok && existing != nil {
			removedNames[existing.Username] = true
			delete(c.usersByName, existing.Username)
		}
		delete(c.users, user.Id)
	}
	for _, user := range added {
		if user.ServiceId == "" {
			continue
		}
		var identity VPNIdentity
		if err := json.Unmarshal([]byte(user.ServiceId), &identity); err != nil {
			continue
		}
		// The backend puts creds in "ikev2" key even for l2tp
		if identity.IKEv2 != nil && identity.IKEv2.Username != "" {
			u := &IPsecUser{
				UID:         user.Id,
				UUID:        user.Uuid,
				Username:    identity.IKEv2.Username,
				Password:    identity.IKEv2.Password,
				DeviceLimit: user.DeviceLimit,
			}
			c.users[user.Id] = u
			c.usersByName[u.Username] = u
			// If same username was re-added in the same diff batch (e.g. password rotation), do not kick unless credentials changed
			delete(removedNames, u.Username)
		}
	}
	err := c.writeSecretsFiles()
	c.mu.Unlock()

	if err != nil {
		log.WithError(err).Error("Failed to write ipsec secrets during user sync")
		return
	}
	// L2TP user auth uses /etc/ppp/chap-secrets read dynamically per login; strongSwan PSK does not change per user
	if c.Mode != "l2tp" {
		if err := c.reloadSecretsOnly(); err != nil {
			log.WithError(err).Error("Failed to reload strongSwan secrets during user sync")
		}
	}
	if len(removedNames) > 0 {
		c.terminateUserSessions(removedNames)
	}

	log.WithFields(log.Fields{
		"tag":     c.Tag,
		"added":   len(added),
		"deleted": len(deleted),
	}).Info("IPsec users synced")
}

// UpdateUserLimits updates in-memory DeviceLimit metadata without rewriting secrets or dropping active sessions.
func (c *IPsecCore) UpdateUserLimits(users []panel.UserInfo) {
	if len(users) == 0 {
		return
	}
	c.mu.Lock()
	for _, u := range users {
		if existing, ok := c.users[u.Id]; ok && existing != nil {
			existing.DeviceLimit = u.DeviceLimit
		}
	}
	c.mu.Unlock()
}

// AddUsers parses ServiceId JSON and adds users.
func (c *IPsecCore) AddUsers(users []panel.UserInfo) {
	c.SyncUsers(users, nil)
}

// DelUsers removes users and immediately terminates any active sessions belonging to them.
func (c *IPsecCore) DelUsers(users []panel.UserInfo) {
	c.SyncUsers(nil, users)
}

// terminateUserSessions disconnects active IKEv2 SAs or L2TP PPP interfaces for removed/disabled users.
func (c *IPsecCore) terminateUserSessions(usernames map[string]bool) {
	if len(usernames) == 0 {
		return
	}
	if c.Mode == "l2tp" {
		mapFile := fmt.Sprintf("/tmp/archnet-ppp-%s.map", c.Tag)
		data, err := os.ReadFile(mapFile)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 2 && usernames[parts[0]] {
				_ = exec.Command("ip", "link", "set", parts[1], "down").Run()
			}
		}
		return
	}

	sas := c.parseSasOutput()
	for _, sa := range sas {
		if usernames[sa.Username] && sa.SAId != "" {
			_ = exec.Command("swanctl", "--terminate", "--ike-id", sa.SAId).Run()
		}
	}
}

// GetTrafficAndReset returns traffic and resets counters.
func (c *IPsecCore) GetTrafficAndReset() map[int]*UserTraffic {
	c.trafficMu.Lock()
	defer c.trafficMu.Unlock()

	result := c.traffic
	c.traffic = make(map[int]*UserTraffic)
	return result
}

// GetOnlineUsers returns currently connected users cached from the 10s stats collector (> 8 KB within active window).
func (c *IPsecCore) GetOnlineUsers() []panel.OnlineUser {
	c.trafficMu.Lock()
	if c.cachedOnline != nil {
		out := make([]panel.OnlineUser, len(c.cachedOnline))
		copy(out, c.cachedOnline)
		c.trafficMu.Unlock()
		return out
	}
	c.trafficMu.Unlock()

	// Initial fallback before first collector tick
	c.collectStats()
	c.trafficMu.Lock()
	defer c.trafficMu.Unlock()
	out := make([]panel.OnlineUser, len(c.cachedOnline))
	copy(out, c.cachedOnline)
	return out
}

func (c *IPsecCore) writeSecretsFiles() error {
	if err := os.MkdirAll("/etc/swanctl/conf.d", 0755); err != nil {
		return err
	}
	secrets := c.generateSecrets()
	secretsPath := fmt.Sprintf("/etc/swanctl/conf.d/%s-secrets.conf", c.Tag)
	if err := os.WriteFile(secretsPath, []byte(secrets), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", secretsPath, err)
	}
	if c.Mode == "l2tp" {
		if err := upsertTaggedChapSecrets("/etc/ppp/chap-secrets", c.Tag, c.generateChapSecrets()); err != nil {
			return err
		}
	}
	return nil
}

func compactCmdOutput(out []byte) string {
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return ""
	}
	s := strings.Join(fields, " ")
	if len(s) > 220 {
		return s[:220] + "..."
	}
	return s
}

func (c *IPsecCore) reloadSecretsOnly() error {
	if _, err := os.Stat("/var/run/charon.vici"); err != nil {
		return c.reloadStrongSwan()
	}
	if out, err := exec.Command("swanctl", "--load-creds").CombinedOutput(); err != nil {
		log.WithField("output", compactCmdOutput(out)).Warn("swanctl --load-creds failed, falling back to full reload")
		return c.reloadStrongSwan()
	}
	return nil
}

// writeConfigs generates appropriate configs based on mode.
func (c *IPsecCore) writeConfigs() error {
	if err := os.MkdirAll("/etc/swanctl/conf.d", 0755); err != nil {
		return err
	}

	// Write swanctl connection config
	conf := ""
	if c.Mode == "l2tp" {
		conf = c.generateL2TPSwanctlConf()
	} else {
		// Ensure server certificate for IKEv2 based on CertMode
		if err := c.setupCertificate(); err != nil {
			log.WithError(err).Warn("Failed to setup IKEv2 certificate")
		}
		conf = c.generateIKEv2SwanctlConf()
	}

	confPath := fmt.Sprintf("/etc/swanctl/conf.d/%s.conf", c.Tag)
	if err := os.WriteFile(confPath, []byte(conf), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", confPath, err)
	}

	// Write secrets
	secrets := c.generateSecrets()
	secretsPath := fmt.Sprintf("/etc/swanctl/conf.d/%s-secrets.conf", c.Tag)
	if err := writeFileAtomic(secretsPath, []byte(secrets), 0600); err != nil {
		return fmt.Errorf("failed to write %s: %w", secretsPath, err)
	}

	// Write L2TP specific configs
	if c.Mode == "l2tp" {
		for _, dir := range []string{"/etc/xl2tpd", "/etc/ppp", "/etc/ppp/ip-up.d", "/etc/ppp/ip-down.d"} {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return err
			}
		}

		if err := os.WriteFile(fmt.Sprintf("/etc/xl2tpd/%s.conf", c.Tag), []byte(c.generateXl2tpdConf()), 0644); err != nil {
			return err
		}
		if err := os.WriteFile(fmt.Sprintf("/etc/ppp/options.xl2tpd.%s", c.Tag), []byte(c.generatePPPOptions()), 0644); err != nil {
			return err
		}
		if err := upsertTaggedChapSecrets("/etc/ppp/chap-secrets", c.Tag, c.generateChapSecrets()); err != nil {
			return err
		}
		// PPP ip-up script: flock-protected multi-device map (only deduplicates by $IFNAME so multi-device logins stay tracked)
		ipUpScript := fmt.Sprintf(`#!/bin/sh
# Written by ArchNet IPsecCore tag=%s
MAP="/tmp/archnet-ppp-%s.map"
LOCK="${MAP}.lock"
update_map() {
  if [ -f "$MAP" ]; then
    grep -v -E "[[:space:]]+$IFNAME([[:space:]]|$)" "$MAP" > "${MAP}.tmp" 2>/dev/null || true
  else
    : > "${MAP}.tmp"
  fi
  echo "$PEERNAME $IFNAME ${IPREMOTE:-}" >> "${MAP}.tmp"
  mv "${MAP}.tmp" "$MAP" 2>/dev/null || true
}
if command -v flock >/dev/null 2>&1; then
  (flock -w 5 9 || exit 0; update_map) 9>"$LOCK"
else
  update_map
fi
`, c.Tag, c.Tag)
		if err := os.WriteFile(fmt.Sprintf("/etc/ppp/ip-up.d/%s", c.Tag), []byte(ipUpScript), 0755); err != nil {
			return err
		}
		// PPP ip-down script: flock-protected removal by interface name
		ipDownScript := fmt.Sprintf(`#!/bin/sh
MAP="/tmp/archnet-ppp-%s.map"
LOCK="${MAP}.lock"
remove_map() {
  if [ -f "$MAP" ]; then
    grep -v -E "[[:space:]]+$IFNAME([[:space:]]|$)" "$MAP" > "${MAP}.tmp" 2>/dev/null || true
    mv "${MAP}.tmp" "$MAP" 2>/dev/null || true
  fi
}
if command -v flock >/dev/null 2>&1; then
  (flock -w 5 9 || exit 0; remove_map) 9>"$LOCK"
else
  remove_map
fi
`, c.Tag)
		if err := os.WriteFile(fmt.Sprintf("/etc/ppp/ip-down.d/%s", c.Tag), []byte(ipDownScript), 0755); err != nil {
			return err
		}
	}

	return nil
}

// generateIKEv2SwanctlConf generates IKEv2 swanctl.conf.
func (c *IPsecCore) generateIKEv2SwanctlConf() string {
	// Server (local) auth selection based on CertMode & AuthMethod:
	// 1. "http"/"dns"/"file" + domain → pubkey with cert (respecting c.AuthMethod: eap-mschapv2 or psk)
	// 2. "self" → pubkey with self-signed cert
	// 3. "none"/"" → PSK server auth (or self-signed pubkey fallback for EAP)
	localAuth := "auth = psk\n            id = %any"
	remoteAuth := strings.ToLower(strings.TrimSpace(c.AuthMethod))
	if remoteAuth == "" {
		remoteAuth = "eap-mschapv2"
	}

	certName := c.Domain + ".pem"
	switch c.CertMode {
	case "http", "dns", "file", "path":
		certPath := fmt.Sprintf("/etc/swanctl/x509/%s", certName)
		if _, err := os.Stat(certPath); err == nil && c.Domain != "" {
			localAuth = fmt.Sprintf("auth = pubkey\n            certs = %s\n            id = %s", certName, c.Domain)
			log.WithFields(log.Fields{"tag": c.Tag, "domain": c.Domain, "cert_mode": c.CertMode}).Info("Using configured cert for IKEv2")
		} else {
			log.WithFields(log.Fields{"tag": c.Tag, "domain": c.Domain, "cert_mode": c.CertMode}).Warn("IKEv2 cert missing on disk; falling back to self-signed or PSK")
			if strings.HasPrefix(remoteAuth, "eap") {
				selfCertName := fmt.Sprintf("server-%s.pem", c.Tag)
				selfPath := fmt.Sprintf("/etc/swanctl/x509/%s", selfCertName)
				if _, sErr := os.Stat(selfPath); sErr == nil {
					localAuth = fmt.Sprintf("auth = pubkey\n            certs = %s", selfCertName)
				}
			}
		}
	case "self":
		if c.Domain != "" {
			if _, err := os.Stat(fmt.Sprintf("/etc/swanctl/x509/%s", certName)); err == nil {
				localAuth = fmt.Sprintf("auth = pubkey\n            certs = %s\n            id = %s", certName, c.Domain)
				break
			}
		}
		selfCertName := fmt.Sprintf("server-%s.pem", c.Tag)
		certPath := fmt.Sprintf("/etc/swanctl/x509/%s", selfCertName)
		if _, err := os.Stat(certPath); err == nil {
			localAuth = fmt.Sprintf("auth = pubkey\n            certs = %s", selfCertName)
		}
	default:
		if strings.HasPrefix(remoteAuth, "eap") {
			selfCertName := fmt.Sprintf("server-%s.pem", c.Tag)
			certPath := fmt.Sprintf("/etc/swanctl/x509/%s", selfCertName)
			if _, err := os.Stat(certPath); err == nil {
				localAuth = fmt.Sprintf("auth = pubkey\n            certs = %s", selfCertName)
			}
		}
	}

	eapLine := ""
	if strings.HasPrefix(remoteAuth, "eap") {
		eapLine = "\n            eap_id = %any"
	}

	r := strings.NewReplacer(
		"{{TAG}}", c.Tag,
		"{{LOCAL_AUTH}}", localAuth,
		"{{REMOTE_AUTH}}", remoteAuth,
		"{{EAP_ID_LINE}}", eapLine,
		"{{SUBNET}}", c.getSubnet(),
		"{{DNS}}", c.getDNS(),
	)

	return r.Replace(`connections {
    {{TAG}} {
        version = 2
        mobike = no
        proposals = aes256gcm16-sha256-ecp256,aes256gcm16-sha384-ecp256,aes256gcm16-sha256-modp2048,aes128gcm16-sha256-ecp256,aes256-sha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,aes256-sha1-modp1024,default
        rekey_time = 0s
        pools = pool-{{TAG}}
        fragmentation = force
        dpd_delay = 30s
        send_cert = always
        local {
            {{LOCAL_AUTH}}
        }
        remote {
            auth = {{REMOTE_AUTH}}{{EAP_ID_LINE}}
        }
        children {
            {{TAG}}-child {
                local_ts = 0.0.0.0/0
                rekey_time = 0s
                dpd_action = clear
                esp_proposals = aes256gcm16,aes128gcm16,aes256-sha256,aes128-sha256,aes256-sha1,aes128-sha1,default
            }
        }
    }
}
pools {
    pool-{{TAG}} {
        addrs = {{SUBNET}}
        dns = {{DNS}}
    }
}
`)
}

// ensureServerCert generates a self-signed certificate for IKEv2 server auth if one doesn't exist.
func (c *IPsecCore) ensureServerCert() error {
	certPath := fmt.Sprintf("/etc/swanctl/x509/server-%s.pem", c.Tag)
	keyPath := fmt.Sprintf("/etc/swanctl/private/server-%s.pem", c.Tag)

	// Skip if cert already exists
	if _, err := os.Stat(certPath); err == nil {
		return nil
	}

	// Ensure directories exist
	for _, dir := range []string{"/etc/swanctl/x509", "/etc/swanctl/private"} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}

	// Generate ECDSA P-256 key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate key: %w", err)
	}

	// Detect server IP from swanctl socket or use a wildcard
	serverIP := "0.0.0.0"
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && ipNet.IP.To4() != nil {
				serverIP = ipNet.IP.String()
				break
			}
		}
	}

	// Create self-signed certificate (include Domain SAN if configured)
	cn := serverIP
	var dnsNames []string
	if strings.TrimSpace(c.Domain) != "" {
		cn = strings.TrimSpace(c.Domain)
		dnsNames = []string{cn}
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cn,
		},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP(serverIP)},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("failed to create certificate: %w", err)
	}

	// Write certificate
	certFile, err := os.Create(certPath)
	if err != nil {
		return fmt.Errorf("failed to create cert file: %w", err)
	}
	defer certFile.Close()
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		return err
	}

	// Write private key
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("failed to marshal key: %w", err)
	}
	keyFile, err := os.OpenFile(keyPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create key file: %w", err)
	}
	defer keyFile.Close()
	if err := pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return err
	}

	log.WithField("tag", c.Tag).Info("Generated self-signed certificate for IKEv2 server auth")
	return nil
}

// setupCertificate installs certificates for IKEv2 based on CertMode.
func (c *IPsecCore) setupCertificate() error {
	// Ensure strongSwan directories exist
	for _, dir := range []string{"/etc/swanctl/x509", "/etc/swanctl/x509ca", "/etc/swanctl/private"} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}

	// If EnsureNodeCertificate already provisioned/located cert & key files on disk, install them directly
	if c.CertPath != "" && c.KeyPath != "" {
		if err := c.installCertFromDisk(c.CertPath, c.KeyPath); err == nil {
			return nil
		} else if c.CertMode != "http" && c.CertMode != "dns" {
			return err
		}
	}

	switch c.CertMode {
	case "http", "dns":
		// Legacy Certbot path fallback if EnsureNodeCertificate was not used
		return c.installLetsEncryptCert()
	case "file":
		// Inline cert content from panel API
		return c.installFileCert()
	case "path":
		// Direct filesystem paths from panel
		return c.installCertFromDisk(c.CertFile, c.KeyFile)
	case "self":
		// Self-signed certificate
		return c.ensureServerCert()
	default:
		// "none" or "" → try self-signed for EAP fallback, skip for PSK
		if strings.HasPrefix(c.AuthMethod, "eap") {
			return c.ensureServerCert()
		}
		return nil // PSK mode, no cert needed
	}
}

func (c *IPsecCore) installCertFromDisk(certSrcPath, keySrcPath string) error {
	if certSrcPath == "" || keySrcPath == "" {
		return fmt.Errorf("cert path or key path is empty")
	}
	certBytes, err := os.ReadFile(certSrcPath)
	if err != nil {
		return fmt.Errorf("failed to read cert file %s: %w", certSrcPath, err)
	}
	keyBytes, err := os.ReadFile(keySrcPath)
	if err != nil {
		return fmt.Errorf("failed to read key file %s: %w", keySrcPath, err)
	}
	return c.installPEMBundle(string(certBytes), string(keyBytes))
}

func (c *IPsecCore) installPEMBundle(certPEM, keyPEM string) error {
	baseName := c.Domain
	if baseName == "" {
		baseName = "server-" + c.Tag
	}

	leafCert, chainCert := splitLeafAndChainPEM(certPEM)
	certDst := fmt.Sprintf("/etc/swanctl/x509/%s.pem", baseName)
	keyDst := fmt.Sprintf("/etc/swanctl/private/%s.pem", baseName)

	if err := os.WriteFile(certDst, []byte(leafCert), 0644); err != nil {
		return fmt.Errorf("failed to write cert: %w", err)
	}
	if chainCert != "" {
		chainDst := fmt.Sprintf("/etc/swanctl/x509ca/%s-chain.pem", baseName)
		if err := os.WriteFile(chainDst, []byte(chainCert), 0644); err != nil {
			return fmt.Errorf("failed to write cert chain: %w", err)
		}
	}
	if err := os.WriteFile(keyDst, []byte(keyPEM), 0600); err != nil {
		return fmt.Errorf("failed to write key: %w", err)
	}

	log.WithFields(log.Fields{"tag": c.Tag, "domain": baseName, "cert_mode": c.CertMode, "hasChain": chainCert != ""}).Info("Installed certificate for IKEv2")
	return nil
}

// installLetsEncryptCert copies Let's Encrypt certificates into strongSwan directories.
func (c *IPsecCore) installLetsEncryptCert() error {
	if c.Domain == "" {
		return fmt.Errorf("no domain configured for Let's Encrypt cert")
	}

	leDir := fmt.Sprintf("/etc/letsencrypt/live/%s", c.Domain)
	certSrc := leDir + "/cert.pem"
	chainSrc := leDir + "/chain.pem"
	keySrc := leDir + "/privkey.pem"

	// Verify Let's Encrypt files exist
	for _, f := range []string{certSrc, chainSrc, keySrc} {
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("Let's Encrypt file not found: %s", f)
		}
	}

	// Copy cert (not symlink — Let's Encrypt live/ files are already symlinks)
	copies := []struct {
		src, dst string
	}{
		{certSrc, fmt.Sprintf("/etc/swanctl/x509/%s.pem", c.Domain)},
		{chainSrc, fmt.Sprintf("/etc/swanctl/x509ca/%s-chain.pem", c.Domain)},
		{keySrc, fmt.Sprintf("/etc/swanctl/private/%s.pem", c.Domain)},
	}

	for _, cp := range copies {
		data, err := os.ReadFile(cp.src)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", cp.src, err)
		}
		perm := os.FileMode(0644)
		if strings.Contains(cp.dst, "private") {
			perm = 0600
		}
		if err := os.WriteFile(cp.dst, data, perm); err != nil {
			return fmt.Errorf("failed to write %s: %w", cp.dst, err)
		}
	}

	log.WithFields(log.Fields{"tag": c.Tag, "domain": c.Domain}).Info("Installed Let's Encrypt certificate for IKEv2")
	return nil
}

// splitLeafAndChainPEM splits a PEM bundle into the first (leaf) certificate and any remaining CA chain certificates.
func splitLeafAndChainPEM(raw string) (leafPEM string, chainPEM string) {
	rest := []byte(raw)
	var leaf, chain strings.Builder
	count := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		encoded := pem.EncodeToMemory(block)
		if count == 0 {
			leaf.Write(encoded)
		} else {
			chain.Write(encoded)
		}
		count++
	}
	if count == 0 {
		return raw, ""
	}
	return leaf.String(), chain.String()
}

// installFileCert writes inline certificate content from the panel to strongSwan directories,
// splitting leaf vs intermediate CA certificates so strongSwan serves the full chain.
func (c *IPsecCore) installFileCert() error {
	if c.Domain == "" {
		return fmt.Errorf("no domain configured for file cert")
	}
	if c.IPsecConfig.CertFile == "" || c.IPsecConfig.KeyFile == "" {
		return fmt.Errorf("cert_mode is 'file' but cert_file or key_file is empty")
	}
	return c.installPEMBundle(c.IPsecConfig.CertFile, c.IPsecConfig.KeyFile)
}

// generateL2TPSwanctlConf generates IKEv1 Transport mode swanctl.conf for L2TP.
func (c *IPsecCore) generateL2TPSwanctlConf() string {
	return fmt.Sprintf(`connections {
    %s {
        version = 1
        proposals = aes256-sha1-modp2048,aes128-sha1-modp1024,3des-sha1-modp1024,default
        encap = yes
        local {
            auth = psk
            id = %%any
        }
        remote {
            auth = psk
        }
        children {
            %s-l2tp {
                local_ts = dynamic[udp/1701]
                remote_ts = dynamic[udp]
                mode = transport
                esp_proposals = aes256-sha1,aes128-sha1,3des-sha1,default
                dpd_action = clear
            }
        }
    }
}
`, c.Tag, c.Tag)
}

// generateXl2tpdConf generates xl2tpd.conf (tag-scoped).
func (c *IPsecCore) generateXl2tpdConf() string {
	// Derive IP range from subnet (e.g. 10.11.0.0/16 → local=10.11.0.1, range=10.11.1.2-10.11.254.254)
	subnet := c.getSubnet()
	parts := strings.Split(strings.Split(subnet, "/")[0], ".")
	base := "10.11"
	if len(parts) >= 2 {
		base = parts[0] + "." + parts[1]
	}

	return fmt.Sprintf(`[global]
port = 1701

[lns default]
ip range = %s.1.2-%s.254.254
local ip = %s.0.1
require chap = yes
refuse pap = yes
require authentication = yes
pppoptfile = /etc/ppp/options.xl2tpd.%s
length bit = yes
`, base, base, base, c.Tag)
}

// generatePPPOptions generates PPP options.
func (c *IPsecCore) generatePPPOptions() string {
	// Split DNS string into individual ms-dns lines
	dnsServers := strings.Split(c.getDNS(), ",")
	var dnsLines string
	for _, dns := range dnsServers {
		dns = strings.TrimSpace(dns)
		if dns != "" {
			dnsLines += fmt.Sprintf("ms-dns %s\n", dns)
		}
	}

	mtu := c.getMTU()
	return fmt.Sprintf(`ipcp-accept-local
ipcp-accept-remote
%snoccp
auth
mtu %d
mru %d
lcp-echo-interval 30
lcp-echo-failure 4
nologfd
nodefaultroute
`, dnsLines, mtu, mtu)
}

func escapeQuotedSecret(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return os.WriteFile(path, data, perm)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func upsertTaggedChapSecrets(path, tag, body string) error {
	beginMarker := fmt.Sprintf("# BEGIN ARCHNET %s", tag)
	endMarker := fmt.Sprintf("# END ARCHNET %s", tag)
	existingBytes, _ := os.ReadFile(path)
	cleaned := stripTaggedSection(string(existingBytes), beginMarker, endMarker)
	var sb strings.Builder
	if strings.TrimSpace(cleaned) != "" {
		sb.WriteString(strings.TrimRight(cleaned, "\n"))
		sb.WriteString("\n")
	}
	sb.WriteString(beginMarker)
	sb.WriteString("\n")
	sb.WriteString(strings.TrimRight(body, "\n"))
	sb.WriteString("\n")
	sb.WriteString(endMarker)
	sb.WriteString("\n")
	return writeFileAtomic(path, []byte(sb.String()), 0600)
}

func removeTaggedChapSecrets(path, tag string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	beginMarker := fmt.Sprintf("# BEGIN ARCHNET %s", tag)
	endMarker := fmt.Sprintf("# END ARCHNET %s", tag)
	cleaned := stripTaggedSection(string(data), beginMarker, endMarker)
	if strings.TrimSpace(cleaned) == "" {
		return os.Remove(path)
	}
	return writeFileAtomic(path, []byte(strings.TrimRight(cleaned, "\n")+"\n"), 0600)
}

func stripTaggedSection(content, beginMarker, endMarker string) string {
	var out []string
	skipping := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == beginMarker {
			skipping = true
			continue
		}
		if trimmed == endMarker {
			skipping = false
			continue
		}
		if !skipping {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// generateChapSecrets generates PPP CHAP secrets.
func (c *IPsecCore) generateChapSecrets() string {
	var sb strings.Builder
	for _, user := range c.users {
		sb.WriteString(fmt.Sprintf("\"%s\" * \"%s\" *\n", escapeQuotedSecret(user.Username), escapeQuotedSecret(user.Password)))
	}
	return sb.String()
}

// generateSecrets generates the strongSwan secrets config.
func (c *IPsecCore) generateSecrets() string {
	var sb strings.Builder
	sb.WriteString("secrets {\n")

	// IKE PSK (only needed for L2TP or IKEv2 PSK mode; omitting for EAP-MSCHAPv2 prevents
	// colliding id=%any secrets when IKEv2 and L2TP coexist on the same server)
	if c.Mode == "l2tp" || strings.EqualFold(c.AuthMethod, "psk") {
		psk := c.PSK
		if c.Mode == "l2tp" && c.L2TPSharedSecret != "" {
			psk = c.L2TPSharedSecret
		}
		sb.WriteString(fmt.Sprintf("    ike-%s {\n", c.Tag))
		sb.WriteString("        id = %any\n")
		sb.WriteString(fmt.Sprintf("        secret = \"%s\"\n", escapeQuotedSecret(psk)))
		sb.WriteString("    }\n")
	}

	// EAP secrets for each user (IKEv2 only)
	if c.Mode == "ikev2" {
		for _, user := range c.users {
			sb.WriteString(fmt.Sprintf("    eap-%s-%d {\n", c.Tag, user.UID))
			sb.WriteString(fmt.Sprintf("        id = \"%s\"\n", escapeQuotedSecret(user.Username)))
			sb.WriteString(fmt.Sprintf("        secret = \"%s\"\n", escapeQuotedSecret(user.Password)))
			sb.WriteString("    }\n")
		}
	}

	sb.WriteString("}\n")
	return sb.String()
}

// reloadStrongSwan ensures charon is running and loads configuration.
func (c *IPsecCore) reloadStrongSwan() error {
	// Check if swanctl binary exists
	if _, err := exec.LookPath("swanctl"); err != nil {
		return fmt.Errorf("strongSwan not installed (swanctl not found). Install: apt install -y strongswan strongswan-swanctl xl2tpd")
	}

	// Ensure strongSwan daemon (charon) is running.
	// Service name varies by distro/package:
	//   - strongswan         : charon-systemd (Ubuntu 24.04 / Debian swanctl)
	//   - strongswan-swanctl : alias on some distros
	//   - strongswan-starter : classic strongSwan (charon-starter)
	//   - ipsec start        : legacy SysV fallback
	// Ensure legacy strongswan-starter does not hold UDP 500/4500 when charon-systemd (strongswan.service) is used.
	if _, statErr := os.Stat("/lib/systemd/system/strongswan.service"); statErr == nil {
		_ = exec.Command("systemctl", "disable", "--now", "strongswan-starter").Run()
		_ = exec.Command("pkill", "-9", "-x", "starter").Run()
	} else if _, statErr := os.Stat("/usr/lib/systemd/system/strongswan.service"); statErr == nil {
		_ = exec.Command("systemctl", "disable", "--now", "strongswan-starter").Run()
		_ = exec.Command("pkill", "-9", "-x", "starter").Run()
	}

	serviceNames := []string{"strongswan", "strongswan-swanctl", "strongswan-starter"}
	started := false
	for _, svc := range serviceNames {
		_ = exec.Command("systemctl", "unmask", svc).Run()
		if err := exec.Command("systemctl", "start", svc).Run(); err == nil {
			started = true
			log.WithField("service", svc).Info("strongSwan service started")
			break
		}
	}
	if !started {
		_ = exec.Command("ipsec", "start").Run()
	}

	// Wait for charon VICI socket with retries
	viciSocket := "/var/run/charon.vici"
	for i := 0; i < 10; i++ {
		if _, err := os.Stat(viciSocket); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if _, err := os.Stat(viciSocket); err != nil {
		return fmt.Errorf("charon VICI socket not found after 5s. strongSwan daemon failed to start")
	}

	if out, err := exec.Command("swanctl", "--load-all").CombinedOutput(); err != nil {
		return fmt.Errorf("swanctl --load-all failed: %s, output: %s", err, compactCmdOutput(out))
	}
	return nil
}

func xl2tpdServiceUnit(tag string) string {
	return "archnet-xl2tpd-" + tag
}

// restartXl2tpd stops any running xl2tpd instance for this tag and starts a new one.
// When systemd-run is available, xl2tpd runs inside its own transient unit so verbose
// xl2tpd/pppd syslog messages do not flood `journalctl -u archnets`.
func (c *IPsecCore) restartXl2tpd() {
	c.stopXl2tpd()
	confPath := fmt.Sprintf("/etc/xl2tpd/%s.conf", c.Tag)
	pidFile := fmt.Sprintf("/run/xl2tpd-%s.pid", c.Tag)
	controlFile := fmt.Sprintf("/run/xl2tpd-%s.control", c.Tag)
	xlPath, err := exec.LookPath("xl2tpd")
	if err != nil || xlPath == "" {
		xlPath = "/usr/sbin/xl2tpd"
	}

	if _, sErr := exec.LookPath("systemd-run"); sErr == nil {
		unit := xl2tpdServiceUnit(c.Tag)
		_ = exec.Command("systemctl", "reset-failed", unit).Run()
		cmd := exec.Command("systemd-run",
			"--unit="+unit,
			"--quiet",
			"--description=ArchNet xl2tpd "+c.Tag,
			"--property=Restart=on-failure",
			"--property=RestartSec=3",
			"--property=KillMode=control-group",
			xlPath, "-D", "-c", confPath, "-p", pidFile, "-C", controlFile,
		)
		if out, err := cmd.CombinedOutput(); err == nil {
			return
		} else {
			log.WithField("output", compactCmdOutput(out)).Warn("systemd-run xl2tpd failed, falling back to direct start")
		}
	}

	cmd := exec.Command(xlPath, "-c", confPath, "-p", pidFile, "-C", controlFile)
	if err := cmd.Start(); err != nil {
		log.WithError(err).Error("Failed to start xl2tpd")
	}
}

// stopXl2tpd stops the xl2tpd instance for this tag via its transient systemd unit and PID file.
func (c *IPsecCore) stopXl2tpd() {
	if _, err := exec.LookPath("systemctl"); err == nil {
		unit := xl2tpdServiceUnit(c.Tag)
		_ = exec.Command("systemctl", "stop", unit).Run()
		_ = exec.Command("systemctl", "reset-failed", unit).Run()
	}
	pidFile := fmt.Sprintf("/run/xl2tpd-%s.pid", c.Tag)
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid := strings.TrimSpace(string(data))
	if pid != "" {
		_ = exec.Command("kill", pid).Run()
		// Wait briefly for process to exit
		time.Sleep(200 * time.Millisecond)
	}
}

// SetTProxyConfig sets the local Xray port to route traffic to, subnet, and routing options.
func (c *IPsecCore) SetTProxyConfig(port int, subnet string, bypassUDP bool, dropICMP bool) {
	c.TProxyPort = port
	c.TProxySubnet = subnet
	c.TProxyBypassUDP = bypassUDP
	c.DropICMPUnreachable = dropICMP
}

func computeIPsecTCPMSS(mtu int) int {
	if mtu <= 0 {
		mtu = 1360
	}
	mss := mtu - 40
	if mss < 536 {
		mss = 536
	}
	if mss > 1460 {
		mss = 1460
	}
	return mss
}

// setupNAT configures TPROXY or MASQUERADE for the VPN subnet
func (c *IPsecCore) setupNAT() error {
	subnet := c.getSubnet()

	tproxySubnet := c.TProxySubnet
	if tproxySubnet == "" {
		tproxySubnet = c.getSubnet()
	}

	// Forwarding & Input rules for VPN subnet
	// Use -I 1 so they take precedence over UFW or firewall DROP rules
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -s %s -j ACCEPT", subnet)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -s %s -j ACCEPT", subnet)); err != nil {
			log.WithError(err).Warn("Failed to add FORWARD input rule for IPsec")
		}
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -d %s -j ACCEPT", subnet)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -d %s -j ACCEPT", subnet)); err != nil {
			log.WithError(err).Warn("Failed to add FORWARD output rule for IPsec")
		}
	}
	// Always add INPUT ACCEPT rule for the IPsec subnet (needed for local DNS like Technitium)
	if err := execCommand(fmt.Sprintf("iptables -w 5 -C INPUT -s %s -j ACCEPT", subnet)); err != nil {
		if err := execCommand(fmt.Sprintf("iptables -w 5 -I INPUT 1 -s %s -j ACCEPT", subnet)); err != nil {
			log.WithError(err).Warn("Failed to add INPUT rule for IPsec")
		}
	}

	// Clamp TCP MSS for the IPsec subnet to prevent PMTU blackholes over NAT-T / tunneled setups
	// Apply both explicit safe MSS floor and dynamic --clamp-mss-to-pmtu so lower-MTU relay tunnels never blackhole
	tcpmss := computeIPsecTCPMSS(c.getMTU())
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C PREROUTING -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I PREROUTING 1 -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C FORWARD -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I FORWARD 1 -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C POSTROUTING -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I POSTROUTING 1 -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	}
	if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -C POSTROUTING -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet)); err != nil {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -I POSTROUTING 1 -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))
	}

	if c.DropICMPUnreachable {
		// Preserve Path MTU Discovery (ICMP fragmentation-needed) before dropping port-unreachable
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -s %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -s %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -d %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -I FORWARD 1 -d %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C FORWARD -s %s -p icmp --icmp-type port-unreachable -j DROP", subnet)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -A FORWARD -s %s -p icmp --icmp-type port-unreachable -j DROP", subnet))
		}
		if err := execCommand(fmt.Sprintf("iptables -w 5 -C OUTPUT -d %s -p icmp --icmp-type port-unreachable -j DROP", subnet)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -A OUTPUT -d %s -p icmp --icmp-type port-unreachable -j DROP", subnet))
		}
	}

	if c.TProxyPort > 0 {
		tproxyAvailable := execCommand("iptables -w 5 -t mangle -m TPROXY -h") == nil ||
			execCommand("modprobe xt_TPROXY") == nil

		if !tproxyAvailable {
			log.WithField("tag", c.Tag).Warn("TPROXY module not available, falling back to MASQUERADE for IPsec NAT")
			c.TProxyPort = 0
		}
	}

	if c.TProxyPort > 0 {
		// TPROXY mode: route VPN traffic through Xray.
		// TPROXY preserves original destination for both TCP and UDP.
		// Note: REDIRECT can't recover original dest for UDP (SO_ORIGINAL_DST
		// doesn't work for connectionless protocols), so TPROXY is required.
		ensureTProxyIpRule()

		chainName := fmt.Sprintf("XRAY_IPSEC_%s", c.Tag)

		// Create chain in mangle table (ignore error if exists)
		if err := execCommand(fmt.Sprintf("iptables -w 5 -t mangle -N %s", chainName)); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -F %s", chainName))
		}

		// Skip traffic destined to VPN subnet(s) themselves
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -d %s -j RETURN", chainName, subnet))
		if tproxySubnet != "" && tproxySubnet != subnet {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -d %s -j RETURN", chainName, tproxySubnet))
		}

		// TPROXY capture rules for TCP and UDP
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p tcp -j TPROXY --on-port %d --tproxy-mark 1", chainName, c.TProxyPort))
		if !c.TProxyBypassUDP {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p udp -j TPROXY --on-port %d --tproxy-mark 1", chainName, c.TProxyPort))
		} else {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A %s -p udp -j RETURN", chainName))
		}

		// Apply to PREROUTING for packets from VPN subnet
		checkCmd := fmt.Sprintf("iptables -w 5 -t mangle -C PREROUTING -s %s -j %s", subnet, chainName)
		if err := execCommand(checkCmd); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -A PREROUTING -s %s -j %s", subnet, chainName))
		}

		// Also add MASQUERADE for the subnet so bypassed UDP or outbound traffic is NATed
		checkNatCmd := fmt.Sprintf("iptables -w 5 -t nat -C POSTROUTING -s %s -j MASQUERADE", subnet)
		if err := execCommand(checkNatCmd); err != nil {
			_ = execCommand(fmt.Sprintf("iptables -w 5 -t nat -A POSTROUTING -s %s -j MASQUERADE", subnet))
		}

		log.WithFields(log.Fields{"tag": c.Tag, "port": c.TProxyPort}).Info("IPsec TPROXY routing enabled")
	} else {
		// Standard masquerade (direct internet)
		checkCmd := fmt.Sprintf("iptables -w 5 -t nat -C POSTROUTING -s %s -j MASQUERADE", subnet)
		if err := execCommand(checkCmd); err != nil {
			addCmd := fmt.Sprintf("iptables -w 5 -t nat -A POSTROUTING -s %s -j MASQUERADE", subnet)
			if err := execCommand(addCmd); err != nil {
				return err
			}
		}
	}
	return nil
}

// teardownNAT removes NAT/TPROXY rules for the VPN subnet
func (c *IPsecCore) teardownNAT() {
	subnet := c.getSubnet()
	tcpmss := computeIPsecTCPMSS(c.getMTU())

	_ = execCommand(fmt.Sprintf("iptables -w 5 -D INPUT -s %s -j ACCEPT", subnet))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -s %s -j ACCEPT", subnet))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -d %s -j ACCEPT", subnet))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D PREROUTING -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -s %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D FORWARD -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D POSTROUTING -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", subnet, tcpmss))
	_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D POSTROUTING -d %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", subnet))

	if c.DropICMPUnreachable {
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -s %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -d %s -p icmp --icmp-type fragmentation-needed -j ACCEPT", subnet))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D FORWARD -s %s -p icmp --icmp-type port-unreachable -j DROP", subnet))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -D OUTPUT -d %s -p icmp --icmp-type port-unreachable -j DROP", subnet))
	}

	_ = execCommand(fmt.Sprintf("iptables -w 5 -t nat -D POSTROUTING -s %s -j MASQUERADE", subnet))

	if c.TProxyPort > 0 {
		chainName := fmt.Sprintf("XRAY_IPSEC_%s", c.Tag)
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -D PREROUTING -s %s -j %s", subnet, chainName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -F %s", chainName))
		_ = execCommand(fmt.Sprintf("iptables -w 5 -t mangle -X %s", chainName))
	}
}

const (
	ipsecOnlineActiveWindow    = 90 * time.Second
	ipsecOnlineActivityWindow  = 10 * time.Second
	ipsecOnlineMinPayloadBytes = 8192
)

type sasStats struct {
	InBytes      int64
	OutBytes     int64
	WindowStart  time.Time
	WindowBytes  int64
	LastDataTime time.Time
	VirtualIP    string
}

type ipsecStatsCollector struct {
	core     *IPsecCore
	stopChan chan struct{}
	wg       sync.WaitGroup
}

type parsedSA struct {
	SAKey      string
	SAId       string
	Username   string
	RemoteIP   string
	RemotePort int
	VirtualIP  string
	InBytes    int64
	OutBytes   int64
}

var (
	reSAHeader  = regexp.MustCompile(`^([A-Za-z0-9_.:-]+):\s+#(\d+),`)
	reRemote    = regexp.MustCompile(`remote\s+'([^']+)'\s+@\s+([0-9a-fA-F:.]+)(?:\[(\d+)\])?`)
	reVirtualIP = regexp.MustCompile(`\[(\d{1,3}(?:\.\d{1,3}){3})\]\s*$`)
	reEAPUser   = regexp.MustCompile(`EAP:\s+'([^']+)'`)
	reInLine    = regexp.MustCompile(`^\s*in\s+[0-9a-fA-F]+,\s*(\d+)\s+bytes`)
	reOutLine   = regexp.MustCompile(`^\s*out\s+[0-9a-fA-F]+,\s*(\d+)\s+bytes`)
	reInBytes   = regexp.MustCompile(`bytes_i(?:n)?=(\d+)`)
	reOutBytes  = regexp.MustCompile(`bytes_o(?:ut)?=(\d+)`)
	reBytesAlt  = regexp.MustCompile(`(\d+)\s+bytes_i.*?(\d+)\s+bytes_o`)
)

func (c *IPsecCore) effectiveLimiterTag() string {
	if c.LimiterTag != "" {
		return c.LimiterTag
	}
	return c.Tag
}

func (c *IPsecCore) parseSasOutput() []parsedSA {
	if c.Mode == "l2tp" {
		return c.parseL2TPOnlineUsers()
	}

	output, err := exec.Command("swanctl", "--list-sas").CombinedOutput()
	if err != nil {
		return nil
	}
	all := parseSwanctlSasText(string(output))
	if c.Tag == "" {
		return all
	}
	filtered := make([]parsedSA, 0, len(all))
	prefix := c.Tag + ":"
	for _, sa := range all {
		if strings.HasPrefix(sa.SAKey, prefix) {
			filtered = append(filtered, sa)
		}
	}
	return filtered
}

func parseSwanctlSasText(output string) []parsedSA {
	var result []parsedSA
	var current *parsedSA
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if m := reSAHeader.FindStringSubmatch(line); len(m) == 3 {
			if current != nil {
				result = append(result, *current)
			}
			current = &parsedSA{
				SAKey: m[1] + ":#" + m[2],
				SAId:  m[2],
			}
			continue
		}
		if m := reRemote.FindStringSubmatch(line); len(m) >= 3 {
			if current == nil {
				current = &parsedSA{SAKey: m[1] + "@" + m[2]}
			}
			current.Username = m[1]
			current.RemoteIP = m[2]
			if len(m) >= 4 && m[3] != "" {
				current.RemotePort, _ = strconv.Atoi(m[3])
			}
			if em := reEAPUser.FindStringSubmatch(line); len(em) == 2 {
				current.Username = em[1]
			}
			if vm := reVirtualIP.FindStringSubmatch(strings.TrimSpace(line)); len(vm) == 2 {
				current.VirtualIP = vm[1]
			}
			if current.SAKey == "" {
				current.SAKey = current.Username + "@" + current.RemoteIP
			}
			continue
		}
		if current == nil {
			continue
		}
		if m := reInLine.FindStringSubmatch(line); len(m) == 2 {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			current.InBytes += v
			continue
		}
		if m := reOutLine.FindStringSubmatch(line); len(m) == 2 {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			current.OutBytes += v
			continue
		}
		if m := reInBytes.FindStringSubmatch(line); len(m) == 2 {
			current.InBytes, _ = strconv.ParseInt(m[1], 10, 64)
		}
		if m := reOutBytes.FindStringSubmatch(line); len(m) == 2 {
			current.OutBytes, _ = strconv.ParseInt(m[1], 10, 64)
		}
		if m := reBytesAlt.FindStringSubmatch(line); len(m) == 3 {
			current.InBytes, _ = strconv.ParseInt(m[1], 10, 64)
			current.OutBytes, _ = strconv.ParseInt(m[2], 10, 64)
		}
	}
	if current != nil {
		result = append(result, *current)
	}
	return result
}

func (c *IPsecCore) collectStats() {
	sas := c.parseSasOutput()
	excess := c.processSasStats(sas)
	for _, sa := range excess {
		if sa.SAId == "" {
			continue
		}
		if c.Mode == "l2tp" {
			_ = exec.Command("ip", "link", "set", sa.SAId, "down").Run()
		} else {
			_ = exec.Command("swanctl", "--terminate", "--ike-id", sa.SAId).Run()
		}
		log.WithFields(log.Fields{
			"tag":      c.Tag,
			"username": sa.Username,
			"sa_id":    sa.SAId,
		}).Info("IPsec: terminated excess session above DeviceLimit")
	}
}

func findExcessDeviceSAs(sas []parsedSA, deviceLimits map[string]int) []parsedSA {
	return findExcessDeviceSAsWithGlobal(sas, deviceLimits, nil, nil, nil, nil)
}

func findExcessDeviceSAsWithGlobal(
	sas []parsedSA,
	deviceLimits map[string]int,
	usernameToUID map[string]int,
	aliveList map[int]int,
	prevLocalCounts map[int]int,
	existedSAKeys map[string]bool,
) []parsedSA {
	if len(deviceLimits) == 0 || len(sas) == 0 {
		return nil
	}
	byUser := make(map[string][]parsedSA)
	for _, sa := range sas {
		if limit := deviceLimits[sa.Username]; limit > 0 {
			byUser[sa.Username] = append(byUser[sa.Username], sa)
		}
	}
	var excess []parsedSA
	for uname, list := range byUser {
		limit := deviceLimits[uname]
		sort.Slice(list, func(i, j int) bool {
			ni, errI := strconv.Atoi(strings.TrimPrefix(list[i].SAId, "ppp"))
			nj, errJ := strconv.Atoi(strings.TrimPrefix(list[j].SAId, "ppp"))
			if errI == nil && errJ == nil && ni != nj {
				return ni < nj
			}
			return list[i].SAKey < list[j].SAKey
		})

		allowedLocal := limit
		if usernameToUID != nil && aliveList != nil {
			if uid, ok := usernameToUID[uname]; ok {
				globalAlive := aliveList[uid]
				prevLocal := 0
				if prevLocalCounts != nil {
					prevLocal = prevLocalCounts[uid]
				}
				otherServers := globalAlive - prevLocal
				if otherServers < 0 {
					otherServers = 0
				}
				if otherServers > 0 {
					allowedLocal = limit - otherServers
					if allowedLocal < 0 {
						allowedLocal = 0
					}
				}
			}
		}

		// Protect existing sessions from false global-alive kicks when a single session
		// just transitioned; only drop excess newest/brand-new SAs when otherServers > 0,
		// or oldest SAs when local sessions alone exceed limit.
		if len(list) > limit {
			localExcess := len(list) - limit
			excess = append(excess, list[:localExcess]...)
			list = list[localExcess:]
		}
		if len(list) > allowedLocal && existedSAKeys != nil {
			over := len(list) - allowedLocal
			for i := len(list) - 1; i >= 0 && over > 0; i-- {
				if !existedSAKeys[list[i].SAKey] {
					excess = append(excess, list[i])
					over--
				}
			}
			if over > 0 && usernameToUID != nil && aliveList != nil {
				if uid := usernameToUID[uname]; aliveList[uid] > limit {
					for i := 0; i < len(list) && over > 0; i++ {
						if existedSAKeys[list[i].SAKey] {
							excess = append(excess, list[i])
							over--
						}
					}
				}
			}
		}
	}
	return excess
}

func (c *IPsecCore) processSasStats(sas []parsedSA) []parsedSA {
	c.mu.RLock()
	usernameToUID := make(map[string]int, len(c.usersByName))
	usernameToUUID := make(map[string]string, len(c.usersByName))
	deviceLimits := make(map[string]int, len(c.usersByName))
	for uname, u := range c.usersByName {
		if u != nil {
			usernameToUID[uname] = u.UID
			usernameToUUID[uname] = u.UUID
			if u.DeviceLimit > 0 {
				deviceLimits[uname] = u.DeviceLimit
			}
		}
	}
	if len(usernameToUID) == 0 && len(c.users) > 0 {
		for _, user := range c.users {
			usernameToUID[user.Username] = user.UID
			usernameToUUID[user.Username] = user.UUID
			if user.DeviceLimit > 0 {
				deviceLimits[user.Username] = user.DeviceLimit
			}
		}
	}
	aliveCopy := make(map[int]int, len(c.aliveList))
	for k, v := range c.aliveList {
		aliveCopy[k] = v
	}
	c.mu.RUnlock()

	limiterTag := c.effectiveLimiterTag()
	now := time.Now()
	c.trafficMu.Lock()

	existedKeys := make(map[string]bool, len(c.lastSasStats))
	for k := range c.lastSasStats {
		existedKeys[k] = true
	}
	prevLocalCounts := make(map[int]int, len(c.lastOnlineCounts))
	for k, v := range c.lastOnlineCounts {
		prevLocalCounts[k] = v
	}

	present := make(map[string]bool, len(sas))
	onlineSeen := make(map[string]bool)
	onlineList := make([]panel.OnlineUser, 0, len(sas))
	newLocalCounts := make(map[int]int)
	capRejected := make([]parsedSA, 0)

	for _, sa := range sas {
		statKey := sa.SAKey
		if statKey == "" {
			statKey = sa.Username + "@" + sa.RemoteIP
		}
		present[statKey] = true
		uid, ok := usernameToUID[sa.Username]
		if !ok {
			continue
		}
		uuid := usernameToUUID[sa.Username]
		if uuid == "" {
			uuid = sa.Username
		}

		realIP := routing.ResolveRelayClientIP(sa.RemoteIP, sa.RemotePort)
		if sa.VirtualIP != "" {
			RegisterTunnelUser(sa.VirtualIP, uid, uuid, limiterTag)
			if realIP != "" && realIP != "127.0.0.1" && realIP != "::1" {
				UpdateTunnelUserEndpoint(sa.VirtualIP, realIP)
			}
		}

		// Enforce the pool capacity cap for new SAs and keep active sessions counted in the
		// shared capacity group (IPsec has no per-flow CheckLimit hook).
		if c.limiterRef != nil {
			checkIP := realIP
			if checkIP == "" || checkIP == "127.0.0.1" || checkIP == "::1" {
				if sa.VirtualIP != "" {
					checkIP = sa.VirtualIP
				} else {
					checkIP = sa.RemoteIP
				}
			}
			if checkIP != "" {
				if !existedKeys[statKey] {
					if _, reject := c.limiterRef.CheckLimit(format.UserTag(limiterTag, uuid), checkIP, true); reject {
						capRejected = append(capRejected, sa)
					}
				} else {
					c.limiterRef.RefreshPoolSlot(checkIP)
				}
			}
		}

		last, exists := c.lastSasStats[statKey]
		if !exists {
			last = &sasStats{WindowStart: now}
			c.lastSasStats[statKey] = last
		}
		if sa.VirtualIP != "" {
			last.VirtualIP = sa.VirtualIP
		}
		var dlDelta, ulDelta int64
		if sa.OutBytes >= last.OutBytes {
			dlDelta = sa.OutBytes - last.OutBytes
		} else {
			dlDelta = sa.OutBytes
		}
		if sa.InBytes >= last.InBytes {
			ulDelta = sa.InBytes - last.InBytes
		} else {
			ulDelta = sa.InBytes
		}
		last.InBytes = sa.InBytes
		last.OutBytes = sa.OutBytes

		totalDelta := dlDelta + ulDelta
		if totalDelta > 0 {
			if now.Sub(last.WindowStart) > ipsecOnlineActivityWindow {
				last.WindowStart = now
				last.WindowBytes = 0
			}
			last.WindowBytes += totalDelta
			if last.WindowBytes > ipsecOnlineMinPayloadBytes {
				last.LastDataTime = now
			}

			if c.traffic[uid] == nil {
				c.traffic[uid] = &UserTraffic{}
			}
			c.traffic[uid].Download += dlDelta
			c.traffic[uid].Upload += ulDelta
		}

		if !last.LastDataTime.IsZero() && now.Sub(last.LastDataTime) <= ipsecOnlineActiveWindow {
			onlineIP := realIP
			if (onlineIP == "" || onlineIP == "127.0.0.1" || onlineIP == "::1") && sa.VirtualIP != "" {
				onlineIP = sa.VirtualIP
			}
			if onlineIP == "" {
				onlineIP = sa.RemoteIP
			}
			dedupKey := strconv.Itoa(uid) + ":" + onlineIP
			if !onlineSeen[dedupKey] {
				onlineSeen[dedupKey] = true
				newLocalCounts[uid]++
				onlineList = append(onlineList, panel.OnlineUser{
					UID: uid,
					IP:  onlineIP,
				})
			}
		}
	}

	c.cachedOnline = onlineList
	c.lastOnlineCounts = newLocalCounts

	// Clean up stale stats & tunnel IP registrations for disconnected SAs
	for sk, st := range c.lastSasStats {
		if !present[sk] {
			if st != nil && st.VirtualIP != "" {
				UnregisterTunnelUserIfTag(st.VirtualIP, limiterTag)
			}
			delete(c.lastSasStats, sk)
		}
	}
	c.trafficMu.Unlock()

	excess := findExcessDeviceSAsWithGlobal(sas, deviceLimits, usernameToUID, aliveCopy, prevLocalCounts, existedKeys)
	if len(capRejected) > 0 {
		excess = append(excess, capRejected...)
	}
	return excess
}

// parseL2TPOnlineUsers reads the PPP user-to-interface map and collects
// traffic from /sys/class/net/pppX/statistics.
func (c *IPsecCore) parseL2TPOnlineUsers() []parsedSA {
	mapFile := fmt.Sprintf("/tmp/archnet-ppp-%s.map", c.Tag)
	data, err := os.ReadFile(mapFile)
	if err != nil {
		return nil
	}

	// Best-effort resolve L2TP client external IP from strongSwan transport SAs on this tag
	var transportSAS []parsedSA
	if out, sErr := exec.Command("swanctl", "--list-sas").CombinedOutput(); sErr == nil {
		prefix := c.Tag + ":"
		for _, sa := range parseSwanctlSasText(string(out)) {
			if strings.HasPrefix(sa.SAKey, prefix) {
				transportSAS = append(transportSAS, sa)
			}
		}
	}

	var result []parsedSA
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for idx, line := range lines {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		username := parts[0]
		iface := parts[1]
		virtualIP := ""
		if len(parts) >= 3 {
			virtualIP = parts[2]
		}
		// Skip stale interface entries that no longer exist in sysfs
		if _, statErr := os.Stat(fmt.Sprintf("/sys/class/net/%s", iface)); statErr != nil {
			continue
		}

		// Read rx/tx bytes from sysfs
		rxBytes := readSysfsInt64(fmt.Sprintf("/sys/class/net/%s/statistics/rx_bytes", iface))
		txBytes := readSysfsInt64(fmt.Sprintf("/sys/class/net/%s/statistics/tx_bytes", iface))

		remoteIP := virtualIP
		remotePort := 0
		if len(transportSAS) > 0 {
			saIdx := idx
			if saIdx >= len(transportSAS) {
				saIdx = len(transportSAS) - 1
			}
			if transportSAS[saIdx].RemoteIP != "" {
				remoteIP = transportSAS[saIdx].RemoteIP
				remotePort = transportSAS[saIdx].RemotePort
			}
		}

		result = append(result, parsedSA{
			SAKey:      c.Tag + ":" + iface,
			SAId:       iface,
			Username:   username,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			VirtualIP:  virtualIP,
			InBytes:    rxBytes, // rx on server = upload from user
			OutBytes:   txBytes, // tx on server = download for user
		})
	}
	return result
}

// readSysfsInt64 reads an integer from a sysfs file.
func readSysfsInt64(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return v
}

func (t *ipsecStatsCollector) start() {
	t.wg.Add(1)
	go t.run()
}

func (t *ipsecStatsCollector) run() {
	defer t.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stopChan:
			return
		case <-ticker.C:
			t.core.collectStats()
		}
	}
}

func (t *ipsecStatsCollector) stop() {
	close(t.stopChan)
	t.wg.Wait()
}
