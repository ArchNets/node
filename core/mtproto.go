package core

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/format"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
)

const (
	mtprotoKickCooldown  = 30 * time.Second
	mtprotoPollInterval  = 10 * time.Second
	mtprotoAPITimeout    = 5 * time.Second
	mtprotoStartupWait   = 15 * time.Second
	mtprotoPlaceholderNm = "placeholder"
)

// MTProtoConfig holds configuration for one MTProto (Telegram proxy) sidecar.
type MTProtoConfig struct {
	Tag           string // limiter tag, e.g. mtproto-28-443
	Port          int
	ListenIP      string
	FakeTLSDomain string // FakeTLS fronting hostname (SNI)
	AdTag         string // @MTProxybot sponsored-channel ad tag (32 hex)
	PublicIP      string // Public IP advertised to Telegram middle proxies (optional)
	RegisterKey   string // Stable 32-hex key registered with @MTProxybot
	WorkDir       string
	APIHost       string
	APIPort       int
	Concurrency   int
	LimiterTag    string
}

type mtprotoUser struct {
	UID         int
	UUID        string
	Name        string // secret label in mtg-multi config/stats, "u<uid>"
	Key         string // bare 16-byte key, 32 hex chars
	Secret      string // assembled ee<key><hex(host)>
	DeviceLimit int
}

type mtprotoStatPoint struct {
	bytesIn  int64
	bytesOut int64
}

type mtprotoCoreUserStats struct {
	Connections int64    `json:"connections"`
	BytesIn     int64    `json:"bytes_in"`
	BytesOut    int64    `json:"bytes_out"`
	ActiveIPs   []string `json:"active_ips"`
}

type mtprotoCoreStatsResponse struct {
	Users map[string]mtprotoCoreUserStats `json:"users"`
}

// MTProtoCore manages a mtg-multi process (multi-user Telegram MTProto proxy
// with FakeTLS, per-user secrets, traffic stats and the sponsored-channel ad tag).
type MTProtoCore struct {
	MTProtoConfig

	mu          sync.RWMutex
	users       map[int]*mtprotoUser
	usersByName map[string]*mtprotoUser
	aliveList   map[int]int
	limiterRef  *limiter.Limiter

	placeholderSecret string

	trafficMu     sync.Mutex
	traffic       map[int]*UserTraffic
	lastStats     map[string]*mtprotoStatPoint
	cachedOnline  []panel.OnlineUser
	lastActiveIPs map[int]map[string]bool
	lastDevices   map[int]map[string]bool
	kickUntil     map[int]time.Time

	procMu     sync.Mutex
	cmd        *exec.Cmd
	procDone   chan struct{}
	configPath string
	apiBase    string
	httpClient *http.Client
	stopping   atomic.Bool

	collector *mtprotoStatsCollector
}

// NewMTProtoCore creates a new MTProto core manager.
func NewMTProtoCore(cfg MTProtoConfig) *MTProtoCore {
	if cfg.ListenIP == "" {
		cfg.ListenIP = "0.0.0.0"
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = filepath.Join("/etc/archnet/mtproto", cfg.Tag)
	}
	if cfg.APIHost == "" {
		cfg.APIHost = "127.0.0.1"
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8192
	}
	if cfg.LimiterTag == "" {
		cfg.LimiterTag = cfg.Tag
	}
	if cfg.APIPort <= 0 {
		if port, err := allocMTProtoAPIPort(); err == nil {
			cfg.APIPort = port
		}
	}

	return &MTProtoCore{
		MTProtoConfig:     cfg,
		users:             make(map[int]*mtprotoUser),
		usersByName:       make(map[string]*mtprotoUser),
		aliveList:         make(map[int]int),
		placeholderSecret: mtprotoBuildSecret(mtprotoRandomHex(16), cfg.FakeTLSDomain),
		traffic:           make(map[int]*UserTraffic),
		lastStats:         make(map[string]*mtprotoStatPoint),
		lastActiveIPs:     make(map[int]map[string]bool),
		lastDevices:       make(map[int]map[string]bool),
		kickUntil:         make(map[int]time.Time),
		configPath:        filepath.Join(cfg.WorkDir, "config.toml"),
		apiBase:           "http://" + net.JoinHostPort(cfg.APIHost, strconv.Itoa(cfg.APIPort)),
		httpClient:        &http.Client{Timeout: mtprotoAPITimeout},
	}
}

func allocMTProtoAPIPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		return addr.Port, nil
	}
	return 0, fmt.Errorf("failed to allocate local port")
}

// SetLimiter attaches the entry-pool/limiter used for admission caps.
func (c *MTProtoCore) SetLimiter(l *limiter.Limiter) {
	if c == nil {
		return
	}
	c.limiterRef = l
}

// SetAliveList updates the global per-UID active device counts fetched from the panel.
func (c *MTProtoCore) SetAliveList(alive map[int]int) {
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

func (c *MTProtoCore) effectiveLimiterTag() string {
	if c.LimiterTag != "" {
		return c.LimiterTag
	}
	return c.Tag
}

// Start writes the config, launches mtg-multi and waits for its API.
func (c *MTProtoCore) Start() error {
	if _, err := exec.LookPath("mtg-multi"); err != nil {
		return fmt.Errorf("mtg-multi not found in PATH (install MHSanaei/mtg-multi on the node): %w", err)
	}
	if c.APIPort <= 0 {
		return fmt.Errorf("mtproto API port is not allocated")
	}
	if c.Port <= 0 {
		return fmt.Errorf("mtproto port is not configured")
	}
	if strings.TrimSpace(c.FakeTLSDomain) == "" {
		return fmt.Errorf("mtproto_fake_tls_domain is required")
	}
	if err := os.MkdirAll(c.WorkDir, 0755); err != nil {
		return fmt.Errorf("create mtproto workdir: %w", err)
	}
	c.stopping.Store(false)
	if err := c.writeConfig(); err != nil {
		return fmt.Errorf("write mtproto config: %w", err)
	}

	c.procMu.Lock()
	err := c.startProcessLocked()
	c.procMu.Unlock()
	if err != nil {
		return err
	}
	if err := c.waitAPIReady(mtprotoStartupWait); err != nil {
		c.stopProcess()
		return err
	}

	c.collector = &mtprotoStatsCollector{core: c, stopChan: make(chan struct{})}
	c.collector.start()

	c.mu.RLock()
	userCount := len(c.users)
	c.mu.RUnlock()
	log.WithFields(log.Fields{
		"tag":   c.Tag,
		"port":  c.Port,
		"users": userCount,
	}).Info("MTProto core started")
	return nil
}

// Stop stops the stats collector and terminates mtg-multi.
func (c *MTProtoCore) Stop() {
	c.stopping.Store(true)
	if c.collector != nil {
		c.collector.stop()
	}
	c.stopProcess()
	log.WithField("tag", c.Tag).Info("MTProto core stopped")
}

func (c *MTProtoCore) startProcessLocked() error {
	cmd := exec.Command("mtg-multi", "run", c.configPath)
	cmd.Stdout = mtprotoLogWriter{tag: c.Tag}
	cmd.Stderr = mtprotoLogWriter{tag: c.Tag}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start mtg-multi: %w", err)
	}
	done := make(chan struct{})
	c.cmd = cmd
	c.procDone = done
	go func() {
		err := cmd.Wait()
		close(done)
		c.procMu.Lock()
		if c.cmd == cmd {
			c.cmd = nil
			c.procDone = nil
		}
		c.procMu.Unlock()
		if !c.stopping.Load() {
			log.WithFields(log.Fields{"tag": c.Tag, "err": err}).Warn("mtg-multi exited")
		}
	}()
	return nil
}

func (c *MTProtoCore) stopProcess() {
	c.procMu.Lock()
	cmd := c.cmd
	done := c.procDone
	c.cmd = nil
	c.procDone = nil
	c.procMu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		if done != nil {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	}
}

func (c *MTProtoCore) restartProcess() {
	if c.stopping.Load() {
		return
	}
	c.stopProcess()
	c.procMu.Lock()
	err := c.startProcessLocked()
	c.procMu.Unlock()
	if err != nil {
		log.WithError(err).Error("MTProto: failed to restart mtg-multi")
		return
	}
	if err := c.waitAPIReady(mtprotoStartupWait); err != nil {
		log.WithError(err).Warn("MTProto: API not ready after restart")
		return
	}
	c.reapplyKicks()
}

func (c *MTProtoCore) ensureRunning() bool {
	if c.stopping.Load() {
		return false
	}
	c.procMu.Lock()
	running := c.cmd != nil
	c.procMu.Unlock()
	if running {
		return true
	}
	if err := c.writeConfig(); err != nil {
		log.WithError(err).Warn("MTProto: write config failed")
		return false
	}
	c.procMu.Lock()
	if c.cmd != nil {
		c.procMu.Unlock()
		return true
	}
	err := c.startProcessLocked()
	c.procMu.Unlock()
	if err != nil {
		log.WithError(err).Warn("MTProto: failed to start mtg-multi")
		return false
	}
	if err := c.waitAPIReady(mtprotoStartupWait); err != nil {
		log.WithError(err).Warn("MTProto: API not ready")
		return false
	}
	c.reapplyKicks()
	return true
}

func (c *MTProtoCore) waitAPIReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if c.stopping.Load() {
			return fmt.Errorf("mtproto core is stopping")
		}
		if _, err := c.fetchStats(); err == nil {
			return nil
		}
		c.procMu.Lock()
		gone := c.cmd == nil
		c.procMu.Unlock()
		if gone {
			return fmt.Errorf("mtg-multi exited before its API became ready")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for mtg-multi API at %s", c.apiBase)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// writeConfig renders and atomically writes the mtg-multi config.toml.
func (c *MTProtoCore) writeConfig() error {
	if err := os.MkdirAll(c.WorkDir, 0755); err != nil {
		return err
	}

	c.mu.RLock()
	users := make([]*mtprotoUser, 0, len(c.users))
	for _, u := range c.users {
		if u != nil && u.Secret != "" {
			users = append(users, u)
		}
	}
	c.mu.RUnlock()
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })

	listenIP := strings.TrimSpace(c.ListenIP)
	if net.ParseIP(listenIP) == nil {
		listenIP = "0.0.0.0"
	}

	var sb strings.Builder
	sb.WriteString("# Managed by ArchNet MTProtoCore; regenerated on every user sync.\n")
	sb.WriteString("debug = false\n")
	sb.WriteString(fmt.Sprintf("bind-to = %q\n", net.JoinHostPort(listenIP, strconv.Itoa(c.Port))))
	sb.WriteString(fmt.Sprintf("api-bind-to = %q\n", net.JoinHostPort(c.APIHost, strconv.Itoa(c.APIPort))))
	sb.WriteString(fmt.Sprintf("concurrency = %d\n", c.Concurrency))
	sb.WriteString("prefer-ip = \"prefer-ipv4\"\n")
	sb.WriteString("auto-update = false\n")
	sb.WriteString("tolerate-time-skewness = \"5s\"\n")

	if tag := strings.ToLower(strings.TrimSpace(c.AdTag)); len(tag) == 32 && isHexString(tag) {
		sb.WriteString(fmt.Sprintf("ad-tag = %q\n", tag))
	}
	if publicIP := strings.TrimSpace(c.PublicIP); publicIP != "" {
		if ip := net.ParseIP(publicIP); ip != nil {
			if ip.To4() != nil {
				sb.WriteString(fmt.Sprintf("public-ipv4 = %q\n", ip.String()))
			} else {
				sb.WriteString(fmt.Sprintf("public-ipv6 = %q\n", ip.String()))
			}
		}
	}

	sb.WriteString("\n[domain-fronting]\n")
	sb.WriteString("require-sni-match = true\n")

	sb.WriteString("\n[secrets]\n")
	hasSecret := false
	if regSecret := mtprotoBuildSecret(c.RegisterKey, c.FakeTLSDomain); regSecret != "" {
		sb.WriteString(fmt.Sprintf("%q = %q\n", "__register__", regSecret))
		hasSecret = true
	}
	for _, u := range users {
		sb.WriteString(fmt.Sprintf("%q = %q\n", u.Name, u.Secret))
		hasSecret = true
	}
	if !hasSecret {
		sb.WriteString(fmt.Sprintf("%q = %q\n", mtprotoPlaceholderNm, c.placeholderSecret))
	}

	return writeFileAtomic(c.configPath, []byte(sb.String()), 0600)
}

// SyncUsers applies user additions/removals and reloads mtg-multi.
func (c *MTProtoCore) SyncUsers(added, deleted []panel.UserInfo) {
	if len(added) == 0 && len(deleted) == 0 {
		return
	}

	type vpnIdentity struct {
		MTProto *struct {
			Key string `json:"key"`
		} `json:"mtproto,omitempty"`
	}

	forgottenNames := make([]string, 0, len(deleted))
	c.mu.Lock()
	for _, user := range deleted {
		if existing, ok := c.users[user.Id]; ok && existing != nil {
			delete(c.usersByName, existing.Name)
			forgottenNames = append(forgottenNames, existing.Name)
		}
		delete(c.users, user.Id)
	}
	for _, user := range added {
		key := ""
		if strings.TrimSpace(user.ServiceId) != "" {
			var identity vpnIdentity
			if err := json.Unmarshal([]byte(user.ServiceId), &identity); err == nil && identity.MTProto != nil {
				key = strings.ToLower(strings.TrimSpace(identity.MTProto.Key))
			}
		}
		secret := ""
		if key != "" {
			secret = mtprotoBuildSecret(key, c.FakeTLSDomain)
		}
		if secret == "" {
			if existing, ok := c.users[user.Id]; ok && existing != nil {
				existing.DeviceLimit = user.DeviceLimit
				continue
			}
			log.WithFields(log.Fields{"tag": c.Tag, "uid": user.Id}).
				Warn("MTProto: user has no mtproto key; skipping")
			continue
		}

		name := "u" + strconv.Itoa(user.Id)
		if existing, ok := c.users[user.Id]; ok && existing != nil && existing.Name != name {
			delete(c.usersByName, existing.Name)
		}
		u := &mtprotoUser{
			UID:         user.Id,
			UUID:        user.Uuid,
			Name:        name,
			Key:         key,
			Secret:      secret,
			DeviceLimit: user.DeviceLimit,
		}
		c.users[user.Id] = u
		c.usersByName[name] = u
	}
	c.mu.Unlock()

	c.trafficMu.Lock()
	for _, name := range forgottenNames {
		delete(c.lastStats, name)
	}
	for _, user := range deleted {
		delete(c.lastActiveIPs, user.Id)
		delete(c.lastDevices, user.Id)
		delete(c.kickUntil, user.Id)
	}
	c.trafficMu.Unlock()

	c.applyConfig()
}

// UpdateUserLimits updates in-memory DeviceLimit metadata without rewriting secrets.
func (c *MTProtoCore) UpdateUserLimits(users []panel.UserInfo) {
	if len(users) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range users {
		if existing, ok := c.users[u.Id]; ok && existing != nil {
			existing.DeviceLimit = u.DeviceLimit
		}
	}
}

// AddUsers adds users from the panel payload.
func (c *MTProtoCore) AddUsers(users []panel.UserInfo) {
	c.SyncUsers(users, nil)
}

// DelUsers removes users from the proxy.
func (c *MTProtoCore) DelUsers(users []panel.UserInfo) {
	c.SyncUsers(nil, users)
}

func (c *MTProtoCore) applyConfig() {
	if err := c.writeConfig(); err != nil {
		log.WithError(err).Error("MTProto: write config failed")
		return
	}
	if err := c.reload(); err != nil {
		log.WithError(err).Warn("MTProto: reload failed, restarting mtg-multi")
		c.restartProcess()
		return
	}
	c.reapplyKicks()
}

func (c *MTProtoCore) reload() error {
	if !c.ensureRunning() {
		return fmt.Errorf("mtg-multi process is not running")
	}
	req, err := http.NewRequest(http.MethodPost, c.apiBase+"/reload", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("reload status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *MTProtoCore) reapplyKicks() {
	now := time.Now()
	c.trafficMu.Lock()
	active := make(map[int]bool)
	for uid, until := range c.kickUntil {
		if now.Before(until) {
			active[uid] = true
		}
	}
	c.trafficMu.Unlock()
	if len(active) == 0 {
		return
	}

	c.mu.RLock()
	targets := make([]*mtprotoUser, 0, len(active))
	for uid := range active {
		if u, ok := c.users[uid]; ok && u != nil {
			targets = append(targets, u)
		}
	}
	c.mu.RUnlock()
	for _, u := range targets {
		_ = c.setSecretDisabled(u.Name, u.Secret, true)
	}
}

func (c *MTProtoCore) setSecretDisabled(name, secret string, disabled bool) error {
	payload, err := json.Marshal(map[string]interface{}{
		"name":     name,
		"secret":   secret,
		"disabled": disabled,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.apiBase+"/secrets", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("secret update status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *MTProtoCore) fetchStats() (*mtprotoCoreStatsResponse, error) {
	resp, err := c.httpClient.Get(c.apiBase + "/stats")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, fmt.Errorf("stats status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out mtprotoCoreStatsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTrafficAndReset returns accumulated per-user traffic and resets counters.
func (c *MTProtoCore) GetTrafficAndReset() map[int]*UserTraffic {
	c.trafficMu.Lock()
	defer c.trafficMu.Unlock()
	result := c.traffic
	c.traffic = make(map[int]*UserTraffic)
	return result
}

// GetOnlineUsers returns the online users from the latest stats poll.
func (c *MTProtoCore) GetOnlineUsers() []panel.OnlineUser {
	c.trafficMu.Lock()
	if c.cachedOnline != nil {
		out := make([]panel.OnlineUser, len(c.cachedOnline))
		copy(out, c.cachedOnline)
		c.trafficMu.Unlock()
		return out
	}
	c.trafficMu.Unlock()

	c.pollStats()

	c.trafficMu.Lock()
	defer c.trafficMu.Unlock()
	out := make([]panel.OnlineUser, len(c.cachedOnline))
	copy(out, c.cachedOnline)
	return out
}

func (c *MTProtoCore) pollStats() {
	if !c.ensureRunning() {
		return
	}
	stats, err := c.fetchStats()
	if err != nil {
		log.WithFields(log.Fields{"tag": c.Tag, "err": err}).Debug("MTProto: stats fetch failed")
		return
	}

	type userSnap struct {
		uid         int
		uuid        string
		name        string
		secret      string
		deviceLimit int
	}
	c.mu.RLock()
	users := make([]userSnap, 0, len(c.users))
	for _, u := range c.users {
		if u != nil && u.Secret != "" {
			users = append(users, userSnap{
				uid:         u.UID,
				uuid:        u.UUID,
				name:        u.Name,
				secret:      u.Secret,
				deviceLimit: u.DeviceLimit,
			})
		}
	}
	alive := make(map[int]int, len(c.aliveList))
	for k, v := range c.aliveList {
		alive[k] = v
	}
	c.mu.RUnlock()

	limiterRef := c.limiterRef
	limiterTag := c.effectiveLimiterTag()
	now := time.Now()
	kickReasons := make(map[int]string)
	online := make([]panel.OnlineUser, 0)

	c.trafficMu.Lock()
	for _, u := range users {
		st, ok := stats.Users[u.name]

		last := c.lastStats[u.name]
		if last == nil {
			last = &mtprotoStatPoint{}
			c.lastStats[u.name] = last
		}
		if ok {
			var upload, download int64
			if st.BytesIn >= last.bytesIn {
				upload = st.BytesIn - last.bytesIn
			} else {
				upload = st.BytesIn
			}
			if st.BytesOut >= last.bytesOut {
				download = st.BytesOut - last.bytesOut
			} else {
				download = st.BytesOut
			}
			last.bytesIn = st.BytesIn
			last.bytesOut = st.BytesOut
			if upload > 0 || download > 0 {
				if c.traffic[u.uid] == nil {
					c.traffic[u.uid] = &UserTraffic{}
				}
				c.traffic[u.uid].Upload += upload
				c.traffic[u.uid].Download += download
			}
		}

		var activeIPs []string
		if ok {
			activeIPs = st.ActiveIPs
		}

		prevIPs := c.lastActiveIPs[u.uid]
		curIPs := make(map[string]bool, len(activeIPs))
		for _, ip := range activeIPs {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			curIPs[ip] = true
			online = append(online, panel.OnlineUser{UID: u.uid, IP: ip})
			if limiterRef != nil {
				if prevIPs == nil || !prevIPs[ip] {
					if _, reject := limiterRef.CheckLimit(format.UserTag(limiterTag, u.uuid), ip, false); reject {
						kickReasons[u.uid] = "entry-pool client cap"
					}
				} else {
					limiterRef.RefreshPoolSlot(ip)
				}
			}
		}
		c.lastActiveIPs[u.uid] = curIPs

		devices := make(map[string]bool, len(activeIPs))
		for _, ip := range activeIPs {
			if key := mtprotoDeviceKey(ip); key != "" {
				devices[key] = true
			}
		}
		prevDevices := c.lastDevices[u.uid]
		if u.deviceLimit > 0 {
			if len(devices) > u.deviceLimit {
				kickReasons[u.uid] = "device limit"
			} else if globalAlive := alive[u.uid]; globalAlive > u.deviceLimit {
				otherServers := globalAlive - len(prevDevices)
				if otherServers < 0 {
					otherServers = 0
				}
				allowedLocal := u.deviceLimit - otherServers
				if allowedLocal < 0 {
					allowedLocal = 0
				}
				newDevice := false
				for d := range devices {
					if !prevDevices[d] {
						newDevice = true
						break
					}
				}
				if newDevice && len(devices) > allowedLocal {
					kickReasons[u.uid] = "device limit (shared)"
				}
			}
		}
		c.lastDevices[u.uid] = devices
	}
	c.cachedOnline = online
	c.trafficMu.Unlock()

	// Close sessions for users above the device limit or entry-pool cap, with a cooldown.
	type kickAction struct {
		uid    int
		name   string
		secret string
		reason string
	}
	toKick := make([]kickAction, 0, len(kickReasons))
	for _, u := range users {
		reason, need := kickReasons[u.uid]
		if !need {
			continue
		}
		c.trafficMu.Lock()
		already := now.Before(c.kickUntil[u.uid])
		c.trafficMu.Unlock()
		if !already {
			toKick = append(toKick, kickAction{uid: u.uid, name: u.name, secret: u.secret, reason: reason})
		}
	}
	for _, a := range toKick {
		if err := c.setSecretDisabled(a.name, a.secret, true); err != nil {
			log.WithFields(log.Fields{"tag": c.Tag, "uid": a.uid, "err": err}).Warn("MTProto: failed to disable over-limit user")
			continue
		}
		c.trafficMu.Lock()
		c.kickUntil[a.uid] = now.Add(mtprotoKickCooldown)
		c.trafficMu.Unlock()
		log.WithFields(log.Fields{
			"tag":    c.Tag,
			"uid":    a.uid,
			"reason": a.reason,
		}).Info("MTProto: closed sessions above limit")
	}

	// Re-enable users whose cooldown expired so they can reconnect.
	c.trafficMu.Lock()
	expired := make(map[int]bool)
	for uid, until := range c.kickUntil {
		if !now.Before(until) {
			expired[uid] = true
		}
	}
	for uid := range expired {
		delete(c.kickUntil, uid)
	}
	c.trafficMu.Unlock()
	for _, u := range users {
		if !expired[u.uid] {
			continue
		}
		if err := c.setSecretDisabled(u.name, u.secret, false); err != nil {
			log.WithFields(log.Fields{"tag": c.Tag, "uid": u.uid, "err": err}).Debug("MTProto: failed to re-enable user")
		}
	}
}

func (t *mtprotoStatsCollector) start() {
	t.wg.Add(1)
	go t.run()
}

func (t *mtprotoStatsCollector) run() {
	defer t.wg.Done()
	ticker := time.NewTicker(mtprotoPollInterval)
	defer ticker.Stop()
	t.core.pollStats()
	for {
		select {
		case <-t.stopChan:
			return
		case <-ticker.C:
			t.core.pollStats()
		}
	}
}

type mtprotoStatsCollector struct {
	core     *MTProtoCore
	stopChan chan struct{}
	wg       sync.WaitGroup
}

func (t *mtprotoStatsCollector) stop() {
	close(t.stopChan)
	t.wg.Wait()
}

type mtprotoLogWriter struct {
	tag string
}

func (w mtprotoLogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			log.WithField("tag", w.tag).Infof("mtg-multi: %s", line)
		}
	}
	return len(p), nil
}

func mtprotoBuildSecret(key, host string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if key == "" || host == "" || len(key) != 32 || !isHexString(key) {
		return ""
	}
	return "ee" + key + hex.EncodeToString([]byte(host))
}

func mtprotoRandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// mtprotoDeviceKey groups client addresses into stable device identities
// (IPv4 /24, IPv6 /64) matching the panel's ipgroup.DeviceKey grouping.
func mtprotoDeviceKey(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	addr := net.ParseIP(strings.Trim(ip, "[]"))
	if addr == nil {
		return ip
	}
	if v4 := addr.To4(); v4 != nil {
		if v4.IsLoopback() {
			return "loopback"
		}
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	if addr.IsLoopback() || addr.IsUnspecified() {
		return "loopback"
	}
	masked := addr.Mask(net.CIDRMask(64, 128))
	if masked == nil {
		return ip
	}
	return fmt.Sprintf("%s/64", masked.String())
}
