package limiter

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/format"
	"github.com/juju/ratelimit"
	log "github.com/sirupsen/logrus"
)

var limitLock sync.RWMutex
var limiter map[string]*Limiter

func Init() {
	limiter = map[string]*Limiter{}
}

type Limiter struct {
	Nodetype      string
	SpeedLimit    int
	UserOnlineIP  *sync.Map      // Key: TagUUID, value: {Key: Ip, value: Uid}
	OldUserOnline *sync.Map      // Key: Ip, value: Uid
	UUIDtoUID     map[string]int // Key: UUID, value: Uid
	UserLimitInfo *sync.Map      // Key: TagUUID, value: UserLimitInfo
	SpeedLimiter  *sync.Map      // key: TagUUID, value: *ratelimit.Bucket
	AliveList     map[int]int    // Key: Uid, value: alive_ip
	mapsMu        sync.RWMutex   // Protects UUIDtoUID and AliveList

	// Entry-pool capacity control (see doc/entry-pools-plan.md §8 on the panel side).
	// cap is shared by every inbound belonging to the same capacity group — the panel groups all
	// inbounds of one server, because a box has one uplink and one client population regardless of
	// how many protocol inbounds it runs.
	cap *capacityGroup
}

// Limits carries the per-inbound capacity settings pushed by the panel.
type Limits struct {
	MaxClients       int
	FairShareEnabled bool
	BandwidthMbps    int
	FairShareMinMbps int
	// Group ties inbounds together so the cap applies to the server, not to each inbound.
	// Empty means "this inbound is its own group", which is how a non-pooled server behaves.
	Group string
}

// LimitsFromProtocol maps the panel payload fields onto Limits. Missing fields stay zero, which
// means "feature off" — nodes talking to an older panel keep the exact previous behaviour.
func LimitsFromProtocol(p *panel.Protocol) Limits {
	if p == nil {
		return Limits{}
	}
	return Limits{
		MaxClients:       p.MaxClients,
		FairShareEnabled: p.FairShareEnabled,
		BandwidthMbps:    p.BandwidthMbps,
		FairShareMinMbps: p.FairShareMinMbps,
		Group:            p.CapacityGroup,
	}
}

// capacityGroup is the shared capacity state of one server (all of its pooled inbounds).
type capacityGroup struct {
	id      string
	shared  bool // true when registered by id; false for a per-inbound private group
	unique  *sync.Map
	members map[*Limiter]struct{}

	mu         sync.Mutex
	maxClients int
	fairShare  bool
	bandwidth  int
	minMbps    int

	lastRecalcNano atomic.Int64
	lastFairShare  int
}

var (
	groupsMu sync.RWMutex
	groups   = map[string]*capacityGroup{}
)

// newGroup returns a private (unregistered) group used when the panel does not specify one.
func newGroup(limits Limits) *capacityGroup {
	return &capacityGroup{
		unique:     new(sync.Map),
		members:    make(map[*Limiter]struct{}),
		maxClients: limits.MaxClients,
		fairShare:  limits.FairShareEnabled,
		bandwidth:  limits.BandwidthMbps,
		minMbps:    limits.FairShareMinMbps,
	}
}

// getGroup returns the shared group for an id, creating it on first use. The settings are refreshed
// on every call because the panel may change them between node restarts.
func getGroup(id string, limits Limits) *capacityGroup {
	groupsMu.Lock()
	defer groupsMu.Unlock()

	g, ok := groups[id]
	if !ok {
		g = newGroup(limits)
		g.id = id
		g.shared = true
		groups[id] = g
		return g
	}
	g.mu.Lock()
	g.maxClients = limits.MaxClients
	g.fairShare = limits.FairShareEnabled
	g.bandwidth = limits.BandwidthMbps
	g.minMbps = limits.FairShareMinMbps
	g.mu.Unlock()
	return g
}

func (g *capacityGroup) settings() (maxClients int, fairShare bool, bandwidth, minMbps int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxClients, g.fairShare, g.bandwidth, g.minMbps
}

func (g *capacityGroup) add(l *Limiter) {
	g.mu.Lock()
	g.members[l] = struct{}{}
	g.mu.Unlock()
}

func (g *capacityGroup) remove(l *Limiter) {
	g.mu.Lock()
	delete(g.members, l)
	empty := len(g.members) == 0
	g.mu.Unlock()

	if empty && g.shared {
		// Last inbound of this server is gone; drop the group so a re-created node starts clean.
		groupsMu.Lock()
		if current, ok := groups[g.id]; ok && current == g {
			delete(groups, g.id)
		}
		groupsMu.Unlock()
	}
}

const (
	// uniqueIPTTLSeconds is how long an IP counts as "active" without a new connection.
	uniqueIPTTLSeconds = 90
	// fairShareRecalcInterval throttles the expensive recalc path on the connection hot path.
	fairShareRecalcInterval = 10 * time.Second
)

type UserLimitInfo struct {
	UID               int
	SpeedLimit        int
	DeviceLimit       int
	DynamicSpeedLimit int
	ExpireTime        int64
	OverLimit         bool
}

func AddLimiter(nodetype string, tag string, users []panel.UserInfo, aliveList map[int]int, limits Limits) *Limiter {
	info := &Limiter{
		Nodetype:      nodetype,
		UserOnlineIP:  new(sync.Map),
		UserLimitInfo: new(sync.Map),
		SpeedLimiter:  new(sync.Map),
		AliveList:     aliveList,
		OldUserOnline: new(sync.Map),
	}

	if limits.Group != "" {
		info.cap = getGroup(limits.Group, limits)
	} else {
		info.cap = newGroup(limits)
	}
	info.cap.add(info)

	// Seed every user with the group's current fair share so a node restarted mid-burst does not
	// give everyone a full-speed bucket until the next recalculation.
	share := info.cap.currentFairShare()
	uuidmap := make(map[string]int)
	for i := range users {
		uuidmap[users[i].Uuid] = users[i].Id
		userLimit := &UserLimitInfo{}
		userLimit.UID = users[i].Id
		userLimit.DynamicSpeedLimit = share
		if users[i].SpeedLimit != 0 {
			userLimit.SpeedLimit = users[i].SpeedLimit
		}
		if users[i].DeviceLimit != 0 {
			userLimit.DeviceLimit = users[i].DeviceLimit
		}
		userLimit.OverLimit = false
		info.UserLimitInfo.Store(format.UserTag(tag, users[i].Uuid), userLimit)
	}
	info.UUIDtoUID = uuidmap
	limitLock.Lock()
	if limiter == nil {
		limiter = make(map[string]*Limiter)
	}
	limiter[tag] = info
	limitLock.Unlock()
	return info
}

func GetLimiter(tag string) (info *Limiter, err error) {
	limitLock.RLock()
	info, ok := limiter[tag]
	limitLock.RUnlock()
	if !ok {
		return nil, errors.New("not found")
	}
	return info, nil
}

func DeleteLimiter(tag string) {
	limitLock.Lock()
	instance := limiter[tag]
	delete(limiter, tag)
	limitLock.Unlock()

	// Detach from the capacity group so a stopped inbound stops influencing the server-wide cap.
	if instance != nil && instance.cap != nil {
		instance.cap.remove(instance)
	}
}

func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo) {
	l.mapsMu.Lock()
	defer l.mapsMu.Unlock()
	for i := range deleted {
		l.UserLimitInfo.Delete(format.UserTag(tag, deleted[i].Uuid))
		l.UserOnlineIP.Delete(format.UserTag(tag, deleted[i].Uuid))
		l.SpeedLimiter.Delete(format.UserTag(tag, deleted[i].Uuid))
		delete(l.UUIDtoUID, deleted[i].Uuid)
	}
	share := l.cap.currentFairShare()
	for i := range added {
		userLimit := &UserLimitInfo{
			UID:               added[i].Id,
			DynamicSpeedLimit: share,
		}
		if added[i].SpeedLimit != 0 {
			userLimit.SpeedLimit = added[i].SpeedLimit
			userLimit.ExpireTime = 0
		}
		if added[i].DeviceLimit != 0 {
			userLimit.DeviceLimit = added[i].DeviceLimit
		}
		userLimit.OverLimit = false
		l.UserLimitInfo.Store(format.UserTag(tag, added[i].Uuid), userLimit)
		l.UUIDtoUID[added[i].Uuid] = added[i].Id
	}
}

func (l *Limiter) SetAliveList(aliveList map[int]int) {
	l.mapsMu.Lock()
	l.AliveList = aliveList
	l.mapsMu.Unlock()
}

func (l *Limiter) aliveCount(uid int) int {
	l.mapsMu.RLock()
	defer l.mapsMu.RUnlock()
	return l.AliveList[uid]
}

// isConnectivityCheck determines if the request is a connectivity/captive portal check
func isConnectivityCheck(host string) bool {
	connectivityDomains := []string{
		"gstatic.com",
		"google.com",
		"captive.apple.com",
		"apple.com",
		"appleiphonecell.com",
		"clients3.google.com",
		"clients4.google.com",
		"connectivitycheck.android.com",
		"connectivitycheck.gstatic.com",
		"android.clients.google.com",
		"msftconnecttest.com",
		"msftncsi.com",
		"microsoft.com",
		"detectportal.firefox.com",
		"nmcheck.gnome.org",
		"spectrum.s3.amazonaws.com",
		"cloudflareportal.com",
		"cloudflarecp.com",
		"connectivity.cloudflareclient.com",
		"cp.cloudflare.com",
		"ibook.info",
		"itools.info",
		"thinkdifferent.us",
		"airport.us",
		"attwifi.apple.com",
	}

	host = strings.ToLower(host)
	for _, domain := range connectivityDomains {
		if strings.Contains(host, domain) {
			return true
		}
	}
	return false
}

func (l *Limiter) CheckLimit(taguuid string, ip string, noSSUDP bool) (Bucket *ratelimit.Bucket, Reject bool) {
	return l.CheckLimitWithDestination(taguuid, ip, "", noSSUDP)
}

// RefreshPoolSlot keeps an already-admitted long-lived tunnel session counted in the shared
// capacity group. VPN-style protocols (WireGuard/IPsec/OpenVPN) do not call CheckLimit per flow, so
// without this the 90s unique-IP TTL would forget active clients and undercount them.
func (l *Limiter) RefreshPoolSlot(ip string) {
	if l == nil || l.cap == nil {
		return
	}
	ip = strings.TrimPrefix(strings.TrimSpace(ip), "::ffff:")
	if ip == "" {
		return
	}
	now := time.Now()
	l.cap.record(ip, now)
	l.cap.recalcIfDue(now)
}

func (l *Limiter) CheckLimitWithDestination(taguuid string, ip string, destination string, noSSUDP bool) (Bucket *ratelimit.Bucket, Reject bool) {
	// SOCKS/HTTP inbounds are admin-only routing — bypass all limits
	if l.Nodetype == "socks" || l.Nodetype == "http" {
		return nil, false
	}

	// check if ipv4 mapped ipv6
	ip = strings.TrimPrefix(ip, "::ffff:")

	// Skip device limiting for connectivity checks
	skipDeviceLimit := isConnectivityCheck(destination)
	if skipDeviceLimit {
		log.WithFields(log.Fields{
			"destination": destination,
			"ip":          ip,
		}).Debug("Skipping device limit for connectivity check")
	}

	// --- entry-pool capacity control -------------------------------------------------
	// Runs for every inbound, independent of the device-limit branch below (which only tracks
	// SSUDP-eligible types and skips connectivity checks).
	now := time.Now()

	if l.cap != nil && !skipDeviceLimit && !l.cap.allow(ip, now) {
		maxClients, _, _, _ := l.cap.settings()
		log.WithFields(log.Fields{
			"ip":          ip,
			"max_clients": maxClients,
			"active_ips":  l.cap.count(),
			"nodetype":    l.Nodetype,
			"group":       l.cap.id,
		}).Info("CheckLimit Reject: pool_cap reached")
		return nil, true
	}
	// NOTE: the IP is recorded only after every rejection test has passed (see the end of the
	// device-limit block). Recording it here would let a client with an unknown UUID — or a device
	// over its own limit — occupy a pool slot and lock real users out of the cap.

	// check and gen speed limit Bucket
	nodeLimit := l.SpeedLimit
	userLimit := 0
	deviceLimit := 0
	var uid int
	if v, ok := l.UserLimitInfo.Load(taguuid); ok {
		u := v.(*UserLimitInfo)
		deviceLimit = u.DeviceLimit
		uid = u.UID
		if u.ExpireTime < time.Now().Unix() && u.ExpireTime != 0 {
			if u.SpeedLimit != 0 {
				userLimit = u.SpeedLimit
				u.DynamicSpeedLimit = 0
				u.ExpireTime = 0
			} else {
				l.UserLimitInfo.Delete(taguuid)
			}
		} else {
			userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
		}
	} else {
		return nil, true
	}
	if (noSSUDP || l.Nodetype == "hysteria2" || l.Nodetype == "hysteria") && !skipDeviceLimit {
		// Store online user for device limit
		ipMap := new(sync.Map)
		ipMap.Store(ip, uid)
		aliveIp := l.aliveCount(uid)

		log.WithFields(log.Fields{
			"uid":         uid,
			"deviceLimit": deviceLimit,
			"aliveIp":     aliveIp,
			"ip":          ip,
			"taguuid":     taguuid,
		}).Debug("CheckLimit Debug")

		// If any device is online
		if v, ok := l.UserOnlineIP.LoadOrStore(taguuid, ipMap); ok {
			ipMap := v.(*sync.Map)
			// If this is a new ip
			if _, ok := ipMap.LoadOrStore(ip, uid); !ok {
				if deviceLimit > 0 {
					if deviceLimit <= aliveIp {
						log.WithFields(log.Fields{
							"uid": uid,
							"ip":  ip,
						}).Info("CheckLimit Reject: deviceLimit <= aliveIp")
						ipMap.Delete(ip)
						return nil, true
					}
				}
			}
		} else if v, ok := l.OldUserOnline.Load(ip); ok {
			if v.(int) == uid {
				l.OldUserOnline.Delete(ip)
			}
		} else {
			if deviceLimit > 0 {
				if deviceLimit <= aliveIp {
					log.WithFields(log.Fields{
						"uid": uid,
						"ip":  ip,
					}).Info("CheckLimit Reject (New User): deviceLimit <= aliveIp")
					l.UserOnlineIP.Delete(taguuid)
					return nil, true
				}
			}
		}
	}

	// Accepted connection: it may now occupy a pool slot and influence the fair share.
	if l.cap != nil {
		l.cap.record(ip, now)
		l.cap.recalcIfDue(now)
	}

	limit := int64(determineSpeedLimit(nodeLimit, userLimit)) * 1000000 / 8 // If you need the Speed limit
	if limit > 0 {
		Bucket = ratelimit.NewBucketWithQuantum(time.Second, limit, limit) // Byte/s
		if v, ok := l.SpeedLimiter.LoadOrStore(taguuid, Bucket); ok {
			return v.(*ratelimit.Bucket), false
		} else {
			l.SpeedLimiter.Store(taguuid, Bucket)
			return Bucket, false
		}
	} else {
		return nil, false
	}
}

func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	var onlineUser []panel.OnlineUser
	l.UserOnlineIP.Range(func(key, value interface{}) bool {
		taguuid := key.(string)
		ipMap := value.(*sync.Map)
		ipMap.Range(func(key, value interface{}) bool {
			uid := value.(int)
			ip := key.(string)
			l.OldUserOnline.Store(ip, uid)
			onlineUser = append(onlineUser, panel.OnlineUser{UID: uid, IP: ip})
			return true
		})
		l.UserOnlineIP.Delete(taguuid) // Reset online device
		return true
	})

	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}

// currentFairShare returns the last computed fair-share speed in Mbps (0 when disabled).
func (g *capacityGroup) currentFairShare() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastFairShare
}

// count returns the number of client IPs seen within uniqueIPTTLSeconds. Lock-free: it only ranges
// the sync.Map, so it is safe to call from inside a recalc that already holds g.mu.
func (g *capacityGroup) count() int {
	cutoff := time.Now().Unix() - uniqueIPTTLSeconds
	count := 0
	g.unique.Range(func(_, v interface{}) bool {
		if ts, ok := v.(int64); ok && ts >= cutoff {
			count++
		}
		return true
	})
	return count
}

// sweep drops entries that have not been refreshed within the TTL. Called with g.mu held.
func (g *capacityGroup) sweep(cutoff int64) {
	g.unique.Range(func(k, v interface{}) bool {
		ts, ok := v.(int64)
		if !ok || ts < cutoff {
			g.unique.Delete(k)
		}
		return true
	})
}

// allow reports whether a new client IP fits under the group's cap. Already-known IPs always pass,
// so the cap never drops an established session.
func (g *capacityGroup) allow(ip string, now time.Time) bool {
	maxClients, _, _, _ := g.settings()
	if maxClients <= 0 {
		return true
	}
	if v, ok := g.unique.Load(ip); ok {
		if ts, okTs := v.(int64); okTs && now.Unix()-ts <= uniqueIPTTLSeconds {
			return true
		}
	}
	return g.count() < maxClients
}

func (g *capacityGroup) record(ip string, now time.Time) {
	g.unique.Store(ip, now.Unix())
}

// recalcIfDue recomputes fair-share shaping at most once per fairShareRecalcInterval.
//
// Fair share is the whole point of the soft layer: a burst that lands on one server should make
// everyone slower, not make 100 people fail to connect. The group owns the numbers because every
// inbound on the box shares one uplink; each member limiter only applies the result to its users.
func (g *capacityGroup) recalcIfDue(now time.Time) {
	// Fast path without a lock: CheckLimit runs per connection, so a mutex here would serialise
	// all connections on the server.
	if last := g.lastRecalcNano.Load(); last != 0 && now.UnixNano()-last < int64(fairShareRecalcInterval) {
		return
	}
	if !g.mu.TryLock() {
		return
	}
	defer g.mu.Unlock()

	// Re-check under the lock: another goroutine may have just finished.
	if last := g.lastRecalcNano.Load(); last != 0 && now.UnixNano()-last < int64(fairShareRecalcInterval) {
		return
	}
	g.lastRecalcNano.Store(now.UnixNano())

	g.sweep(now.Unix() - uniqueIPTTLSeconds)

	if !g.fairShare || g.bandwidth <= 0 {
		return
	}

	active := g.count()
	if active <= 0 {
		active = 1
	}

	share := g.bandwidth / active
	if g.minMbps > 0 && share < g.minMbps {
		share = g.minMbps
	}
	// Integer division can floor to 0 (1 Mbps over 5 clients). 0 means "unlimited" to the bucketing
	// code, which would silently remove the limit exactly when the box is most crowded.
	if share <= 0 {
		share = 1
	}
	if share == g.lastFairShare {
		return
	}

	// Only rebuild the per-user buckets when the share moved meaningfully, otherwise a slowly
	// draining pool would churn a bucket per connection.
	rebuild := g.lastFairShare == 0 || absInt(share-g.lastFairShare)*100/maxInt(1, g.lastFairShare) > 10
	g.lastFairShare = share

	for member := range g.members {
		member.applyFairShare(share, rebuild)
	}

	log.WithFields(log.Fields{
		"group":       g.id,
		"active_ips":  active,
		"bandwidth":   g.bandwidth,
		"fair_share":  share,
		"max_clients": g.maxClients,
	}).Debug("fair share recalculated")
}

// applyFairShare pushes the computed share into this limiter's users and drops stale buckets.
func (l *Limiter) applyFairShare(share int, rebuild bool) {
	l.UserLimitInfo.Range(func(_, v interface{}) bool {
		if u, ok := v.(*UserLimitInfo); ok {
			u.DynamicSpeedLimit = share
		}
		return true
	})
	if rebuild {
		l.SpeedLimiter.Range(func(k, _ interface{}) bool {
			l.SpeedLimiter.Delete(k)
			return true
		})
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
