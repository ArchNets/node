package core

import (
	"sync"
	"time"

	"github.com/archnets/node/common/format"
	"github.com/archnets/node/limiter"
)

const (
	wgAdmissionIdle        = 10 * time.Minute
	wgBlockedRetryInterval = 15 * time.Second
)

type wgAdmissionEntry struct {
	ip       string
	lastSeen time.Time
}

type wgBlockedEntry struct {
	uuid        string
	ip          string
	lastAttempt time.Time
}

// wgAdmission gates WireGuard/AmneziaWG peers against the shared entry-pool capacity group.
// Kernel WireGuard has no per-handshake auth hook, so the stats collector feeds observed peer
// endpoint IPs here: a new session above max_clients is removed from the interface and retried
// periodically until a slot frees up.
type wgAdmission struct {
	limiter     *limiter.Limiter
	tag         string
	removePeer  func(pubKey string) error
	restorePeer func(pubKey string) error

	mu       sync.Mutex
	admitted map[string]*wgAdmissionEntry
	blocked  map[string]*wgBlockedEntry
}

func newWGAdmission(lim *limiter.Limiter, tag string, removePeer, restorePeer func(string) error) *wgAdmission {
	return &wgAdmission{
		limiter:     lim,
		tag:         tag,
		removePeer:  removePeer,
		restorePeer: restorePeer,
		admitted:    make(map[string]*wgAdmissionEntry),
		blocked:     make(map[string]*wgBlockedEntry),
	}
}

// Allow reports whether this peer may stay active. A rejected new session is removed from the
// interface and recorded as blocked; existing sessions keep their slot while they stay active.
func (a *wgAdmission) Allow(pubKey, uuid, ip string, active bool) bool {
	if a == nil || a.limiter == nil || ip == "" {
		return true
	}
	now := time.Now()
	a.mu.Lock()
	if _, blocked := a.blocked[pubKey]; blocked {
		a.mu.Unlock()
		return false
	}
	if entry, ok := a.admitted[pubKey]; ok && entry.ip == ip {
		if !active {
			// Idle established peer: keep it as-is; the next active session will re-check
			// capacity if its admission has expired.
			a.mu.Unlock()
			return true
		}
		if now.Sub(entry.lastSeen) <= wgAdmissionIdle {
			entry.lastSeen = now
			a.mu.Unlock()
			return true
		}
	}
	a.mu.Unlock()

	if _, reject := a.limiter.CheckLimit(format.UserTag(a.tag, uuid), ip, true); reject {
		a.mu.Lock()
		a.blocked[pubKey] = &wgBlockedEntry{uuid: uuid, ip: ip, lastAttempt: now}
		a.mu.Unlock()
		if a.removePeer != nil {
			_ = a.removePeer(pubKey)
		}
		return false
	}

	a.mu.Lock()
	a.admitted[pubKey] = &wgAdmissionEntry{ip: ip, lastSeen: now}
	a.mu.Unlock()
	return true
}

// Refresh keeps an admitted active VPN peer counted in the capacity group's unique-IP set.
func (a *wgAdmission) Refresh(ip string) {
	if a == nil || a.limiter == nil {
		return
	}
	a.limiter.RefreshPoolSlot(ip)
}

// Sweep retries blocked peers and restores them once a pool slot is available.
func (a *wgAdmission) Sweep(now time.Time) {
	if a == nil || a.limiter == nil {
		return
	}
	type due struct {
		pubKey string
		entry  wgBlockedEntry
	}
	a.mu.Lock()
	dueList := make([]due, 0, len(a.blocked))
	for pubKey, entry := range a.blocked {
		if now.Sub(entry.lastAttempt) < wgBlockedRetryInterval {
			continue
		}
		entry.lastAttempt = now
		dueList = append(dueList, due{pubKey: pubKey, entry: *entry})
	}
	a.mu.Unlock()

	for _, item := range dueList {
		if _, reject := a.limiter.CheckLimit(format.UserTag(a.tag, item.entry.uuid), item.entry.ip, true); reject {
			continue
		}
		if a.restorePeer != nil {
			if err := a.restorePeer(item.pubKey); err != nil {
				continue
			}
		}
		a.mu.Lock()
		delete(a.blocked, item.pubKey)
		a.admitted[item.pubKey] = &wgAdmissionEntry{ip: item.entry.ip, lastSeen: now}
		a.mu.Unlock()
	}
}

func (a *wgAdmission) HasAdmitted(pubKey string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.admitted[pubKey]
	return ok
}

func (a *wgAdmission) IsBlocked(pubKey string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.blocked[pubKey]
	return ok
}

func (a *wgAdmission) Forget(pubKey string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	delete(a.admitted, pubKey)
	delete(a.blocked, pubKey)
	a.mu.Unlock()
}
