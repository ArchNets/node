package node

import (
	"context"
	"strings"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/serverstatus"
	"github.com/archnets/node/common/task"
	vCore "github.com/archnets/node/core"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	// fetch user list task
	c.userListMonitorPeriodic = &task.Task{
		Interval: time.Duration(node.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
	}
	// report user traffic task
	c.userReportPeriodic = &task.Task{
		Interval: time.Duration(node.PushInterval) * time.Second,
		Execute:  c.reportUserTrafficTask,
	}
	_ = c.userListMonitorPeriodic.Start(false)
	log.WithField("node", c.tag).Info("User list monitor task started")
	_ = c.userReportPeriodic.Start(false)
	log.WithField("node", c.tag).Info("User traffic report task started")

	if c.isPrimaryReporter {
		c.serviceProbePeriodic = &task.Task{
			Interval: 10 * time.Minute,
			Execute:  c.serviceProbeTask,
		}
		_ = c.serviceProbePeriodic.Start(true)
		log.WithField("node", c.tag).Info("Service probe task started (10m interval)")
	}

	var security string
	switch node.Type {
	case "vless":
		security = node.Protocol.Security
	case "vmess":
		security = node.Protocol.Security
	case "trojan":
		security = node.Protocol.Security
	case "shadowsocks":
		security = ""
	case "tuic", "masque":
		security = "tls"
	case "hysteria", "hysteria2":
		security = "tls"
	case "anytls", "naive":
		security = "tls"
	default:
		security = ""
	}

	if security == "tls" {
		switch node.Protocol.CertMode {
		case "none", "", "file", "self", "path":
		default:
			c.renewCertPeriodic = &task.Task{
				Interval: time.Hour * 24,
				Execute:  c.renewCertTask,
			}
			log.WithField("node", c.tag).Info("Certificate periodic renewal task started")
			// delay to start renewCert
			_ = c.renewCertPeriodic.Start(true)
		}
	}
}

func (c *Controller) userListMonitor() (err error) {
	// get user info
	protoName := c.getIndexedProtocolName()
	newU, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get user list failed")
		return nil
	}
	// get user alive
	newA, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get alive list failed")
		return nil
	}
	// update alive list
	if newA != nil {
		c.limiter.SetAliveList(newA)
	}
	// update user list
	// newU == nil indicates 304 Not Modified; empty slice means the list is empty
	if newU == nil {
		return nil
	}
	deleted, added := diffUserList(c.userList, newU)
	if len(deleted) > 0 {
		// have deleted users
		err = c.server.DelUsers(deleted, c.tag, c.info)
		if err != nil {
			log.WithFields(log.Fields{
				"tag":     c.tag,
				"err":     err,
				"deleted": len(deleted),
			}).Error("Delete users failed")
			// Continue: still update c.userList to avoid infinite diff loop
		}
	}
	if len(added) > 0 {
		// have added users
		_, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    added,
		})
		if err != nil {
			log.WithFields(log.Fields{
				"tag":   c.tag,
				"err":   err,
				"added": len(added),
			}).Error("Add users failed")
			// Continue: still update c.userList to avoid infinite diff loop
		}
	}
	if len(added) > 0 || len(deleted) > 0 {
		// update Limiter
		c.limiter.UpdateUser(c.tag, added, deleted)

		// What changed: For SOCKS and HTTP node types, trigger a full inbound rebuild on user list changes.
		// Why: Xray SOCKS and HTTP inbounds rely on static account lists configured at inbound creation rather than dynamic user managers.
		if c.info.Type == "socks" || c.info.Type == "http" {
			c.info.Users = newU
			_ = c.server.DelNode(c.tag)
			if rebuildErr := c.server.AddNode(c.tag, c.info); rebuildErr != nil {
				log.WithFields(log.Fields{
					"tag": c.tag,
					"err": rebuildErr,
				}).Error("Rebuild SOCKS/HTTP inbound failed")
			} else {
				log.WithField("node", c.tag).Infof("Rebuilt %s inbound with updated static accounts", c.info.Type)
			}
		}
	}
	// Always update c.userList to prevent stale diff loops
	c.userList = newU
	if len(added)+len(deleted) != 0 {
		log.WithField("node", c.tag).
			Infof("Deleted %d users, added %d users", len(deleted), len(added))
	}
	return nil
}

const onlineMinTrafficBytes = 8192 // Ignore Clash url-test probes & idle keepalives

func computeTickTrafficDeltas(snap map[int]int64, reported []panel.UserTraffic, prevTotals map[int]int64) (map[int]int64, map[int]int64) {
	reportedDelta := make(map[int]int64, len(reported))
	for _, t := range reported {
		reportedDelta[t.UID] = t.Upload + t.Download
	}

	tickDeltas := make(map[int]int64, len(snap)+len(reportedDelta))
	nextTotals := make(map[int]int64, len(snap))

	for uid, drained := range reportedDelta {
		tickDeltas[uid] = drained
		nextTotals[uid] = 0
	}
	for uid, curr := range snap {
		if _, wasDrained := reportedDelta[uid]; wasDrained {
			continue
		}
		prev := prevTotals[uid]
		delta := curr - prev
		if delta < 0 {
			delta = curr
		}
		tickDeltas[uid] = delta
		nextTotals[uid] = curr
	}
	return tickDeltas, nextTotals
}

func filterOnlineUsersByTraffic(onlineDevice []panel.OnlineUser, tickDeltas map[int]int64) []panel.OnlineUser {
	if len(onlineDevice) == 0 || len(tickDeltas) == 0 {
		return nil
	}
	var result []panel.OnlineUser
	for _, online := range onlineDevice {
		if tickDeltas[online.UID] > onlineMinTrafficBytes {
			result = append(result, online)
		}
	}
	return result
}

func (c *Controller) reportUserTrafficTask() (err error) {
	var reportmin = 0
	if c.info.TrafficReportThreshold > 0 {
		reportmin = c.info.TrafficReportThreshold
	}
	snap := c.server.GetUserTrafficSnapshot(c.tag)
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, reportmin)
	tickDeltas, nextTotals := computeTickTrafficDeltas(snap, userTraffic, c.lastTrafficTotals)
	c.lastTrafficTotals = nextTotals
	if len(userTraffic) > 0 {
		err = c.apiClient.ReportUserTraffic(c.getIndexedProtocolName(), &userTraffic)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report user traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("Reported traffic for %d users", len(userTraffic))
		}
	}

	// Report outbound traffic
	if outTraffic := c.server.GetOutboundTraffic(); len(outTraffic) > 0 {
		if err := c.apiClient.PushOutboundTraffic(outTraffic); err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report outbound traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("Reported traffic for %d outbounds", len(outTraffic))
		}
	}

	onlineDevicePtr, err := c.limiter.GetOnlineDevice()
	if err != nil {
		log.Print(err)
	} else {
		onlineDevice := *onlineDevicePtr
		// always report online users, even if empty, to clear backend state
		result := filterOnlineUsersByTraffic(onlineDevice, tickDeltas)
		// Compute the indexed protocol name:
		protocolName := c.getIndexedProtocolName()
		// Report even if result is empty to notify backend of disconnections
		if err = c.apiClient.ReportNodeOnlineUsers(protocolName, &result); err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report online users failed")
		} else {
			log.WithField("node", c.tag).Infof("Total %d online users, %d reported", len(onlineDevice), len(result))
		}
	}

	if c.isPrimaryReporter {
		CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
		if err != nil {
			log.Print(err)
		}
		err = c.apiClient.ReportNodeStatus(
			&panel.NodeStatus{
				CPU:    CPU,
				Mem:    Mem,
				Disk:   Disk,
				Uptime: Uptime,
				PingMs: c.apiClient.GetLastApiLatency(),
			})
		if err != nil {
			log.Print(err)
		}

		// Flush aggregated destination telemetry
		if c.server != nil {
			if records := c.server.DrainDestinationTelemetry(); len(records) > 0 {
				if err := c.apiClient.PushDestinationTelemetry(records); err != nil {
					log.WithFields(log.Fields{
						"node": c.tag,
						"err":  err,
					}).Warn("Report destination telemetry failed")
				} else {
					log.WithField("node", c.tag).Infof("Reported %d destination telemetry records", len(records))
				}
			}
		}
	}

	userTraffic = nil
	return nil
}

func (c *Controller) serviceProbeTask() error {
	_, err := c.RunServiceProbe("")
	return err
}

// RunServiceProbe runs service probes across all configured outbounds immediately.
// If serviceKey is non-empty, only that service key is probed.
func (c *Controller) RunServiceProbe(serviceKey string) (int, error) {
	if !c.isPrimaryReporter || c.server == nil {
		return 0, nil
	}

	targets, err := c.apiClient.GetServicesToProbe()
	if err != nil {
		log.WithFields(log.Fields{"node": c.tag, "err": err}).Warn("GetServicesToProbe failed")
		return 0, err
	}
	if len(targets) == 0 {
		return 0, nil
	}

	filterKey := strings.TrimSpace(serviceKey)
	outbounds := c.server.GetConfiguredOutboundTags()
	var probes []panel.NodeServiceProbeItem
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	for _, ob := range outbounds {
		for _, tgt := range targets {
			if filterKey != "" && !strings.EqualFold(tgt.Key, filterKey) {
				continue
			}
			res := c.server.ProbeServiceOutbound(ctx, ob, tgt.Key, tgt.TestUrl)
			probes = append(probes, panel.NodeServiceProbeItem{
				OutboundTag: res.OutboundTag,
				ServiceKey:  res.ServiceKey,
				Status:      res.Status,
				LatencyMs:   res.LatencyMs,
				HttpCode:    res.HttpCode,
				Message:     res.Message,
			})
		}
	}

	if len(probes) > 0 {
		if err := c.apiClient.ReportServiceProbes(c.info.Id, probes); err != nil {
			log.WithFields(log.Fields{"node": c.tag, "err": err}).Warn("ReportServiceProbes failed")
			return 0, err
		}
		log.WithField("node", c.tag).Infof("Reported %d service probe results across %d outbounds", len(probes), len(outbounds))
	}
	return len(probes), nil
}

