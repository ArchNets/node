package node

import (
	"strconv"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/serverstatus"
	"github.com/archnets/node/common/task"
	vCore "github.com/archnets/node/core"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
)

// WireGuardController manages WireGuard protocol nodes
type WireGuardController struct {
	tag       string
	info      *panel.NodeInfo
	apiClient *panel.ClientV1
	wgCore    *vCore.WireGuardCore
	limiter   *limiter.Limiter

	userList                []panel.UserInfo
	userListMonitorPeriodic *task.Task
	userReportPeriodic *task.Task
	protocolIndex      int
	isPrimaryReporter  bool
	xrayCore           *vCore.XrayCore
}

// NewWireGuardController creates a new WireGuard controller
func NewWireGuardController(core *vCore.XrayCore, apiClient *panel.ClientV1, info *panel.NodeInfo, protocolIndex int, isPrimaryReporter bool) *WireGuardController {
	return &WireGuardController{
		tag:               generateWireGuardTag(info),
		info:              info,
		apiClient:         apiClient,
		protocolIndex:     protocolIndex,
		isPrimaryReporter: isPrimaryReporter,
		xrayCore:          core,
	}
}

func generateWireGuardTag(info *panel.NodeInfo) string {
	return "wg-" + strconv.Itoa(info.Id) + "-" + strconv.Itoa(info.Protocol.Port)
}

// Start starts the WireGuard controller
func (c *WireGuardController) Start() error {
	// Get initial user list
	protoName := c.getIndexedProtocolName()
	users, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithError(err).Warn("Failed to fetch initial user list, starting with empty list")
		users = []panel.UserInfo{}
	}
	c.userList = users

	// Get alive list for device limiting
	aliveList, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithError(err).Warn("Failed to get alive list")
		aliveList = make(map[int]int)
	}

	// Create limiter for this protocol
	c.limiter = limiter.AddLimiter(c.info.Type, c.tag, users, aliveList, limiter.LimitsFromProtocol(c.info.Protocol))

	// Get WireGuard configuration from protocol
	address := "10.0.0.1/16" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardAddress != "" {
		address = c.info.Protocol.WireguardAddress
	}

	interfaceName := "wg0" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardInterface != "" {
		interfaceName = c.info.Protocol.WireguardInterface
	}

	mtu := 1420 // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardMTU > 0 {
		mtu = c.info.Protocol.WireguardMTU
	}

	dns := "1.1.1.1,8.8.8.8" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardDNS != "" {
		dns = c.info.Protocol.WireguardDNS
	}

	// Create and start WireGuard server
	wgCore, err := vCore.NewWireGuardCore(c.tag, c.info.Protocol.Port, address, interfaceName, mtu, dns, c.info.Protocol.WireguardPrivateKey)
	if err != nil {
		return err
	}
	c.wgCore = wgCore
	c.wgCore.SetLimiter(c.limiter)
	c.wgCore.DropICMPUnreachable = c.info.Protocol.DropICMPUnreachable
	c.wgCore.OnPeerActive = func() {
		onlineUsers := c.wgCore.GetOnlineUsers()
		var result []panel.OnlineUser
		for _, online := range onlineUsers {
			if online.IP != "" {
				result = append(result, online)
			}
		}
		if len(result) > 0 {
			protocolName := c.getIndexedProtocolName()
			_ = c.apiClient.ReportNodeOnlineUsers(protocolName, &result)
		}
	}

	if c.info.Protocol.EnableTProxy {
		tproxyPort, err := addTProxyInbound(c.xrayCore, c.tag, c.info.Protocol.TProxyPort)
		if err != nil { return err }
		c.wgCore.SetTProxyConfig(
			tproxyPort,
			c.info.Protocol.TProxySubnet,
			c.info.Protocol.TProxyBypassUDP,
			c.info.Protocol.DropICMPUnreachable,
		)
	}

	// Start WireGuard server
	if err := c.wgCore.Start(); err != nil {
		return err
	}

	// Add initial users - MUST come after Start() so the interface exists!
	if err := c.wgCore.AddUsers(users); err != nil {
		log.WithError(err).WithField("tag", c.tag).Warn("WireGuard: initial AddUsers failed, will retry on next poll")
		c.userList = nil
	}

	// Start background tasks
	c.startTasks()

	log.WithFields(log.Fields{
		"tag":       c.tag,
		"port":      c.info.Protocol.Port,
		"interface": interfaceName,
		"userCount": len(users),
	}).Info("WireGuard controller started")

	return nil
}

// Close stops the WireGuard controller
func (c *WireGuardController) Close() error {
	// Stop background tasks
	if c.userListMonitorPeriodic != nil {
		c.userListMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}

	// Remove Xray Inbound
	if err := c.xrayCore.RemoveInbound(c.tag); err != nil {
		log.WithError(err).WithField("tag", c.tag).Warn("Failed to remove Xray inbound")
	}

	// Stop WireGuard server
	if c.wgCore != nil {
		c.wgCore.Stop()
	}

	limiter.DeleteLimiter(c.tag)

	log.WithField("tag", c.tag).Info("WireGuard controller closed")
	return nil
}

func (c *WireGuardController) startTasks() {
	// User list monitor task
	c.userListMonitorPeriodic = &task.Task{
		Interval: time.Duration(c.info.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
	}
	_ = c.userListMonitorPeriodic.Start(false)
	log.WithField("node", c.tag).Info("WireGuard user list monitor task started")

	// Traffic report task
	c.userReportPeriodic = &task.Task{
		Interval: time.Duration(c.info.PushInterval) * time.Second,
		Execute:  c.reportTask,
	}
	_ = c.userReportPeriodic.Start(false)
	log.WithField("node", c.tag).Info("WireGuard traffic report task started")
}

func (c *WireGuardController) userListMonitor() error {
	// Get updated user list
	protoName := c.getIndexedProtocolName()
	newUsers, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("WireGuard: Get user list failed")
		return nil
	}

	// Get alive list
	newAlive, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("WireGuard: Get alive list failed")
		return nil
	}

	// Update alive list
	if newAlive != nil {
		c.limiter.SetAliveList(newAlive)
	}

	// Check for changes (nil means 304 Not Modified)
	if newUsers == nil {
		return nil
	}

	deleted, added := diffUserList(c.userList, newUsers)
	genDel, genAdd, limDel, limAdd := splitTunnelUserDiff(deleted, added)

	if len(genDel) > 0 {
		c.wgCore.DelUsers(genDel)
		c.limiter.UpdateUser(c.tag, nil, genDel)
	}

	if len(genAdd) > 0 {
		if err := c.wgCore.AddUsers(genAdd); err != nil {
			log.WithError(err).WithField("tag", c.tag).Warn("WireGuard: AddUsers failed, keeping failed users pending for retry")
			return nil
		}
		c.limiter.UpdateUser(c.tag, genAdd, nil)
	}

	if len(limDel) > 0 || len(limAdd) > 0 {
		c.limiter.UpdateUser(c.tag, limAdd, limDel)
	}

	c.userList = newUsers

	if len(added)+len(deleted) != 0 {
		log.WithField("node", c.tag).
			Infof("WireGuard: Deleted %d users, added %d users", len(deleted), len(added))
	}

	return nil
}

func (c *WireGuardController) reportTask() error {
	reportMin := 0
	if c.info.TrafficReportThreshold > 0 {
		reportMin = c.info.TrafficReportThreshold
	}

	// Get traffic from WireGuard core
	trafficMap := c.wgCore.GetTrafficAndReset()

	// Convert to API format
	var userTraffic []panel.UserTraffic
	for uid, traffic := range trafficMap {
		total := traffic.Upload + traffic.Download
		if total >= int64(reportMin) {
			userTraffic = append(userTraffic, panel.UserTraffic{
				UID:      uid,
				Upload:   traffic.Upload,
				Download: traffic.Download,
			})
		}
	}

	// Report traffic
	if len(userTraffic) > 0 {
		err := c.apiClient.ReportUserTraffic(c.getIndexedProtocolName(), &userTraffic)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("WireGuard: Report user traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("WireGuard: Reported traffic for %d users", len(userTraffic))
		}
	}

	// Get online users from WireGuard core (already filtered for recent handshake + active data within 3m)
	onlineUsers := c.wgCore.GetOnlineUsers()

	var result []panel.OnlineUser
	for _, online := range onlineUsers {
		if online.IP != "" {
			result = append(result, online)
		}
	}

	// Report online users
	protocolName := c.getIndexedProtocolName()
	if err := c.apiClient.ReportNodeOnlineUsers(protocolName, &result); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Info("WireGuard: Report online users failed")
	} else {
		log.WithField("node", c.tag).Infof("WireGuard: Total %d online users, %d reported", len(onlineUsers), len(result))
	}

	if c.isPrimaryReporter {
		// Report node status
		CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
		if err != nil {
			log.Print(err)
		}
		err = c.apiClient.ReportNodeStatus(&panel.NodeStatus{
			CPU:    CPU,
			Mem:    Mem,
			Disk:   Disk,
			Uptime: Uptime,
			PingMs: c.apiClient.GetLastApiLatency(),
		})
		if err != nil {
			log.Print(err)
		}
	}

	return nil
}

func (c *WireGuardController) getIndexedProtocolName() string {
	return getIndexedProtocolName(c.info.Type, c.protocolIndex)
}
