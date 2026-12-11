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

// AmneziaWGController manages AmneziaWG protocol nodes
type AmneziaWGController struct {
	tag       string
	info      *panel.NodeInfo
	apiClient *panel.ClientV1
	wgCore    *vCore.AmneziaWGCore
	limiter   *limiter.Limiter

	userList                []panel.UserInfo
	userListMonitorPeriodic *task.Task
	userReportPeriodic *task.Task
	protocolIndex      int
	isPrimaryReporter  bool
	xrayCore           *vCore.XrayCore
}

// NewAmneziaWGController creates a new AmneziaWG controller
func NewAmneziaWGController(core *vCore.XrayCore, apiClient *panel.ClientV1, info *panel.NodeInfo, protocolIndex int, isPrimaryReporter bool) *AmneziaWGController {
	return &AmneziaWGController{
		tag:               generateAmneziaWGTag(info),
		info:              info,
		apiClient:         apiClient,
		protocolIndex:     protocolIndex,
		isPrimaryReporter: isPrimaryReporter,
		xrayCore:          core,
	}
}

func generateAmneziaWGTag(info *panel.NodeInfo) string {
	return "awg-" + strconv.Itoa(info.Id) + "-" + strconv.Itoa(info.Protocol.Port)
}

// Start starts the AmneziaWG controller
func (c *AmneziaWGController) Start() error {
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

	// Get AmneziaWG configuration from protocol
	address := "10.0.0.1/16" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardAddress != "" {
		address = c.info.Protocol.WireguardAddress
	}

	interfaceName := "awg0" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardInterface != "" {
		interfaceName = c.info.Protocol.WireguardInterface
		// If user didn't change default 'wg0' to 'awg0', maybe force it or warn?
		// But let's assume if type AmneziaWG is selected, admin sets interface name correctly or we default.
	}

	mtu := 1280 // Default matches server & client AmneziaWG templates (leaves headroom for S4 + padding)
	if c.info.Protocol != nil && c.info.Protocol.WireguardMTU > 0 {
		mtu = c.info.Protocol.WireguardMTU
	}

	dns := "1.1.1.1,8.8.8.8" // Default
	if c.info.Protocol != nil && c.info.Protocol.WireguardDNS != "" {
		dns = c.info.Protocol.WireguardDNS
	}

	// Amnezia Params
	var awgCfg vCore.AmneziaConfig
	if c.info.Protocol != nil {
		awgCfg = vCore.AmneziaConfig{
			Jc:                     c.info.Protocol.AmneziaJc,
			Jmin:                   c.info.Protocol.AmneziaJmin,
			Jmax:                   c.info.Protocol.AmneziaJmax,
			S1:                     c.info.Protocol.AmneziaS1,
			S2:                     c.info.Protocol.AmneziaS2,
			S3:                     c.info.Protocol.AmneziaS3,
			S4:                     c.info.Protocol.AmneziaS4,
			H1:                     c.info.Protocol.AmneziaH1.String(),
			H2:                     c.info.Protocol.AmneziaH2.String(),
			H3:                     c.info.Protocol.AmneziaH3.String(),
			H4:                     c.info.Protocol.AmneziaH4.String(),
			I1:                     c.info.Protocol.AmneziaI1.String(),
			I2:                     c.info.Protocol.AmneziaI2.String(),
			I3:                     c.info.Protocol.AmneziaI3.String(),
			I4:                     c.info.Protocol.AmneziaI4.String(),
			I5:                     c.info.Protocol.AmneziaI5.String(),
			HeaderProtectionKey:    c.info.Protocol.AmneziaHeaderProtectionKey.String(),
			ContentPaddingAddition: c.info.Protocol.AmneziaContentPaddingAddition.String(),
			RekeyAfterTime:         c.info.Protocol.AmneziaRekeyAfterTime.String(),
			RekeyTimeout:           c.info.Protocol.AmneziaRekeyTimeout.String(),
			RejectAfterTime:        c.info.Protocol.AmneziaRejectAfterTime.String(),
			KeepaliveTimeout:       c.info.Protocol.AmneziaKeepaliveTimeout.String(),
			MaxHandshakeAttempts:   c.info.Protocol.AmneziaMaxHandshakeAttempts.String(),
			RandomTrailers:         c.info.Protocol.AmneziaRandomTrailers,
			DisableCookies:         c.info.Protocol.AmneziaDisableCookies,
		}
	}

	// Create and start AmneziaWG server
	wgCore, err := vCore.NewAmneziaWGCore(c.tag, c.info.Protocol.Port, address, interfaceName, mtu, dns, c.info.Protocol.WireguardPrivateKey, awgCfg)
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
	// Inject Xray TPROXY Inbound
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

	// Start server
	if err := c.wgCore.Start(); err != nil {
		return err
	}

	// Add initial users - MUST come after Start() so the interface exists!
	if err := c.wgCore.AddUsers(users); err != nil {
		log.WithError(err).WithField("tag", c.tag).Warn("AmneziaWG: initial AddUsers failed, will retry on next poll")
		c.userList = nil
	}

	// Start background tasks
	c.startTasks()

	log.WithFields(log.Fields{
		"tag":       c.tag,
		"port":      c.info.Protocol.Port,
		"interface": interfaceName,
		"userCount": len(users),
	}).Info("AmneziaWG controller started")

	return nil
}

// Close stops the AmneziaWG controller
func (c *AmneziaWGController) Close() error {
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

	if c.wgCore != nil {
		c.wgCore.Stop()
	}

	limiter.DeleteLimiter(c.tag)

	log.WithField("tag", c.tag).Info("AmneziaWG controller closed")
	return nil
}

func (c *AmneziaWGController) startTasks() {
	// User list monitor task
	c.userListMonitorPeriodic = &task.Task{
		Interval: time.Duration(c.info.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
	}
	_ = c.userListMonitorPeriodic.Start(false)
	log.WithField("node", c.tag).Info("AmneziaWG user list monitor task started")

	// Traffic report task
	c.userReportPeriodic = &task.Task{
		Interval: time.Duration(c.info.PushInterval) * time.Second,
		Execute:  c.reportTask,
	}
	_ = c.userReportPeriodic.Start(false)
	log.WithField("node", c.tag).Info("AmneziaWG traffic report task started")
}

func (c *AmneziaWGController) userListMonitor() error {
	// Get updated user list
	protoName := c.getIndexedProtocolName()
	newUsers, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("AmneziaWG: Get user list failed")
		return nil
	}

	// Get alive list
	newAlive, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("AmneziaWG: Get alive list failed")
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
			log.WithError(err).WithField("tag", c.tag).Warn("AmneziaWG: AddUsers failed, keeping failed users pending for retry")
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
			Infof("AmneziaWG: Deleted %d users, added %d users", len(deleted), len(added))
	}

	return nil
}

func (c *AmneziaWGController) reportTask() error {
	reportMin := 0
	if c.info.TrafficReportThreshold > 0 {
		reportMin = c.info.TrafficReportThreshold
	}

	// Get traffic from AmneziaWG core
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
			}).Info("AmneziaWG: Report user traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("AmneziaWG: Reported traffic for %d users", len(userTraffic))
		}
	}

	// Get online users from AmneziaWG core (already filtered for recent handshake + active data within 3m)
	onlineUsers := c.wgCore.GetOnlineUsers()

	var result []panel.OnlineUser
	for _, online := range onlineUsers {
		if online.IP != "" {
			result = append(result, online)
		}
	}
	// Note: You might want to relax this filtering if handshakes are enough evidence of being online

	// Report online users
	protocolName := c.getIndexedProtocolName()
	if err := c.apiClient.ReportNodeOnlineUsers(protocolName, &result); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Info("AmneziaWG: Report online users failed")
	} else {
		log.WithField("node", c.tag).Infof("AmneziaWG: Total %d online users, %d reported", len(onlineUsers), len(result))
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

func (c *AmneziaWGController) getIndexedProtocolName() string {
	return getIndexedProtocolName(c.info.Type, c.protocolIndex)
}
