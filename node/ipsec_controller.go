package node

import (
	"fmt"
	"strconv"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/serverstatus"
	"github.com/archnets/node/common/task"
	vCore "github.com/archnets/node/core"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
)

// IPsecController manages IKEv2/L2TP protocol nodes.
type IPsecController struct {
	tag       string // internal tag for iptables/limiter (e.g. "ipsec-28-443")
	xrayTag   string // Xray inbound tag matching panel routing rules (e.g. "ikev2:28")
	info      *panel.NodeInfo
	apiClient *panel.ClientV1
	ipsecCore *vCore.IPsecCore
	limiter   *limiter.Limiter
	xrayCore  *vCore.XrayCore

	userList                []panel.UserInfo
	userListMonitorPeriodic *task.Task
	userReportPeriodic *task.Task
	protocolIndex      int
	isPrimaryReporter  bool
}

// NewIPsecController creates a new IPsec controller.
func NewIPsecController(core *vCore.XrayCore, apiClient *panel.ClientV1, info *panel.NodeInfo, protocolIndex int, isPrimaryReporter bool) *IPsecController {
	// xrayTag matches the panel routing rule format: "type:nodeId" (e.g. "ikev2:28", "l2tp:28")
	xrayTag := info.Protocol.Type + ":" + strconv.Itoa(info.Id)
	return &IPsecController{
		tag:               generateIPsecTag(info),
		xrayTag:           xrayTag,
		info:              info,
		apiClient:         apiClient,
		protocolIndex:     protocolIndex,
		isPrimaryReporter: isPrimaryReporter,
		xrayCore:          core,
	}
}

func generateIPsecTag(info *panel.NodeInfo) string {
	return "ipsec-" + strconv.Itoa(info.Id) + "-" + strconv.Itoa(info.Protocol.Port)
}

// Start starts the IPsec controller.
func (c *IPsecController) Start() error {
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

	// Create limiter
	c.limiter = limiter.AddLimiter(c.info.Type, c.tag, users, aliveList, limiter.LimitsFromProtocol(c.info.Protocol))

	// Build IPsec config from panel protocol config
	cfg := vCore.IPsecConfig{
		Tag:        c.tag,
		Mode:       "ikev2",
		PSK:        "archnet-default-psk",
		AuthMethod: "eap-mschapv2",
	}

	if c.info.Type == "l2tp" {
		cfg.Mode = "l2tp"
	}

	if c.info.Protocol != nil {
		if c.info.Protocol.IPsecPSK != "" {
			cfg.PSK = c.info.Protocol.IPsecPSK
		}
		if c.info.Protocol.L2TPSharedSecret != "" {
			cfg.L2TPSharedSecret = c.info.Protocol.L2TPSharedSecret
		}
		if c.info.Protocol.IPsecAuthMethod != "" {
			cfg.AuthMethod = c.info.Protocol.IPsecAuthMethod
		}
		// Cert configuration from panel
		cfg.Domain = c.info.Protocol.SNI
		cfg.CertMode = c.info.Protocol.CertMode
		cfg.CertFile = c.info.Protocol.CertFile
		cfg.KeyFile = c.info.Protocol.KeyFile
		if cfg.Mode != "l2tp" && cfg.CertMode != "" && cfg.CertMode != "none" {
			if certPath, keyPath, certErr := EnsureNodeCertificate(c.info, c.tag); certErr != nil {
				log.WithFields(log.Fields{"tag": c.tag, "cert_mode": cfg.CertMode, "err": certErr}).Warn("IPsec: EnsureNodeCertificate failed; falling back to IPsecCore setup")
			} else if certPath != "" && keyPath != "" {
				cfg.CertPath = certPath
				cfg.KeyPath = keyPath
			}
		}
		// Configurable IPsec params
		cfg.DNS = c.info.Protocol.IPsecDNS
		cfg.Subnet = c.info.Protocol.IPsecSubnet
		cfg.MTU = c.info.Protocol.IPsecMTU
	}

	// Create and start IPsec core
	c.ipsecCore = vCore.NewIPsecCore(cfg)
	c.ipsecCore.SetLimiter(c.limiter)
	c.ipsecCore.SetAliveList(aliveList)
	c.ipsecCore.DropICMPUnreachable = c.info.Protocol.DropICMPUnreachable

	if c.info.Protocol.EnableTProxy {
		tproxyPort, err := addTProxyInbound(c.xrayCore, c.xrayTag, c.info.Protocol.TProxyPort)
		if err != nil { return err }
		c.ipsecCore.SetTProxyConfig(
			tproxyPort,
			c.info.Protocol.TProxySubnet,
			c.info.Protocol.TProxyBypassUDP,
			c.info.Protocol.DropICMPUnreachable,
		)
	}

	if err := c.ipsecCore.Start(); err != nil {
		return fmt.Errorf("failed to start IPsec core: %w", err)
	}

	// Add initial users
	c.ipsecCore.AddUsers(users)

	// Start background tasks
	c.startTasks()

	log.WithFields(log.Fields{
		"tag":       c.tag,
		"port":      c.info.Protocol.Port,
		"userCount": len(users),
	}).Info("IPsec controller started")

	return nil
}

// Close stops the IPsec controller.
func (c *IPsecController) Close() error {
	if c.userListMonitorPeriodic != nil {
		c.userListMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}
	// Remove Xray TPROXY inbound (uses xrayTag, not internal tag)
	if c.info.Protocol != nil && c.info.Protocol.EnableTProxy && c.xrayCore != nil {
		if err := c.xrayCore.RemoveInbound(c.xrayTag); err != nil {
			log.WithError(err).WithField("tag", c.xrayTag).Warn("Failed to remove Xray inbound")
		}
	}
	if c.ipsecCore != nil {
		c.ipsecCore.Stop()
	}
	limiter.DeleteLimiter(c.tag)
	log.WithField("tag", c.tag).Info("IPsec controller closed")
	return nil
}

func (c *IPsecController) startTasks() {
	// User list monitor
	c.userListMonitorPeriodic = &task.Task{
		Interval: time.Duration(c.info.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
	}
	_ = c.userListMonitorPeriodic.Start(false)

	// Traffic report
	c.userReportPeriodic = &task.Task{
		Interval: time.Duration(c.info.PushInterval) * time.Second,
		Execute:  c.reportTask,
	}
	_ = c.userReportPeriodic.Start(false)
}

func (c *IPsecController) userListMonitor() error {
	protoName := c.getIndexedProtocolName()
	newUsers, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("IPsec: Get user list failed")
		return nil
	}
	newAlive, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("IPsec: Get alive list failed")
		return nil
	}
	if newAlive != nil {
		c.limiter.SetAliveList(newAlive)
		if c.ipsecCore != nil {
			c.ipsecCore.SetAliveList(newAlive)
		}
	}
	if newUsers == nil {
		return nil // 304 Not Modified
	}

	deleted, added := diffUserList(c.userList, newUsers)
	genDel, genAdd, limDel, limAdd := splitTunnelUserDiff(deleted, added)
	if len(genDel) > 0 || len(genAdd) > 0 {
		c.ipsecCore.SyncUsers(genAdd, genDel)
		c.limiter.UpdateUser(c.tag, genAdd, genDel)
	}
	if len(limDel) > 0 || len(limAdd) > 0 {
		c.ipsecCore.UpdateUserLimits(limAdd)
		c.limiter.UpdateUser(c.tag, limAdd, limDel)
	}
	c.userList = newUsers

	if len(added)+len(deleted) != 0 {
		log.WithField("node", c.tag).
			Infof("IPsec: Deleted %d users, added %d users", len(deleted), len(added))
	}
	return nil
}

func (c *IPsecController) reportTask() error {
	// Get traffic
	trafficMap := c.ipsecCore.GetTrafficAndReset()
	var userTraffic []panel.UserTraffic
	for uid, traffic := range trafficMap {
		total := traffic.Upload + traffic.Download
		if total >= int64(c.info.TrafficReportThreshold) {
			userTraffic = append(userTraffic, panel.UserTraffic{
				UID:      uid,
				Upload:   traffic.Upload,
				Download: traffic.Download,
			})
		}
	}
	if len(userTraffic) > 0 {
		if err := c.apiClient.ReportUserTraffic(c.getIndexedProtocolName(), &userTraffic); err != nil {
			log.WithFields(log.Fields{"tag": c.tag, "err": err}).Info("IPsec: Report user traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("IPsec: Reported traffic for %d users", len(userTraffic))
		}
	}

	// Report online users
	onlineUsers := c.ipsecCore.GetOnlineUsers()
	protocolName := c.getIndexedProtocolName()
	if err := c.apiClient.ReportNodeOnlineUsers(protocolName, &onlineUsers); err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Info("IPsec: Report online users failed")
	}
	if c.isPrimaryReporter {
		CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
		if err != nil {
			log.Print(err)
		}
		_ = c.apiClient.ReportNodeStatus(&panel.NodeStatus{
			CPU:    CPU,
			Mem:    Mem,
			Disk:   Disk,
			Uptime: Uptime,
			PingMs: c.apiClient.GetLastApiLatency(),
		})
	}

	return nil
}

func (c *IPsecController) getIndexedProtocolName() string {
	return getIndexedProtocolName(c.info.Type, c.protocolIndex)
}
