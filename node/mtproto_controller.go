package node

import (
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/archnets/node/api/panel"
	"github.com/archnets/node/common/serverstatus"
	"github.com/archnets/node/common/task"
	vCore "github.com/archnets/node/core"
	"github.com/archnets/node/limiter"
	log "github.com/sirupsen/logrus"
)

// MTProtoController manages Telegram MTProto (mtg-multi) protocol nodes.
type MTProtoController struct {
	tag         string // internal tag for limiter/config dir (e.g. "mtproto-28-443")
	info        *panel.NodeInfo
	apiClient   *panel.ClientV1
	mtprotoCore *vCore.MTProtoCore
	limiter     *limiter.Limiter

	userList                []panel.UserInfo
	userListMonitorPeriodic *task.Task
	userReportPeriodic      *task.Task
	protocolIndex           int
	isPrimaryReporter       bool
}

// NewMTProtoController creates a new MTProto controller.
func NewMTProtoController(apiClient *panel.ClientV1, info *panel.NodeInfo, protocolIndex int, isPrimaryReporter bool) *MTProtoController {
	return &MTProtoController{
		tag:               generateMTProtoTag(info),
		info:              info,
		apiClient:         apiClient,
		protocolIndex:     protocolIndex,
		isPrimaryReporter: isPrimaryReporter,
	}
}

func generateMTProtoTag(info *panel.NodeInfo) string {
	return "mtproto-" + strconv.Itoa(info.Id) + "-" + strconv.Itoa(info.Protocol.Port)
}

// Start starts the MTProto controller.
func (c *MTProtoController) Start() error {
	protoName := c.getIndexedProtocolName()
	users, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithError(err).Warn("Failed to fetch initial user list, starting with empty list")
		users = []panel.UserInfo{}
	}
	c.userList = users

	aliveList, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithError(err).Warn("Failed to get alive list")
		aliveList = make(map[int]int)
	}

	c.limiter = limiter.AddLimiter(c.info.Type, c.tag, users, aliveList, limiter.LimitsFromProtocol(c.info.Protocol))

	proto := c.info.Protocol
	cfg := vCore.MTProtoConfig{
		Tag:           c.tag,
		Port:          proto.Port,
		ListenIP:      proto.ListenIP,
		FakeTLSDomain: proto.MTProtoFakeTLSDomain,
		AdTag:         proto.MTProtoAdTag,
		PublicIP:      proto.MTProtoPublicIP,
		RegisterKey:   proto.MTProtoRegisterKey,
		WorkDir:       filepath.Join("/etc/archnet/mtproto", c.tag),
	}
	c.mtprotoCore = vCore.NewMTProtoCore(cfg)
	c.mtprotoCore.SetLimiter(c.limiter)
	c.mtprotoCore.SetAliveList(aliveList)

	if err := c.mtprotoCore.Start(); err != nil {
		limiter.DeleteLimiter(c.tag)
		return fmt.Errorf("failed to start MTProto core: %w", err)
	}

	c.mtprotoCore.AddUsers(users)
	c.startTasks()

	log.WithFields(log.Fields{
		"tag":       c.tag,
		"port":      proto.Port,
		"userCount": len(users),
	}).Info("MTProto controller started")
	return nil
}

// Close stops the MTProto controller.
func (c *MTProtoController) Close() error {
	if c.userListMonitorPeriodic != nil {
		c.userListMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}
	if c.mtprotoCore != nil {
		c.mtprotoCore.Stop()
	}
	limiter.DeleteLimiter(c.tag)
	log.WithField("tag", c.tag).Info("MTProto controller closed")
	return nil
}

func (c *MTProtoController) startTasks() {
	c.userListMonitorPeriodic = &task.Task{
		Interval: time.Duration(c.info.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
	}
	_ = c.userListMonitorPeriodic.Start(false)

	c.userReportPeriodic = &task.Task{
		Interval: time.Duration(c.info.PushInterval) * time.Second,
		Execute:  c.reportTask,
	}
	_ = c.userReportPeriodic.Start(false)
}

func (c *MTProtoController) userListMonitor() error {
	protoName := c.getIndexedProtocolName()
	newUsers, err := c.apiClient.GetUserList(protoName)
	if err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("MTProto: Get user list failed")
		return nil
	}
	newAlive, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("MTProto: Get alive list failed")
		return nil
	}
	if newAlive != nil {
		c.limiter.SetAliveList(newAlive)
		if c.mtprotoCore != nil {
			c.mtprotoCore.SetAliveList(newAlive)
		}
	}
	if newUsers == nil {
		return nil // 304 Not Modified
	}

	deleted, added := diffUserList(c.userList, newUsers)
	genDel, genAdd, limDel, limAdd := splitTunnelUserDiff(deleted, added)
	if len(genDel) > 0 || len(genAdd) > 0 {
		c.mtprotoCore.SyncUsers(genAdd, genDel)
		c.limiter.UpdateUser(c.tag, genAdd, genDel)
	}
	if len(limDel) > 0 || len(limAdd) > 0 {
		c.mtprotoCore.UpdateUserLimits(limAdd)
		c.limiter.UpdateUser(c.tag, limAdd, limDel)
	}
	c.userList = newUsers

	if len(added)+len(deleted) != 0 {
		log.WithField("node", c.tag).
			Infof("MTProto: Deleted %d users, added %d users", len(deleted), len(added))
	}
	return nil
}

func (c *MTProtoController) reportTask() error {
	trafficMap := c.mtprotoCore.GetTrafficAndReset()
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
			log.WithFields(log.Fields{"tag": c.tag, "err": err}).Info("MTProto: Report user traffic failed")
		} else {
			log.WithField("node", c.tag).Infof("MTProto: Reported traffic for %d users", len(userTraffic))
		}
	}

	onlineUsers := c.mtprotoCore.GetOnlineUsers()
	protocolName := c.getIndexedProtocolName()
	if err := c.apiClient.ReportNodeOnlineUsers(protocolName, &onlineUsers); err != nil {
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Info("MTProto: Report online users failed")
	}
	if c.isPrimaryReporter {
		cpu, mem, disk, uptime, err := serverstatus.GetSystemInfo()
		if err != nil {
			log.Print(err)
		}
		_ = c.apiClient.ReportNodeStatus(&panel.NodeStatus{
			CPU:    cpu,
			Mem:    mem,
			Disk:   disk,
			Uptime: uptime,
			PingMs: c.apiClient.GetLastApiLatency(),
		})
	}

	return nil
}

func (c *MTProtoController) getIndexedProtocolName() string {
	return getIndexedProtocolName(c.info.Type, c.protocolIndex)
}
