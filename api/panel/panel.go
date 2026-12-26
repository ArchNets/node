package panel

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/archnets/node/conf"
	"github.com/go-resty/resty/v2"
)

type ClientV1 struct {
	Client    *resty.Client
	APIHost   string
	SecretKey string
	NodeType  string
	NodeId    int
	userEtags map[string]string
	userMu    sync.RWMutex
	userLists map[string]*UserListBody
	AliveMap      *AliveMap
	lastLatencyMs int
}

type ClientV2 struct {
	Client           *resty.Client
	APIHost          string
	SecretKey        string
	ServerId         int
	ServerConfigEtag string
	responseBodyHash string
}

func NewClientV1(c *conf.NodeApiConfig) (*ClientV1, error) {
	client := resty.New()
	client.SetRetryCount(0)
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(30 * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			logrus.Error(v.Err)
		}
	})
	client.SetBaseURL(c.APIHost)
	// Check node type
	c.NodeType = strings.ToLower(c.NodeType)
	// What changed: Whitelisted "socks" and "http" node types in NodeType switch.
	// Why: Allows ClientV1 initialization when connecting to panel nodes configured as SOCKS or HTTP proxies.
	switch c.NodeType {
	case
		"vmess",
		"trojan",
		"shadowsocks",
		"tuic",
		"hysteria",
		"hysteria2",
		"masque",
		"anytls",
		"vless",
		"ssh",
		"shadowtls",
		"wireguard",
		"amneziawg",
		"ikev2",
		"l2tp",
		"ipsec",
		"openvpn",
		"mtproto",
		"socks",
		"http":
	default:
		return nil, fmt.Errorf("unsupported Node type: %s", c.NodeType)
	}
	// set params
	client.SetQueryParams(map[string]string{
		"protocol":   c.NodeType,
		"server_id":  strconv.Itoa(c.NodeID),
		"secret_key": c.SecretKey,
	})
	return &ClientV1{
		Client:    client,
		SecretKey: c.SecretKey,
		APIHost:   c.APIHost,
		NodeType:  c.NodeType,
		NodeId:    c.NodeID,
		userEtags: make(map[string]string),
		userLists: make(map[string]*UserListBody),
		AliveMap:  &AliveMap{Alive: make(map[int]int)},
	}, nil
}

func NewClientV2(c *conf.ServerApiConfig) *ClientV2 {
	client := resty.New()
	client.SetRetryCount(0)
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(30 * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			logrus.Error(v.Err)
		}
	})
	client.SetBaseURL(c.ApiHost)
	client.SetQueryParams(map[string]string{
		"secret_key": c.SecretKey,
	})
	return &ClientV2{
		Client:    client,
		APIHost:   c.ApiHost,
		SecretKey: c.SecretKey,
		ServerId:  c.ServerId,
	}
}
