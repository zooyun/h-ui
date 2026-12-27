package service

import (
	"errors"
	"fmt"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
	"h-ui/dao"
	"h-ui/model/bo"
	"h-ui/model/constant"
	"h-ui/proxy"
	"h-ui/util"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func Hysteria2Auth(conPass string) (int64, string, error) {
	if !Hysteria2IsRunning() {
		return 0, "", errors.New("hysteria2 is not running")
	}

	now := time.Now().UnixMilli()
	account, err := dao.GetAccount("con_pass = ? and deleted = 0 and (quota < 0 or quota > download + upload) and ? < expire_time and ? > kick_util_time", conPass, now, now)
	if err != nil {
		return 0, "", err
	}

	// 限制设备数
	onlineUsers, err := Hysteria2Online()
	if err != nil {
		return 0, "", err
	}
	device, exist := onlineUsers[*account.Username]
	if exist && *account.DeviceNo <= device {
		return 0, "", errors.New("device limited")
	}

	return *account.Id, *account.Username, nil
}

func Hysteria2Online() (map[string]int64, error) {
	if !Hysteria2IsRunning() {
		return map[string]int64{}, nil
	}
	apiPort, err := GetHysteria2ApiPort()
	if err != nil {
		return nil, errors.New("get hysteria2 apiPort err")
	}
	jwtSecretConfig, err := dao.GetConfig("key = ?", constant.JwtSecret)
	if err != nil {
		return nil, err
	}
	onlineUsers, err := proxy.NewHysteria2Api(apiPort).OnlineUsers(*jwtSecretConfig.Value)
	if err != nil {
		return nil, err
	}
	return onlineUsers, nil
}

func Hysteria2Kick(ids []int64, kickUtilTime int64) error {
	if !Hysteria2IsRunning() {
		return errors.New("hysteria2 is not running")
	}
	if err := dao.UpdateAccount(ids, map[string]interface{}{"kick_util_time": kickUtilTime}); err != nil {
		return err
	}

	accounts, err := dao.ListAccount("id in ?", ids)
	if err != nil {
		return err
	}
	var keys []string
	for _, item := range accounts {
		keys = append(keys, *item.Username)
	}
	apiPort, err := GetHysteria2ApiPort()
	if err != nil {
		return errors.New("get hysteria2 apiPort err")
	}
	jwtSecretConfig, err := dao.GetConfig("key = ?", constant.JwtSecret)
	if err != nil {
		return err
	}
	if err = proxy.NewHysteria2Api(apiPort).KickUsers(keys, *jwtSecretConfig.Value); err != nil {
		return err
	}
	return nil
}

func Hysteria2SubscribeUrl(accountId int64, protocol string, host string) (string, error) {
	account, err := dao.GetAccount("id = ?", accountId)
	if err != nil {
		return "", err
	}
	config, err := dao.GetConfig("key = ?", constant.HUIWebContext)
	if err != nil {
		return "", err
	}
	webContext := ""
	if config.Value != nil && *config.Value != "/" && strings.HasPrefix(*config.Value, "/") {
		webContext = *config.Value
	}
	return fmt.Sprintf("%s//%s%s/hui/%s", protocol, host, webContext, url.QueryEscape(*account.ConPass)), nil
}

// getOptionalConfigValue reads an optional config key. Missing rows (for
// example a database created before the key was seeded) yield "" instead of
// failing subscription generation.
func getOptionalConfigValue(key string) string {
	config, err := dao.GetConfig("key = ?", key)
	if err != nil {
		logrus.Warnf("get optional config %s err: %v", key, err)
		return ""
	}
	if config.Value == nil {
		return ""
	}
	return strings.TrimSpace(*config.Value)
}

// resolveHysteria2SNI prefers the first ACME domain and falls back to the
// HYSTERIA2_CONFIG_SNI value (used when TLS certs are configured manually).
func resolveHysteria2SNI(cfg bo.Hysteria2ServerConfig, fallback string) string {
	if cfg.ACME != nil && len(cfg.ACME.Domains) > 0 && strings.TrimSpace(cfg.ACME.Domains[0]) != "" {
		return strings.TrimSpace(cfg.ACME.Domains[0])
	}
	return strings.TrimSpace(fallback)
}

// parseHopInterval returns an int for a fixed interval in seconds, the
// original string for a range such as "10-30", and nil when unset.
func parseHopInterval(value string) interface{} {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		return seconds
	}
	return value
}

// applyHysteria2SubscribeFields fills the Clash/Shadowrocket subscription
// fields derived from the server config: obfs (salamander/gecko), SNI,
// hop-interval and ALPN.
func applyHysteria2SubscribeFields(h *bo.Hysteria2, cfg bo.Hysteria2ServerConfig, clientType string, hopInterval string, sniFallback string) {
	h.Alpn = []string{"h3"}
	if sni := resolveHysteria2SNI(cfg, sniFallback); sni != "" {
		h.Sni = sni
	}
	if interval := parseHopInterval(hopInterval); interval != nil {
		h.HopInterval = interval
	}
	if cfg.Obfs == nil || cfg.Obfs.Type == nil {
		return
	}
	switch *cfg.Obfs.Type {
	case "salamander":
		if cfg.Obfs.Salamander != nil && cfg.Obfs.Salamander.Password != nil && *cfg.Obfs.Salamander.Password != "" {
			if clientType == constant.Shadowrocket {
				h.Obfs = *cfg.Obfs.Salamander.Password
			} else {
				h.Obfs = "salamander"
				h.ObfsPassword = *cfg.Obfs.Salamander.Password
			}
		}
	case "gecko":
		if cfg.Obfs.Gecko != nil && cfg.Obfs.Gecko.Password != nil && *cfg.Obfs.Gecko.Password != "" {
			h.Obfs = "gecko"
			h.ObfsPassword = *cfg.Obfs.Gecko.Password
			if cfg.Obfs.Gecko.MinPacketSize != nil {
				h.ObfsMinPacketSize = *cfg.Obfs.Gecko.MinPacketSize
			}
			if cfg.Obfs.Gecko.MaxPacketSize != nil {
				h.ObfsMaxPacketSize = *cfg.Obfs.Gecko.MaxPacketSize
			}
		}
	}
}

// hysteria2ObfsURLParams renders the obfs query parameters for a
// hysteria2:// URL. Gecko packet sizes use the minPacketSize/maxPacketSize
// parameter names understood by v2rayN-style clients.
func hysteria2ObfsURLParams(cfg bo.Hysteria2ServerConfig) string {
	if cfg.Obfs == nil || cfg.Obfs.Type == nil {
		return ""
	}
	switch *cfg.Obfs.Type {
	case "salamander":
		if cfg.Obfs.Salamander != nil && cfg.Obfs.Salamander.Password != nil && *cfg.Obfs.Salamander.Password != "" {
			return fmt.Sprintf("&obfs=salamander&obfs-password=%s", url.QueryEscape(*cfg.Obfs.Salamander.Password))
		}
	case "gecko":
		if cfg.Obfs.Gecko != nil && cfg.Obfs.Gecko.Password != nil && *cfg.Obfs.Gecko.Password != "" {
			params := fmt.Sprintf("&obfs=gecko&obfs-password=%s", url.QueryEscape(*cfg.Obfs.Gecko.Password))
			if cfg.Obfs.Gecko.MinPacketSize != nil {
				params += fmt.Sprintf("&minPacketSize=%d", *cfg.Obfs.Gecko.MinPacketSize)
			}
			if cfg.Obfs.Gecko.MaxPacketSize != nil {
				params += fmt.Sprintf("&maxPacketSize=%d", *cfg.Obfs.Gecko.MaxPacketSize)
			}
			return params
		}
	}
	return ""
}

func hysteria2SNIURLParams(cfg bo.Hysteria2ServerConfig, fallback string) string {
	sni := resolveHysteria2SNI(cfg, fallback)
	if sni == "" {
		return ""
	}
	// peer is the Shadowrocket alias for sni.
	return fmt.Sprintf("&sni=%s&peer=%s", url.QueryEscape(sni), url.QueryEscape(sni))
}

func Hysteria2Subscribe(conPass string, clientType string, host string) (string, string, error) {
	hysteria2Config, err := GetHysteria2Config()
	if err != nil {
		return "", "", err
	}
	if hysteria2Config.Listen == nil || *hysteria2Config.Listen == "" {
		return "", "", errors.New("hysteria2 config is empty")
	}

	account, err := dao.GetAccount("con_pass = ?", conPass)
	if err != nil {
		return "", "", err
	}

	hysteria2Name := "hysteria2"
	hysteria2ConfigRemark, err := dao.GetConfig("key = ?", constant.Hysteria2ConfigRemark)
	if err != nil {
		return "", "", err
	}
	if *hysteria2ConfigRemark.Value != "" {
		hysteria2Name = *hysteria2ConfigRemark.Value
	}

	hysteria2ConfigPortHopping, err := dao.GetConfig("key = ?", constant.Hysteria2ConfigPortHopping)
	if err != nil {
		return "", "", err
	}

	userInfo := ""
	configStr := ""
	if clientType == constant.Shadowrocket || clientType == constant.Clash {
		userInfo = fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d",
			*account.Upload,
			*account.Download,
			*account.Quota,
			*account.ExpireTime/1000)

		hysteria2 := bo.Hysteria2{
			Name:     hysteria2Name,
			Type:     "hysteria2",
			Server:   strings.Split(host, ":")[0],
			Port:     strings.Split(*hysteria2Config.Listen, ":")[1],
			Ports:    *hysteria2ConfigPortHopping.Value,
			Password: conPass,
		}

		if hysteria2Config.Bandwidth != nil {
			if hysteria2Config.Bandwidth.Up != nil &&
				*hysteria2Config.Bandwidth.Up != "" {
				hysteria2.Up = *hysteria2Config.Bandwidth.Up
			}
			if hysteria2Config.Bandwidth.Down != nil &&
				*hysteria2Config.Bandwidth.Down != "" {
				hysteria2.Down = *hysteria2Config.Bandwidth.Down
			}
		}

		applyHysteria2SubscribeFields(&hysteria2, hysteria2Config, clientType,
			getOptionalConfigValue(constant.Hysteria2ConfigHopInterval),
			getOptionalConfigValue(constant.Hysteria2ConfigSNI))

		hysteria2.SkipCertVerify = false

		proxyGroup := bo.ProxyGroup{
			Name:    "PROXY",
			Type:    "select",
			Proxies: []string{hysteria2Name},
		}

		clashConfig := bo.ClashConfig{
			ProxyGroups: []bo.ProxyGroup{
				proxyGroup,
			},
			Proxies: []interface{}{hysteria2},
		}
		clashConfigYaml, err := yaml.Marshal(&clashConfig)
		if err != nil {
			return "", "", err
		}
		configStr = string(clashConfigYaml)
		if clientType == constant.Clash {
			clashExtension, err := GetConfig(constant.ClashExtension)
			if err != nil {
				return "", "", err
			}
			if clashExtension.Value != nil && *clashExtension.Value != "" {
				configStr = fmt.Sprintf("%s%s", configStr, *clashExtension.Value)
			}
		}
	} else if clientType == constant.V2rayN {
		hysteria2Url, err := Hysteria2Url(*account.Id, strings.Split(host, ":")[0])
		if err != nil {
			return "", "", err
		}
		configStr = hysteria2Url
	}

	return userInfo, configStr, nil
}

func Hysteria2Url(accountId int64, hostname string) (string, error) {
	hysteria2Config, err := GetHysteria2Config()
	if err != nil {
		return "", err
	}
	if hysteria2Config.Listen == nil || *hysteria2Config.Listen == "" {
		return "", errors.New("hysteria2 config is empty")
	}

	account, err := dao.GetAccount("id = ?", accountId)
	if err != nil {
		return "", err
	}

	urlConfig := hysteria2ObfsURLParams(hysteria2Config)
	urlConfig += hysteria2SNIURLParams(hysteria2Config, getOptionalConfigValue(constant.Hysteria2ConfigSNI))

	urlConfig += "&insecure=0&alpn=h3"

	if hysteria2Config.Ech != nil && hysteria2Config.Ech.KeyPath != "" {
		echConfigList, err := util.ReadEchConfigList(hysteria2Config.Ech.KeyPath)
		if err != nil {
			logrus.Warnf("read ECH config list err: %v", err)
		} else {
			urlConfig += fmt.Sprintf("&ech=%s", url.QueryEscape(echConfigList))
		}
	}

	if hysteria2Config.Bandwidth != nil &&
		hysteria2Config.Bandwidth.Down != nil &&
		*hysteria2Config.Bandwidth.Down != "" {
		// shadowrocket
		urlConfig += fmt.Sprintf("&downmbps=%s", url.PathEscape(*hysteria2Config.Bandwidth.Down))
	}

	hysteria2ConfigPortHopping, err := dao.GetConfig("key = ?", constant.Hysteria2ConfigPortHopping)
	if err != nil {
		return "", err
	}
	if *hysteria2ConfigPortHopping.Value != "" {
		// shadowrocket
		urlConfig += fmt.Sprintf("&mport=%s", *hysteria2ConfigPortHopping.Value)
	}

	if hopInterval := getOptionalConfigValue(constant.Hysteria2ConfigHopInterval); hopInterval != "" {
		urlConfig += fmt.Sprintf("&hop-interval=%s", url.QueryEscape(hopInterval))
	}

	hysteria2ConfigRemark, err := dao.GetConfig("key = ?", constant.Hysteria2ConfigRemark)
	if err != nil {
		return "", err
	}
	if *hysteria2ConfigRemark.Value != "" {
		urlConfig += fmt.Sprintf("#%s", *hysteria2ConfigRemark.Value)
	}
	if urlConfig != "" {
		urlConfig = "/?" + strings.TrimPrefix(urlConfig, "&")
	}
	return fmt.Sprintf("hysteria2://%s@%s%s", *account.ConPass, hostname, *hysteria2Config.Listen) + urlConfig, nil
}
