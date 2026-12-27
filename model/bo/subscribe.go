package bo

type Hysteria2 struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Server string `yaml:"server"`
	Port   string `yaml:"port"`
	Ports  string `yaml:"ports,omitempty"`
	// HopInterval is an int (fixed seconds) or a string range such as "10-30".
	HopInterval  interface{} `yaml:"hop-interval,omitempty"`
	Password     string      `yaml:"password"`
	Up           string      `yaml:"up,omitempty"`
	Down         string      `yaml:"down,omitempty"`
	Obfs         string      `yaml:"obfs,omitempty"`
	ObfsPassword string      `yaml:"obfs-password,omitempty"`
	// Gecko only (mihomo field names).
	ObfsMinPacketSize uint64   `yaml:"obfs-min-packet-size,omitempty"`
	ObfsMaxPacketSize uint64   `yaml:"obfs-max-packet-size,omitempty"`
	Sni               string   `yaml:"sni,omitempty"`
	Alpn              []string `yaml:"alpn,omitempty"`
	SkipCertVerify    bool     `yaml:"skip-cert-verify,omitempty"`
}

type ProxyGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

type ClashConfig struct {
	Proxies     []interface{} `yaml:"proxies"`
	ProxyGroups []ProxyGroup  `yaml:"proxy-groups"`
}
