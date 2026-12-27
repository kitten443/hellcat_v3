// Package parser converts proxy share links (vless://, vmess://, ss://, ...)
// into outbound configurations understood by Xray-core.
package parser

import "encoding/json"

// OutboundConfig is a single Xray outbound plus its transport settings.
// One instance of Xray is started per outbound, exposing a local SOCKS proxy.
type OutboundConfig struct {
	Tag           string         `json:"tag"`
	Protocol      string         `json:"protocol"`
	Mux           MuxConfig      `json:"mux"`
	Settings      interface{}    `json:"settings"`
	StreamSetting *StreamSetting `json:"streamSettings,omitempty"`
}

// MuxConfig is the legacy top-level mux object. Xray 26.12.22 reads the native
// mux from settings.multiplex instead; config generation chooses the right
// location based on the installed Xray version.
type MuxConfig struct {
	Enabled     bool `json:"enabled"`
	Concurrency int  `json:"concurrency"`
}

// StreamSetting mirrors the subset of Xray streamSettings that share links can
// express.
type StreamSetting struct {
	// Method is the modern Xray transport field. It is emitted for transports
	// introduced after Xray 26 (XDRIVE, MASQUE); Network is kept for
	// compatibility, and Xray gives Method precedence when both are set.
	Method              string                  `json:"method,omitempty"`
	Network             string                  `json:"network"`
	Security            string                  `json:"security"`
	TlsSettings         *TlsConfig              `json:"tlsSettings,omitempty"`
	RealitySettings     *RealityConfig          `json:"realitySettings,omitempty"`
	WsSettings          *WsConfig               `json:"wsSettings,omitempty"`
	GRPCSettings        *GRPCConfig             `json:"grpcSettings,omitempty"`
	XhttpSettings       *XhttpConfig            `json:"xhttpSettings,omitempty"`
	HttpUpgradeSettings *HttpUpgradeConfig      `json:"httpupgradeSettings,omitempty"`
	TCPSettings         *TCPConfig              `json:"tcpSettings,omitempty"`
	HysteriaSettings    *HysteriaStreamSettings `json:"hysteriaSettings,omitempty"`
	XdriveSettings      *XdriveConfig           `json:"xdriveSettings,omitempty"`
	MasqueSettings      *MasqueConfig           `json:"masqueSettings,omitempty"`
	FinalMask           json.RawMessage         `json:"finalmask,omitempty"`
	SocketOpt           SocketOpt               `json:"sockopt"`
}

type TlsConfig struct {
	ServerName           string   `json:"serverName,omitempty"`
	AllowInsecure        bool     `json:"allowInsecure,omitempty"`
	Alpn                 []string `json:"alpn,omitempty"`
	Fingerprint          string   `json:"fingerprint,omitempty"`
	PinnedPeerCertSha256 string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string   `json:"verifyPeerCertByName,omitempty"`
	EchConfigList        string   `json:"echConfigList,omitempty"`
}

type RealityConfig struct {
	ServerName    string `json:"serverName,omitempty"`
	PublicKey     string `json:"publicKey"`
	ShortId       string `json:"shortId,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	SpiderX       string `json:"spiderX,omitempty"`
	Mldsa65Verify string `json:"mldsa65Verify,omitempty"`
}

type WsConfig struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}

type GRPCConfig struct {
	ServiceName string `json:"serviceName,omitempty"`
	Authority   string `json:"authority,omitempty"`
	MultiMode   bool   `json:"multiMode,omitempty"`
}

type XhttpConfig struct {
	Mode  string          `json:"mode,omitempty"`
	Path  string          `json:"path,omitempty"`
	Host  string          `json:"host,omitempty"`
	Extra json.RawMessage `json:"extra,omitempty"`
}

type HttpUpgradeConfig struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}

// TCPConfig carries the legacy HTTP header obfuscation used by some
// `headerType=http` links.
type TCPConfig struct {
	Header *TCPHeader `json:"header,omitempty"`
}

type TCPHeader struct {
	Type    string          `json:"type"`
	Request *TCPHTTPRequest `json:"request,omitempty"`
}

type TCPHTTPRequest struct {
	Version string              `json:"version,omitempty"`
	Method  string              `json:"method,omitempty"`
	Path    []string            `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}

// HysteriaStreamSettings is Xray's `streamSettings.hysteriaSettings`.
// Xray only implements Hysteria 2, so Version is always 2.
type HysteriaStreamSettings struct {
	Version        int    `json:"version"`
	Auth           string `json:"auth,omitempty"`
	UdpIdleTimeout int    `json:"udpIdleTimeout,omitempty"`
}

// HysteriaClientSettings is Xray's `settings` object for the hysteria
// outbound.
type HysteriaClientSettings struct {
	Version int    `json:"version"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// XdriveConfig is Xray's `streamSettings.xdriveSettings`. XDRIVE carries a
// VLESS stream through files in shared storage instead of a direct connection.
// Xray requires VLESS Encryption and an enabled Mux for outbound XDRIVE.
type XdriveConfig struct {
	Service           string          `json:"service,omitempty"`
	RemoteFolder      string          `json:"remoteFolder,omitempty"`
	Secrets           []string        `json:"secrets,omitempty"`
	Template          json.RawMessage `json:"template,omitempty"`
	S3                *XdriveS3Config `json:"s3,omitempty"`
	SegmentBytes      uint32          `json:"segmentBytes,omitempty"`
	FlushIntervalMs   uint32          `json:"flushIntervalMs,omitempty"`
	PollIntervalMs    uint32          `json:"pollIntervalMs,omitempty"`
	MaxPollIntervalMs uint32          `json:"maxPollIntervalMs,omitempty"`
	SessionTTLSeconds uint32          `json:"sessionTtlSeconds,omitempty"`
	Concurrency       uint32          `json:"concurrency,omitempty"`
	EagerWindowMs     uint32          `json:"eagerWindowMs,omitempty"`
	HoleTimeoutMs     uint32          `json:"holeTimeoutMs,omitempty"`
	Xmux              json.RawMessage `json:"xmux,omitempty"`
}

// XdriveS3Config is Xray's `xdriveSettings.s3` object.
type XdriveS3Config struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	PathStyle *bool  `json:"pathStyle,omitempty"`
}

// MasqueConfig is Xray's `streamSettings.masqueSettings`. The inbound only
// reads Path; the outbound also uses Host, User, Pass, Headers, Warp and Xmux.
type MasqueConfig struct {
	Host    string            `json:"host,omitempty"`
	Path    string            `json:"path,omitempty"`
	User    string            `json:"user,omitempty"`
	Pass    string            `json:"pass,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Warp    json.RawMessage   `json:"warp,omitempty"`
	Xmux    json.RawMessage   `json:"xmux,omitempty"`
}

// MasqueClientSettings is Xray's `settings` object for the MASQUE outbound.
type MasqueClientSettings struct {
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	RemoteDNS []string `json:"remoteDNS,omitempty"`
}

type SocketOpt struct {
	DomainStrategy string         `json:"domainStrategy"`
	HappyEyeballs  *HappyEyeballs `json:"happyEyeballs,omitempty"`
}

type HappyEyeballs struct {
	Interleave       int  `json:"interleave"`
	MaxConcurrentTry int  `json:"maxConcurrentTry"`
	PrioritizeIPv6   bool `json:"prioritizeIPv6"`
	TryDelayMs       int  `json:"tryDelayMs"`
}

// VlessSettings is the flat VLESS outbound object used by current Xray. Xray
// 26.12 removed the legacy "vnext" wrapper, so the parser always emits this
// form. Multiplex is the native VLESS multiplexer introduced in 26.12.
type VlessSettings struct {
	Address    string             `json:"address"`
	Port       int                `json:"port"`
	Id         string             `json:"id"`
	Flow       string             `json:"flow,omitempty"`
	Encryption string             `json:"encryption,omitempty"`
	Level      int                `json:"level"`
	Multiplex  *MultiplexSettings `json:"multiplex,omitempty"`
}

// VMessSettings is the flat VMess outbound object used by current Xray.
// VMess AEAD has no alterId anymore.
type VMessSettings struct {
	Address   string             `json:"address"`
	Port      int                `json:"port"`
	Id        string             `json:"id"`
	Security  string             `json:"security,omitempty"`
	Level     int                `json:"level,omitempty"`
	Multiplex *MultiplexSettings `json:"multiplex,omitempty"`
}

// MultiplexSettings is Xray's native VLESS/VMess multiplexer configuration.
// Current Xray reads it from "settings.multiplex"; the top-level "mux" object
// is ignored since 26.12.22.
type MultiplexSettings struct {
	MaxInnerConns     int    `json:"maxInnerConns,omitempty"`
	XudpMaxInnerConns int    `json:"xudpMaxInnerConns,omitempty"`
	XudpProxyUDP443   string `json:"xudpProxyUDP443,omitempty"`
	MaxReuseTimes     int    `json:"maxReuseTimes,omitempty"`
	XudpMaxReuseTimes int    `json:"xudpMaxReuseTimes,omitempty"`
}

// ShadowsocksSettings is Xray's flat Shadowsocks outbound object. Current Xray
// removed the legacy "servers" wrapper.
type ShadowsocksSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

// TrojanSettings is Xray's flat Trojan outbound object. Current Xray removed
// the legacy "servers" wrapper.
type TrojanSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Password string `json:"password"`
}
