package parser

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// ParseMasque converts a masque:// link into Xray's MASQUE CONNECT-IP
// outbound. MASQUE is a separate protocol (not a VLESS transport): it builds an
// IP tunnel over HTTP/3 or HTTP/2 and must use TLS.
//
// HellCat's link format:
//
//	masque://USER:PASS@ADDRESS:PORT?alpn=h3&sni=example.com#tag
//
// Optional parameters: host (the :authority value), path, remoteDNS,
// headers (JSON object), warp (JSON object for Cloudflare WARP), pcs, vcn,
// ech, fp and xmux (JSON object). There is no official share-link format for
// MASQUE yet, so the fields mirror Xray's masqueSettings.
func ParseMasque(rawURL string) (*OutboundConfig, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid MASQUE URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "masque") {
		return nil, fmt.Errorf("not a masque:// link")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("MASQUE: %w", err)
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, fmt.Errorf("MASQUE: %w", err)
	}

	q := u.Query()
	security := strings.ToLower(queryValue(q, "security"))
	if security == "" {
		security = "tls"
	}
	if security != "tls" {
		return nil, fmt.Errorf("MASQUE requires TLS security (got %q)", security)
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		if user == "" {
			return nil, fmt.Errorf("MASQUE: username is empty")
		}
		if pass == "" {
			return nil, fmt.Errorf("MASQUE: username and password must be set together")
		}
	}

	settings, err := parseMasqueSettings(q, user, pass)
	if err != nil {
		return nil, fmt.Errorf("MASQUE: %w", err)
	}
	remoteDNS, err := masqueRemoteDNS(q)
	if err != nil {
		return nil, fmt.Errorf("MASQUE: %w", err)
	}
	alpn, err := masqueALPN(q)
	if err != nil {
		return nil, fmt.Errorf("MASQUE: %w", err)
	}

	tls := &TlsConfig{
		ServerName:           deriveServerName(queryValue(q, "sni"), "", host),
		Alpn:                 alpn,
		Fingerprint:          defaultString(queryValue(q, "fp", "fingerprint"), "chrome"),
		PinnedPeerCertSha256: queryValue(q, "pcs", "pinnedPeerCertSha256"),
		VerifyPeerCertByName: queryValue(q, "vcn", "verifyPeerCertByName"),
		EchConfigList:        queryValue(q, "ech"),
		AllowInsecure:        boolValue(q, "allowInsecure", "insecure"),
	}
	if tls.PinnedPeerCertSha256 != "" || tls.VerifyPeerCertByName != "" {
		tls.AllowInsecure = false
	}

	stream := &StreamSetting{
		Method:         "masque",
		Network:        "masque",
		Security:       "tls",
		TlsSettings:    tls,
		MasqueSettings: settings,
		SocketOpt:      defaultSocketOpt(),
	}

	client := MasqueClientSettings{
		Address:   host,
		Port:      port,
		RemoteDNS: remoteDNS,
	}
	return newOutbound("masque", client, stream), nil
}

func parseMasqueSettings(q url.Values, user, pass string) (*MasqueConfig, error) {
	settings := &MasqueConfig{User: user, Pass: pass}

	if host := strings.TrimSpace(queryValue(q, "host", "authority")); host != "" {
		if strings.ContainsAny(host, " \t\r\n/") {
			return nil, fmt.Errorf("invalid host (authority) %q", host)
		}
		settings.Host = host
	}
	if path := queryValue(q, "path"); path != "" {
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("path must start with /")
		}
		settings.Path = path
	}

	if raw := queryValue(q, "headers"); raw != "" {
		decoded, err := decodeJSONParam(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid headers JSON: %w", err)
		}
		var headers map[string]string
		if err := json.Unmarshal(decoded, &headers); err != nil {
			return nil, fmt.Errorf("headers must be a JSON object with string values: %w", err)
		}
		for key := range headers {
			switch strings.ToLower(key) {
			case "host", "capsule-protocol":
				return nil, fmt.Errorf("headers cannot contain %q", key)
			case "authorization":
				if user != "" || pass != "" {
					return nil, fmt.Errorf("headers cannot contain Authorization when user/pass are set")
				}
			}
		}
		settings.Headers = headers
	}

	if raw := queryValue(q, "warp"); raw != "" {
		if user != "" || pass != "" {
			return nil, fmt.Errorf("warp cannot be combined with user/pass")
		}
		decoded, err := decodeMasqueObject(raw, "warp")
		if err != nil {
			return nil, err
		}
		var warp struct {
			PrivateKey string   `json:"privateKey"`
			PublicKey  string   `json:"publicKey"`
			Address    []string `json:"address"`
		}
		if err := json.Unmarshal(decoded, &warp); err != nil {
			return nil, fmt.Errorf("invalid warp settings: %w", err)
		}
		if warp.PrivateKey == "" || warp.PublicKey == "" || len(warp.Address) == 0 {
			return nil, fmt.Errorf("warp requires privateKey, publicKey and address")
		}
		settings.Warp = decoded
	}

	if raw := queryValue(q, "xmux"); raw != "" {
		decoded, err := decodeMasqueObject(raw, "xmux")
		if err != nil {
			return nil, err
		}
		settings.Xmux = decoded
	}

	return settings, nil
}

func masqueRemoteDNS(q url.Values) ([]string, error) {
	raw := queryValue(q, "remoteDNS", "remoteDns")
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, err := netip.ParseAddr(part); err != nil {
			return nil, fmt.Errorf("remoteDNS must contain IP addresses, got %q", part)
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("remoteDNS is empty")
	}
	return out, nil
}

func masqueALPN(q url.Values) ([]string, error) {
	values := alpnList(queryValue(q, "alpn"))
	alpn := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(value)
		switch value {
		case "h2", "h3":
			alpn = append(alpn, value)
		default:
			return nil, fmt.Errorf("only h2 and h3 ALPN values are supported (got %q)", value)
		}
	}
	return alpn, nil
}

func decodeMasqueObject(raw, label string) (json.RawMessage, error) {
	decoded, err := decodeJSONParam(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s JSON: %w", label, err)
	}
	trimmed := strings.TrimSpace(string(decoded))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, fmt.Errorf("%s must be a JSON object", label)
	}
	return decoded, nil
}
