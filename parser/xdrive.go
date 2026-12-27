package parser

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// parseVLESSXdrive builds a VLESS outbound that carries the stream over
// XDRIVE. Xray requires VLESS Encryption and Mux.Cool for every XDRIVE client,
// so the parser enforces both instead of writing a config Xray refuses to
// load.
//
// HellCat's XDRIVE links extend the usual VLESS URI:
//
//	vless://UUID@ADDRESS:PORT?type=xdrive&encryption=...&service=google-drive\
//	  &remoteFolder=FOLDER_ID&secrets=CLIENT_ID,CLIENT_SECRET,REFRESH_TOKEN
//
// There is no official share-link format for XDRIVE yet; the parameters mirror
// Xray's xdriveSettings.
func parseVLESSXdrive(q url.Values, params streamParams, host string, port int, uuid string) (*OutboundConfig, error) {
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		return nil, fmt.Errorf("VLESS: XDRIVE does not support flow %q", flow)
	}

	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" || strings.EqualFold(encryption, "none") {
		return nil, fmt.Errorf("VLESS: XDRIVE requires VLESS Encryption (encryption=mlkem768x25519plus....)")
	}
	if err := validateVLESSEncryption(encryption); err != nil {
		return nil, fmt.Errorf("VLESS: invalid XDRIVE encryption: %w", err)
	}

	xdrive, err := parseXdriveSettings(q)
	if err != nil {
		return nil, fmt.Errorf("VLESS: %w", err)
	}

	if params.Security == "" {
		// XDRIVE normally talks to a storage API over HTTPS. TLS is the useful
		// default because it applies SNI and the uTLS fingerprint; an explicit
		// security=none keeps the plain configuration for a local folder.
		params.Security = "tls"
	}
	params.Xdrive = xdrive

	stream, err := buildStreamSettings(params, host)
	if err != nil {
		return nil, fmt.Errorf("VLESS: %w", err)
	}

	// 26.12 moved multiplexing into the outbound settings. Keep the legacy
	// top-level mux as well: Xray 26.11 and older still require it for XDRIVE,
	// while 26.12 ignores it and uses settings.multiplex.
	multiplex := &MultiplexSettings{
		MaxInnerConns:     128,
		XudpMaxInnerConns: 128,
		XudpProxyUDP443:   "reject",
	}
	settings := VlessSettings{
		Address:    host,
		Port:       port,
		Id:         uuid,
		Encryption: encryption,
		Level:      8,
		Multiplex:  multiplex,
	}

	out := newOutbound("vless", settings, stream)
	out.Mux = MuxConfig{Enabled: true, Concurrency: 128}
	return out, nil
}

func parseXdriveSettings(q url.Values) (*XdriveConfig, error) {
	service := strings.ToLower(strings.TrimSpace(queryValue(q, "service")))
	service = strings.ReplaceAll(service, "_", "-")
	switch service {
	case "":
		service = "google-drive"
	case "google drive":
		service = "google-drive"
	case "google-drive", "local", "template", "s3":
	default:
		return nil, fmt.Errorf("unsupported XDRIVE service %q (expected google-drive, local, template or s3)", service)
	}

	folder := strings.TrimSpace(queryValue(q, "remoteFolder", "folder"))
	if folder == "" && service != "template" {
		return nil, fmt.Errorf("XDRIVE requires remoteFolder (folder ID for google-drive, path for local, prefix for s3)")
	}

	secrets := xdriveSecrets(q, service)
	switch service {
	case "google-drive":
		if len(secrets) != 3 || secrets[0] == "" || secrets[1] == "" || secrets[2] == "" {
			return nil, fmt.Errorf("XDRIVE google-drive requires three secrets: ClientID, ClientSecret, RefreshToken")
		}
	case "s3":
		if len(secrets) < 2 || len(secrets) > 3 || secrets[0] == "" || secrets[1] == "" {
			return nil, fmt.Errorf("XDRIVE s3 requires AccessKeyID, SecretAccessKey and optionally SessionToken")
		}
	}

	cfg := &XdriveConfig{
		Service:      service,
		RemoteFolder: folder,
		Secrets:      secrets,
	}

	if raw := queryValue(q, "template"); raw != "" {
		decoded, err := decodeXdriveObject(raw, "template")
		if err != nil {
			return nil, err
		}
		cfg.Template = decoded
	}
	if raw := queryValue(q, "s3"); raw != "" {
		decoded, err := decodeXdriveObject(raw, "s3")
		if err != nil {
			return nil, err
		}
		var s3 XdriveS3Config
		if err := json.Unmarshal(decoded, &s3); err != nil {
			return nil, fmt.Errorf("invalid s3 settings: %w", err)
		}
		cfg.S3 = &s3
	}
	if service == "template" && len(cfg.Template) == 0 {
		return nil, fmt.Errorf("XDRIVE service=template requires a template JSON object")
	}
	if service == "s3" {
		if cfg.S3 == nil {
			return nil, fmt.Errorf("XDRIVE service=s3 requires an s3 JSON object")
		}
		if err := validateXdriveS3(cfg.S3, folder); err != nil {
			return nil, err
		}
	}

	tuning := []struct {
		key string
		dst *uint32
	}{
		{"segmentBytes", &cfg.SegmentBytes},
		{"flushIntervalMs", &cfg.FlushIntervalMs},
		{"pollIntervalMs", &cfg.PollIntervalMs},
		{"maxPollIntervalMs", &cfg.MaxPollIntervalMs},
		{"sessionTtlSeconds", &cfg.SessionTTLSeconds},
		{"concurrency", &cfg.Concurrency},
		{"eagerWindowMs", &cfg.EagerWindowMs},
		{"holeTimeoutMs", &cfg.HoleTimeoutMs},
	}
	for _, item := range tuning {
		raw := strings.TrimSpace(q.Get(item.key))
		if raw == "" {
			continue
		}
		value, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid %s %q", item.key, raw)
		}
		*item.dst = uint32(value)
	}

	if raw := queryValue(q, "xmux"); raw != "" {
		decoded, err := decodeXdriveObject(raw, "xmux")
		if err != nil {
			return nil, err
		}
		cfg.Xmux = decoded
	}

	return cfg, nil
}

func xdriveSecrets(q url.Values, service string) []string {
	if values, ok := q["secret"]; ok {
		out := make([]string, 0, len(values))
		for _, value := range values {
			out = append(out, strings.TrimSpace(value))
		}
		return out
	}
	if raw := queryValue(q, "secrets"); raw != "" {
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			out = append(out, strings.TrimSpace(part))
		}
		return out
	}

	var keys []string
	switch service {
	case "google-drive":
		keys = []string{"clientId", "clientSecret", "refreshToken"}
	case "s3":
		keys = []string{"accessKeyId", "secretAccessKey", "sessionToken"}
	default:
		return nil
	}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		value := strings.TrimSpace(q.Get(key))
		if value == "" && key == "sessionToken" {
			continue
		}
		out = append(out, value)
	}
	return out
}

func validateXdriveS3(s3 *XdriveS3Config, folder string) error {
	u, err := url.Parse(strings.TrimSpace(s3.Endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("XDRIVE s3 endpoint must be an http(s) URL without credentials, query or fragment")
	}
	if strings.TrimSpace(s3.Region) == "" {
		return fmt.Errorf("XDRIVE s3 requires a region")
	}
	if strings.TrimSpace(s3.Bucket) == "" || strings.Contains(s3.Bucket, "/") {
		return fmt.Errorf("XDRIVE s3 requires a bucket name without path separators")
	}
	clean := strings.TrimSuffix(strings.TrimSpace(folder), "/")
	if clean == "" {
		return fmt.Errorf("XDRIVE s3 remoteFolder must be a nonempty relative prefix")
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("XDRIVE s3 remoteFolder must not contain empty, '.' or '..' components")
		}
	}
	return nil
}

func decodeXdriveObject(raw, label string) (json.RawMessage, error) {
	decoded, err := decodeJSONParam(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s JSON: %w", label, err)
	}
	trimmed := bytes.TrimSpace(decoded)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("XDRIVE %s must be a JSON object", label)
	}
	return decoded, nil
}

// validateVLESSEncryption mirrors the client-side check in Xray's VLESS
// config parser: mlkem768x25519plus.<mode>.<time>.<key>, where the key is a
// base64url X25519 (32-byte) or ML-KEM-768 (1184-byte) public value.
func validateVLESSEncryption(value string) error {
	parts := strings.Split(value, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return fmt.Errorf("expected mlkem768x25519plus.<mode>.<time>.<key>")
	}
	switch parts[1] {
	case "native", "xorpub", "random":
	default:
		return fmt.Errorf("unsupported mode %q (expected native, xorpub or random)", parts[1])
	}
	switch parts[2] {
	case "1rtt", "0rtt":
	default:
		return fmt.Errorf("unsupported time %q (expected 1rtt or 0rtt)", parts[2])
	}
	keyFound := false
	for _, part := range parts[3:] {
		if len(part) < 20 {
			// Short components are Xray's padding labels.
			continue
		}
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || (len(decoded) != 32 && len(decoded) != 1184) {
			return fmt.Errorf("invalid key component")
		}
		keyFound = true
	}
	if !keyFound {
		return fmt.Errorf("missing client key")
	}
	return nil
}
