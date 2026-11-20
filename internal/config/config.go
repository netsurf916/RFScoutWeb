// Package config loads RFScoutWeb's runtime configuration.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Config is the on-disk JSON configuration for the rfscoutweb server.
type Config struct {
	// ListenAddr is the address the HTTP server binds, e.g. "127.0.0.1:8980"
	// (loopback-only, once fronted by a reverse proxy on the same host) or
	// "0.0.0.0:8980" (reachable from elsewhere on the LAN, for testing
	// before a reverse proxy is wired up). This process is not meant to be
	// exposed directly to the internet.
	ListenAddr string `json:"listen_addr"`

	// DBPath is the path to the SQLite database file. It is created on
	// first run if it does not exist.
	DBPath string `json:"db_path"`

	// RoutePrefix, if set, mounts every route (device ingestion, /admin/,
	// /map/) under this path instead of at the server root, e.g.
	// "/rfscout" so the app serves /rfscout/enroll, /rfscout/admin/,
	// /rfscout/map/, etc. Leave empty while testing directly against
	// this server. Only needed if a future reverse proxy forwards the
	// original request path unchanged instead of stripping its location
	// prefix before proxying — see README.md.
	RoutePrefix string `json:"route_prefix"`

	// PCAPArchiveDir is where POST /v1/import-pcap saves the complete,
	// untouched upload (content-addressed by its sha256, so a repeat
	// upload of the same file never writes twice). Extracted sightings
	// only ever carry a small subset of what's in a capture - the raw
	// file is kept so there's something to go back to if a better
	// extractor is written later. Defaults to "pcap_archive" (relative
	// to the working directory) if left empty.
	PCAPArchiveDir string `json:"pcap_archive_dir"`

	// TrustedProxies lists the addresses or CIDRs of reverse proxies
	// (e.g. support's nginx) whose ClientIPHeader is believed. Requests
	// from anywhere else are attributed to their TCP peer address, since
	// any client can send a forwarding header. Rate limiting and request
	// logs key on the resolved address, so without this every proxied
	// request looks like it came from the proxy itself.
	TrustedProxies []string `json:"trusted_proxies"`

	// ClientIPHeader is the header a trusted proxy reports the real
	// client address in: "X-Real-IP" (nginx: proxy_set_header X-Real-IP
	// $remote_addr) or "X-Forwarded-For" (rightmost entry is used; nginx:
	// proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for). Use
	// whichever one the proxy overwrites or appends, never one it merely
	// passes through from the client.
	ClientIPHeader string `json:"client_ip_header"`

	// TrustedOrigins lists extra origins (e.g. "https://example.org")
	// allowed to submit the admin forms. Normally empty: same-origin
	// requests are recognized from the browser's Sec-Fetch-Site header,
	// falling back to comparing Origin with Host (so the proxy should
	// forward Host unchanged: proxy_set_header Host $host).
	TrustedOrigins []string `json:"trusted_origins"`
}

// Load reads and validates a Config from the JSON file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if cfg.ListenAddr == "" {
		return nil, fmt.Errorf("config: listen_addr is required")
	}
	if cfg.DBPath == "" {
		return nil, fmt.Errorf("config: db_path is required")
	}

	cfg.RoutePrefix, err = normalizeRoutePrefix(cfg.RoutePrefix)
	if err != nil {
		return nil, fmt.Errorf("config: route_prefix: %w", err)
	}

	if cfg.PCAPArchiveDir == "" {
		cfg.PCAPArchiveDir = "pcap_archive"
	}

	return &cfg, nil
}

// normalizeRoutePrefix validates prefix and strips any trailing slash, so
// "", "/", "/rfscout", and "/rfscout/" all behave predictably ("" and "/"
// both mean "serve from the root").
func normalizeRoutePrefix(prefix string) (string, error) {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return "", nil
	}
	if !strings.HasPrefix(prefix, "/") {
		return "", fmt.Errorf("must start with \"/\", got %q", prefix)
	}
	if strings.Contains(prefix, " ") {
		return "", fmt.Errorf("must not contain spaces: %q", prefix)
	}
	return prefix, nil
}
