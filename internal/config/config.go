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
