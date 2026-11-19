// Package config loads RFScoutWeb's runtime configuration.
package config

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config is the on-disk JSON configuration for the rfscoutweb server.
type Config struct {
	// ListenAddr is the address the HTTP server binds, e.g. "127.0.0.1:8980".
	// This process is meant to sit behind a reverse proxy (nginx on
	// `support`), not to be exposed directly to the internet.
	ListenAddr string `json:"listen_addr"`

	// DBPath is the path to the SQLite database file. It is created on
	// first run if it does not exist.
	DBPath string `json:"db_path"`

	// AdminUsername/AdminPasswordHash protect the /admin/ device-approval
	// pages with HTTP Basic Auth. The password is stored as a bcrypt hash
	// (generate one with `rfscoutweb hash-password`), never in plain text.
	AdminUsername     string `json:"admin_username"`
	AdminPasswordHash string `json:"admin_password_hash"`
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
	if cfg.AdminUsername == "" || cfg.AdminPasswordHash == "" {
		return nil, fmt.Errorf("config: admin_username and admin_password_hash are required")
	}

	return &cfg, nil
}
