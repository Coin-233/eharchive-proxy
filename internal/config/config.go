// Package config loads archive proxy settings from environment variables.
package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Port              string
	ArchiveProxyToken string
	SignTTLSeconds    int
	ShowLog           bool
}

func Load() Config {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8001"
	}
	return Config{
		Port:              port,
		ArchiveProxyToken: strings.Trim(os.Getenv("ARCHIVE_PROXY_TOKEN"), `"' `),
		SignTTLSeconds:    positiveInt("ARCHIVE_PROXY_SIGN_TTL", 3600),
		ShowLog:           os.Getenv("SHOW_LOG") == "1",
	}
}

func positiveInt(key string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || n < 1 {
		return fallback
	}
	return n
}
