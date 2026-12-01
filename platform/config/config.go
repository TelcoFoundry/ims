// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package config — typed environment-variable configuration.
//
// The IMS core is configured 100% from environment variables, exactly
// like the mmt-studio-core reference: no config files, no flags. Env
// vars are the one interface Kubernetes ConfigMaps, docker-compose,
// systemd units, and a bare shell all share, and they make "what is
// this pod actually running with" answerable from `kubectl describe`.
//
// Naming convention: <NF>_<THING> (PCSCF_SIP_ADDR, SCSCF_HSS_ADDR,
// HSS_CX_ADDR) plus shared substrate vars (STATE_ENDPOINT, IMS_DOMAIN).
// Every Config field documents what the empty value means — a feature
// left unset must be a no-op, never a surprise default.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// String returns the env var or def when unset/empty.
func String(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// MustString returns the env var or panics — for values with no sane
// default (a serving domain, a peer address in prod overlays).
func MustString(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		panic(fmt.Sprintf("config: required env %s is not set", key))
	}
	return v
}

// Int returns the env var parsed as int, or def.
func Int(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		panic(fmt.Sprintf("config: %s=%q is not an integer: %v", key, v, err))
	}
	return n
}

// Bool returns the env var parsed as bool ("1", "true", "yes" → true).
func Bool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	panic(fmt.Sprintf("config: %s=%q is not a boolean", key, v))
}

// Duration returns the env var parsed as a unitful Go duration
// ("30s", "5m"). Unitful is REQUIRED: a bare "30" is refused because
// seconds-vs-milliseconds ambiguity in timer config is exactly how
// registration-expiry bugs ship.
func Duration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		panic(fmt.Sprintf("config: %s=%q is not a unitful duration: %v", key, v, err))
	}
	return d
}
