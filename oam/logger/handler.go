// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Runtime log-level control over HTTP — mounted on every NF's probe
// listener as /debug/log/level. GET returns the current level, PUT
// with body "debug"|"info"|"warn"|"error" changes it live. Raising
// verbosity on a misbehaving CSCF must not require a pod restart.
package logger

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
)

// LevelHandler serves GET/PUT /debug/log/level.
func LevelHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			io.WriteString(w, strings.ToLower(Level().String())+"\n")
		case http.MethodPut, http.MethodPost:
			body, _ := io.ReadAll(io.LimitReader(r.Body, 32))
			switch strings.ToLower(strings.TrimSpace(string(body))) {
			case "debug":
				SetLevel(slog.LevelDebug)
			case "info":
				SetLevel(slog.LevelInfo)
			case "warn":
				SetLevel(slog.LevelWarn)
			case "error":
				SetLevel(slog.LevelError)
			default:
				http.Error(w, "level must be debug|info|warn|error", http.StatusBadRequest)
				return
			}
			io.WriteString(w, "ok\n")
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}
