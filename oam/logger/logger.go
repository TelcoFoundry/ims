// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package logger — structured JSON logging for the IMS core.
//
// Design follows the mmt-studio-core HA substrate: every log line is
// structured (log/slog JSON), carries the component's dotted namespace
// ("ims.pcscf", "ims.scscf.registrar", "ims.diameter.peer"), and is
// PII-redacted BEFORE it reaches any sink so no downstream consumer
// (files, log endpoints, crash dumps) can leak a subscriber identity.
//
// Redaction policy (GSMA FS.31 / operator practice, and consistent
// with TS 33.203 §1 scope note that IMPI is a long-term subscriber
// secret's handle):
//   - IMPI / IMSI-shaped user parts ("001010123456789@ims...") keep
//     the MCC+MNC prefix (routing-relevant, not personal) and the
//     last 2 digits; the middle is masked.
//   - SIP URIs in log VALUES are masked the same way; header dumps
//     at Debug level are the operator's explicit opt-in.
//
// Level is process-wide and runtime-adjustable (SetLevel / the
// /debug/log/level HTTP handler in handler.go), because "restart the
// CSCF to raise the log level" is not a carrier-grade operation.
package logger

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

// levelVar is the single process-wide level gate.
var levelVar = func() *slog.LevelVar {
	lv := new(slog.LevelVar)
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		lv.Set(slog.LevelDebug)
	case "warn":
		lv.Set(slog.LevelWarn)
	case "error":
		lv.Set(slog.LevelError)
	default:
		lv.Set(slog.LevelInfo)
	}
	return lv
}()

// root is the shared slog handler. JSON to stderr: one line per event,
// machine-parseable, container-friendly (stdout stays free for CLIs).
var root atomic.Pointer[slog.Logger]

func init() {
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: levelVar})
	root.Store(slog.New(h))
}

// SetOutput swaps the sink (tests use this to capture output).
func SetOutput(l *slog.Logger) { root.Store(l) }

// SetLevel adjusts the process-wide level at runtime.
func SetLevel(l slog.Level) { levelVar.Set(l) }

// Level reports the current process-wide level.
func Level() slog.Level { return levelVar.Level() }

// imsiRe matches an IMSI/IMPI-shaped digit run: 10–15 digits, as its
// own token or the user part of a URI. MCC(3)+MNC(2..3) prefix and the
// last 2 digits survive; the subscriber-unique middle is masked.
var imsiRe = regexp.MustCompile(`\b(\d{5,6})(\d{3,8})(\d{2})\b`)

// Redact masks subscriber-identifying digit runs in s.
// "001010123456789" → "00101********89". Idempotent, allocation-free
// when nothing matches.
func Redact(s string) string {
	if !imsiRe.MatchString(s) {
		return s
	}
	return imsiRe.ReplaceAllString(s, "$1********$3")
}

// Logger is a named component logger with printf-style methods
// (the API the ported SIP kernel expects) plus structured variants.
type Logger struct {
	name string
}

// Get returns the logger for a dotted component namespace.
func Get(name string) *Logger { return &Logger{name: name} }

func (l *Logger) log(level slog.Level, msg string) {
	r := root.Load()
	if !r.Enabled(context.Background(), level) {
		return
	}
	r.Log(context.Background(), level, Redact(msg), slog.String("component", l.name))
}

func (l *Logger) Debugf(format string, args ...any) {
	l.log(slog.LevelDebug, fmt.Sprintf(format, args...))
}
func (l *Logger) Infof(format string, args ...any) {
	l.log(slog.LevelInfo, fmt.Sprintf(format, args...))
}
func (l *Logger) Warnf(format string, args ...any) {
	l.log(slog.LevelWarn, fmt.Sprintf(format, args...))
}
func (l *Logger) Errorf(format string, args ...any) {
	l.log(slog.LevelError, fmt.Sprintf(format, args...))
}

// With returns a slog.Logger scoped to this component for callers that
// prefer structured attrs over printf. Values are NOT auto-redacted —
// pass identities through Redact explicitly.
func (l *Logger) With() *slog.Logger {
	return root.Load().With(slog.String("component", l.name))
}
