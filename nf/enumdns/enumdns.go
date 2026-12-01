// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package enumdns — authoritative lab DNS: ENUM + IMS zone.
//
// Two jobs, one UDP socket (libs/dnslite):
//
//  1. ENUM (RFC 6116): E.164 → SIP URI. A query for
//     4.3.2.1.….e164.arpa NAPTR answers with an "E2U+sip" record
//     whose regexp field carries the URI ("!^.*$!sip:user@host!").
//     The zone is provisioned from ENUM_ZONE_FILE (JSON) or the
//     /zone admin endpoint.
//
//  2. IMS service zone (RFC 3263 §4.1): NAPTR "SIP+D2U" → SRV
//     _sip._udp.<domain> → A records for the CSCF cluster addresses,
//     so CSCF next-hop resolution runs the REAL resolution chain in
//     the lab instead of static host tables.
//
// This NF is what makes the whole core "completely local": no
// external DNS, no /etc/hosts edits — the resolver in libs/sip and
// the S-CSCF's ENUM client both point at this server.
package enumdns

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/TelcoFoundry/ims/libs/dnslite"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.enumdns")

// Zone is the provisioned data.
type Zone struct {
	// ENUM: E.164 (with +) → SIP URI.
	Numbers map[string]string `json:"numbers"`
	// SRV: "_sip._udp.domain" → "host:port" targets.
	SRV map[string][]string `json:"srv,omitempty"`
	// A: hostname → IPv4.
	A map[string]string `json:"a,omitempty"`
	// NAPTR domains that advertise SIP+D2U (value = SRV name).
	SipDomains map[string]string `json:"sipDomains,omitempty"`
}

type Config struct {
	Addr        string
	ProbeAddr   string
	MetricsAddr string
	ENUMZone    string
	ZoneFile    string
}

func ConfigFromEnv() Config {
	return Config{
		Addr:        config.String("ENUMDNS_ADDR", "127.0.0.1:5399"),
		ProbeAddr:   config.String("ENUMDNS_PROBE_ADDR", ":8087"),
		MetricsAddr: config.String("ENUMDNS_METRICS_ADDR", ":9097"),
		ENUMZone:    config.String("IMS_ENUM_ZONE", "e164.arpa"),
		ZoneFile:    config.String("ENUM_ZONE_FILE", ""),
	}
}

type App struct {
	cfg  Config
	srv  *dnslite.Server
	mgr  *lifecycle.Manager
	mu   sync.RWMutex
	zone Zone

	mQueries *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New(),
		zone: Zone{Numbers: map[string]string{}, SRV: map[string][]string{},
			A: map[string]string{}, SipDomains: map[string]string{}}}

	reg := metrics.NewRegistry()
	a.mQueries = reg.Counter("enumdns_queries_total", "DNS queries answered")

	a.mgr.Register(lifecycle.Func{CompName: "zone", StartFunc: func(context.Context) error {
		if cfg.ZoneFile == "" {
			return nil
		}
		raw, err := os.ReadFile(cfg.ZoneFile)
		if err != nil {
			return err
		}
		var z Zone
		if err := json.Unmarshal(raw, &z); err != nil {
			return err
		}
		a.setZone(z)
		log.Infof("zone loaded: %d number(s), %d SRV, %d A",
			len(z.Numbers), len(z.SRV), len(z.A))
		return nil
	}})
	a.mgr.Register(lifecycle.Func{
		CompName: "dns",
		StartFunc: func(context.Context) error {
			a.srv = &dnslite.Server{Addr: cfg.Addr, Handle: a.answer}
			return a.srv.Start()
		},
		StopFunc: func(context.Context) error {
			if a.srv != nil {
				a.srv.Stop()
			}
			return nil
		},
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	mux.HandleFunc("/zone", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.mu.RLock()
			defer a.mu.RUnlock()
			json.NewEncoder(w).Encode(a.zone)
		case http.MethodPost, http.MethodPut:
			var z Zone
			if err := json.NewDecoder(r.Body).Decode(&z); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			a.setZone(z)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "GET/POST only", http.StatusMethodNotAllowed)
		}
	})
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))

	// BSS/OSS management plane (platform/mns): no-op when unset.
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   config.String("MNS_ENDPOINT", ""),
		ClassName:  "ENUMDNSFunction",
		InstanceID: "enumdns:" + cfg.Addr,
	}, map[string]any{
		"addr":     cfg.Addr,
		"enumZone": cfg.ENUMZone,
	}, healthReg))
	return a
}

func (a *App) setZone(z Zone) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if z.Numbers == nil {
		z.Numbers = map[string]string{}
	}
	if z.SRV == nil {
		z.SRV = map[string][]string{}
	}
	if z.A == nil {
		z.A = map[string]string{}
	}
	if z.SipDomains == nil {
		z.SipDomains = map[string]string{}
	}
	a.zone = z
}

// answer resolves one question against the zone.
func (a *App) answer(q dnslite.Question) ([]dnslite.RR, bool) {
	a.mQueries.Inc()
	a.mu.RLock()
	defer a.mu.RUnlock()
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))

	switch q.Type {
	case dnslite.TypeNAPTR:
		// ENUM?
		if strings.HasSuffix(name, "."+a.cfg.ENUMZone) {
			num := enumNameToNumber(strings.TrimSuffix(name, "."+a.cfg.ENUMZone))
			uri, ok := a.zone.Numbers[num]
			if !ok {
				return nil, true
			}
			return []dnslite.RR{{
				Name: q.Name, Type: dnslite.TypeNAPTR, Class: dnslite.ClassIN, TTL: 60,
				Order: 10, Pref: 10, Flags: "u", Services: "E2U+sip",
				// RFC 6116 §3.4.3 constant-replacement regexp.
				Regexp: "!^.*$!" + uri + "!",
			}}, false
		}
		// RFC 3263 §4.1 service NAPTR.
		if srvName, ok := a.zone.SipDomains[name]; ok {
			return []dnslite.RR{{
				Name: q.Name, Type: dnslite.TypeNAPTR, Class: dnslite.ClassIN, TTL: 60,
				Order: 10, Pref: 10, Flags: "s", Services: "SIP+D2U",
				Replacement: srvName,
			}}, false
		}
		return nil, true
	case dnslite.TypeSRV:
		targets, ok := a.zone.SRV[name]
		if !ok {
			return nil, true
		}
		var out []dnslite.RR
		for _, t := range targets {
			host, port := splitHostPort(t)
			out = append(out, dnslite.RR{
				Name: q.Name, Type: dnslite.TypeSRV, Class: dnslite.ClassIN, TTL: 60,
				Priority: 10, Weight: 10, Port: port, Target: host,
			})
		}
		return out, false
	case dnslite.TypeA:
		ipStr, ok := a.zone.A[name]
		if !ok {
			return nil, true
		}
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, true
		}
		return []dnslite.RR{{Name: q.Name, Type: dnslite.TypeA, Class: dnslite.ClassIN,
			TTL: 60, IP: ip}}, false
	}
	return nil, false
}

// enumNameToNumber reverses "9.8.7.6.5.4.3.2.1.0.0.1" → "+100123456789".
func enumNameToNumber(labels string) string {
	parts := strings.Split(labels, ".")
	var b strings.Builder
	b.WriteByte('+')
	for i := len(parts) - 1; i >= 0; i-- {
		b.WriteString(parts[i])
	}
	return b.String()
}

func splitHostPort(s string) (string, uint16) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return s, 5060
	}
	var p int
	for _, c := range portStr {
		p = p*10 + int(c-'0')
	}
	return host, uint16(p)
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }

// Addr returns the bound DNS address (tests).
func (a *App) Addr() string {
	if a.srv != nil && a.srv.LocalAddr() != nil {
		return a.srv.LocalAddr().String()
	}
	return a.cfg.Addr
}

// SetZone replaces the zone programmatically (e2e tests).
func (a *App) SetZone(z Zone) { a.setZone(z) }
