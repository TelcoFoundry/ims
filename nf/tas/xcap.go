// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Ut/XCAP interface — TS 24.623 (UNLOADED, SPECS.md): the UE
// configures its supplementary services by PUTting a simservs XML
// document; interrogation is a GET of the same document.
//
//	PUT    /xcap/simservs.ngn.etsi.org/users/{impu}/simservs.xml
//	GET    /xcap/simservs.ngn.etsi.org/users/{impu}/simservs.xml
//	DELETE /xcap/simservs.ngn.etsi.org/users/{impu}/simservs.xml
//
// The stored document is served back byte-identical with an ETag
// (XCAP §7.11 conditional-operation contract: If-Match honoured).
// Parsing is deliberately shallow — the elements this TAS executes
// (communication-diversion, incoming/outgoing-communication-
// barring, originating-identity-presentation-restriction) are
// recognized by their TS 24.604/611/607 simservs element names;
// unknown elements are stored untouched and simply not executed.
//
// A JSON admin surface (/ss/{impu}) exists alongside for the
// BSS/OSS provisioning-gateway, which speaks JSON end to end.
package tas

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/observability/health"
)

const xcapPrefix = "/xcap/simservs.ngn.etsi.org/users/"

func (a *App) probeMux(healthReg *health.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	mux.HandleFunc(xcapPrefix, a.xcap)
	mux.HandleFunc("/ss/", a.adminSS)
	return mux
}

// xcap serves the simservs document per user.
func (a *App) xcap(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, xcapPrefix)
	slash := strings.Index(rest, "/")
	if slash < 0 {
		http.Error(w, "document path required", http.StatusNotFound)
		return
	}
	impu, err := url.PathUnescape(rest[:slash])
	if err != nil {
		http.Error(w, "bad user", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		p := a.store.Get(impu)
		if p.RawXCAP == "" {
			http.Error(w, "no document", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.etsi.simservs+xml")
		w.Header().Set("ETag", `"`+p.ETag+`"`)
		io.WriteString(w, p.RawXCAP)

	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p := a.store.Get(impu)
		// §7.11 conditional operations.
		if im := r.Header.Get("If-Match"); im != "" && strings.Trim(im, `"`) != p.ETag {
			http.Error(w, "etag mismatch", http.StatusPreconditionFailed)
			return
		}
		if err := a.applySimservs(impu, string(body)); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		p = a.store.Get(impu)
		w.Header().Set("ETag", `"`+p.ETag+`"`)
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		p := a.store.Get(impu)
		p.Services = map[string]ServiceConfig{}
		p.RawXCAP = ""
		a.store.Put(impu, p)
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "GET/PUT/DELETE", http.StatusMethodNotAllowed)
	}
}

// simservs element recognizers (TS 24.604 §4.9.1 communication-
// diversion rule shape; TS 24.611 barring; TS 24.607 OIR). Shallow
// by design — see file doc.
var (
	cdivRe = regexp.MustCompile(`(?s)<communication-diversion[^>]*active="true".*?<target>([^<]+)</target>`)
	baocRe = regexp.MustCompile(`<outgoing-communication-barring[^>]*active="true"`)
	baicRe = regexp.MustCompile(`<incoming-communication-barring[^>]*active="true"`)
	oirRe  = regexp.MustCompile(`<originating-identity-presentation-restriction[^>]*active="true"`)
	cwRe   = regexp.MustCompile(`<communication-waiting[^>]*active="true"`)
)

// applySimservs stores the raw document and projects the recognized
// activations onto the service rows.
func (a *App) applySimservs(impu, doc string) error {
	p := a.store.Get(impu)
	p.RawXCAP = doc
	// Reset the projectable services, then re-project.
	for _, s := range []string{CFU, BAOC, BAIC, OIR, CW} {
		cfg := p.Services[s]
		cfg.Active = false
		p.Services[s] = cfg
	}
	if m := cdivRe.FindStringSubmatch(doc); m != nil {
		target := strings.TrimSpace(m[1])
		if e164Re.MatchString(target) {
			target = "tel:" + target
		}
		p.Services[CFU] = ServiceConfig{Active: true, ForwardingTarget: target}
	}
	if baocRe.MatchString(doc) {
		p.Services[BAOC] = ServiceConfig{Active: true}
	}
	if baicRe.MatchString(doc) {
		p.Services[BAIC] = ServiceConfig{Active: true}
	}
	if oirRe.MatchString(doc) {
		p.Services[OIR] = ServiceConfig{Active: true}
	}
	if cwRe.MatchString(doc) {
		p.Services[CW] = ServiceConfig{Active: true}
	}
	// ETag is a content hash, not the document length — two different
	// documents of equal length must not collide, or a stale If-Match
	// PUT would silently overwrite (XCAP §7.11 conditional operations).
	sum := sha1.Sum([]byte(doc))
	p.ETag = hex.EncodeToString(sum[:])
	log.Infof("simservs applied for %s", logger.Redact(impu))
	return a.store.Put(impu, p)
}

// adminSS is the JSON surface: GET /ss/{impu}, PUT /ss/{impu} with
// {"service":"CFU","active":true,"target":"tel:+1..."}.
func (a *App) adminSS(w http.ResponseWriter, r *http.Request) {
	impu, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/ss/"))
	if err != nil || impu == "" {
		http.Error(w, "impu required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.store.Get(impu))
	case http.MethodPut, http.MethodPost:
		var in struct {
			Service      string `json:"service"`
			Active       bool   `json:"active"`
			Target       string `json:"target,omitempty"`
			NoReplyTimer int    `json:"noReplyTimer,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if in.Active {
			err = a.store.Activate(impu, in.Service, in.Target, in.NoReplyTimer)
		} else {
			err = a.store.Deactivate(impu, in.Service)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "GET/PUT", http.StatusMethodNotAllowed)
	}
}
