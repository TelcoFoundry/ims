// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P-CSCF session path — TS 24.229 §5.2.6 "General treatment for all
// dialogs and standalone transactions"
// (specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf).
//
// Direction is decided by admission, not topology guesswork: a
// request whose source address matches a registration-path record is
// an ORIGINATING request from one of our UEs (§5.2.6.3); a request
// whose Request-URI matches a registered contact is a TERMINATING
// request coming down from the S-CSCF via our Path entry (§5.2.6.4).
// Anything matching neither is rejected — the access edge is the
// trust boundary (RFC 3325 Spec(T); TS 24.229 §4.4 trust domain).
package pcscf

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
)

func (a *App) handleSession(tx sip.ServerTx) {
	req := tx.Request()
	src := tx.Source()
	a.ep.PreprocessRoutes(req)

	// In-dialog requests carry a To tag and a Route set that already
	// encodes the path — just enforce and forward.
	if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
		if _, has := toAddr.Params["tag"]; has {
			a.forwardInDialog(tx, src)
			return
		}
	}

	// Emergency detection (TS 24.229 §5.2.10 / TS 23.167 §7.1): an
	// emergency Request-URI routes to the E-CSCF, bypassing normal
	// originating processing. Anonymous SOS (unregistered source)
	// proceeds too — TS 23.167 §7.4.
	if a.cfg.ECSCFURI != "" && a.isEmergency(req.RequestURI) {
		var pai *string
		if rp := a.lookupByAddr(src.String()); rp != nil {
			v := "<" + rp.DefaultIMPU + ">"
			pai = &v
		}
		log.Infof("emergency session (%s) → E-CSCF", req.Method)
		// Emergency sessions go onto the operator's event spine
		// (VES sipSignaling — the BSS/OSS collector's schema).
		a.ves.SipSignaling("Ims.EmergencySession", req.GetHeader(sip.HdrCallID),
			a.cfg.SIPHost, src.IP.String(),
			fmt.Sprintf("%s %s", req.Method, req.RequestURI))
		// Any UE-preloaded Service-Route must NOT steer an emergency
		// session toward the S-CSCF (TS 24.229 §5.2.10: the P-CSCF
		// routes to the E-CSCF directly).
		extra := map[string]*string{sip.HdrRoute: nil}
		if pai != nil {
			extra[sip.HdrPAssertedIdentity] = pai
		}
		a.ep.Forward(tx, []sip.Target{{NextHop: a.cfg.ECSCFURI}}, sip.ForwardOpts{
			RecordRoute:  req.Method == "INVITE",
			ExtraHeaders: extra,
		})
		return
	}

	if rp := a.lookupByAddr(src.String()); rp != nil {
		a.originating(tx, rp)
		return
	}
	if rp := a.lookupByContact(req.RequestURI); rp != nil {
		a.terminating(tx, rp)
		return
	}
	log.Warnf("%s from unregistered source %s — rejected", req.Method, src)
	tx.Respond(sip.BuildResponse(req, 403))
}

// originating — §5.2.6.3: assert identity, enforce the Service-Route
// toward the S-CSCF, stay in the dialog path.
func (a *App) originating(tx sip.ServerTx, rp *RegPath) {
	req := tx.Request()
	a.mOrig.Inc()

	// Identity assertion (§5.2.6.3.3 / RFC 3325 §5): a valid
	// P-Preferred-Identity must name one of the UE's registered
	// identities; otherwise the default IMPU is asserted.
	asserted := rp.DefaultIMPU
	if pref := req.GetHeader(sip.HdrPPreferredIdentity); pref != "" {
		if addr, err := sip.ParseAddress(pref); err == nil {
			cand := addr.URI.String()
			for _, u := range rp.AssociatedURIs {
				if u == cand {
					asserted = cand
					break
				}
			}
		}
	}
	pai := "<" + asserted + ">"

	// Route set: the stored Service-Route (§5.2.6.3.4 — the UE may
	// preload it; the P-CSCF enforces its own copy either way).
	route := strings.Join(rp.ServiceRoute, ", ")

	// P-Charging-Vector with a fresh icid (TS 24.229 §5.2.7.2: the
	// P-CSCF inserts the charging vector on initial requests for a
	// dialog / standalone transactions — this ICID is what the
	// S-CSCF CTF puts into every charging record for the session).
	icid := fmt.Sprintf("icid-value=%s", uuid.New().String())

	a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{
		RecordRoute: dialogForming(req.Method),
		ExtraHeaders: map[string]*string{
			sip.HdrPAssertedIdentity:  &pai,
			sip.HdrPPreferredIdentity: nil, // consumed at the trust boundary
			sip.HdrRoute:              &route,
			sip.HdrPChargingVector:    &icid,
		},
		// Media authorization on answer (media.go, TS 23.228 §5.4a).
		OnFinal: a.rxOnFinal(req, rp.UEAddr, "orig"),
	})
}

// terminating — §5.2.6.4: the Request-URI is the registered contact;
// deliver to the UE's network address.
func (a *App) terminating(tx sip.ServerTx, rp *RegPath) {
	a.mTerm.Inc()
	req := tx.Request()
	a.ep.Forward(tx, []sip.Target{{NextHop: "sip:" + rp.UEAddr}}, sip.ForwardOpts{
		RecordRoute: dialogForming(req.Method),
		// Terminating-leg media authorization for OUR UE (media.go).
		OnFinal: a.rxOnFinal(req, rp.UEAddr, "term"),
	})
}

func (a *App) forwardInDialog(tx sip.ServerTx, src *net.UDPAddr) {
	req := tx.Request()
	// From the UE side, sanity-check admission; from the network
	// side the Route set was built from our Record-Route.
	targets := []sip.Target{{}}
	if len(req.GetHeaderValues(sip.HdrRoute)) == 0 {
		// No Route left: we are the last hop — the Request-URI is
		// the UE contact.
		if rp := a.lookupByContact(req.RequestURI); rp != nil {
			targets = []sip.Target{{NextHop: "sip:" + rp.UEAddr}}
		}
	}
	opts := sip.ForwardOpts{}
	if req.Method == "BYE" && a.rx.Enabled() {
		callID := req.GetHeader(sip.HdrCallID)
		opts.OnFinal = func(resp *sip.SipResponse) {
			if resp.StatusCode < 300 {
				go a.rxRelease(callID) // free the QoS flow (media.go)
			}
		}
	}
	a.ep.Forward(tx, targets, opts)
}

func (a *App) lookupByAddr(addr string) *RegPath {
	rec, err := a.st.Get(pcscfRealm, "addr", addr)
	if err != nil {
		return nil
	}
	var rp RegPath
	if json.Unmarshal(rec.Body, &rp) != nil {
		return nil
	}
	return &rp
}

func (a *App) lookupByContact(uri string) *RegPath {
	parsed, err := sip.ParseURI(uri)
	if err != nil {
		return nil
	}
	rec, err := a.st.Get(pcscfRealm, "reg", parsed.String())
	if err != nil {
		// Retry without URI params — the S-CSCF may have retargeted
		// to the contact with transport params attached.
		parsed.Params = map[string]string{}
		rec, err = a.st.Get(pcscfRealm, "reg", parsed.String())
		if err != nil {
			return nil
		}
	}
	var rp RegPath
	if json.Unmarshal(rec.Body, &rp) != nil {
		return nil
	}
	return &rp
}

// forwardStrayACK relays an end-to-end ACK (for a 2xx): along its
// Route set when present, else straight to the registered contact.
func (a *App) forwardStrayACK(req *sip.SipRequest, _ *net.UDPAddr) {
	a.ep.PreprocessRoutes(req)
	if len(req.GetHeaderValues(sip.HdrRoute)) == 0 {
		if rp := a.lookupByContact(req.RequestURI); rp != nil {
			req.RequestURI = "sip:" + rp.UEAddr
		}
	}
	a.ep.ForwardStateless(req)
}

func dialogForming(method string) bool {
	return method == "INVITE" || method == "SUBSCRIBE" || method == "REFER"
}

// isEmergency recognizes service URNs (RFC 5031,
// specs/ietf/rfc5031.txt is in the reference corpus) and the
// operator's dialled emergency numbers (TS 24.229 §5.2.10).
func (a *App) isEmergency(ruri string) bool {
	if strings.HasPrefix(ruri, "urn:service:sos") {
		return true
	}
	uri, err := sip.ParseURI(ruri)
	if err != nil {
		return false
	}
	num := strings.TrimPrefix(uri.User, "+")
	for _, e := range a.cfg.EmergencyNumbers {
		if num == e {
			return true
		}
	}
	return false
}

var _ = logger.Redact
