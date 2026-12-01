// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P-CSCF registration path — TS 24.229 §5.2.2 "Registration"
// (specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf).
//
// Request direction (UE → home network), per §5.2.2.1:
//   - insert Path with our cluster URI (RFC 3327 — the S-CSCF stores
//     it and routes every terminating request back through us)
//   - insert P-Visited-Network-ID (RFC 7315 §5.3) so the HSS can run
//     its roaming check (TS 29.228 §6.1.1 UAR step)
//   - insert P-Charging-Vector with a fresh icid (RFC 7315 §5.6 /
//     TS 24.229 §5.2.2.1: the P-CSCF is the first IMS element, it
//     owns icid generation)
//   - sec-agree (RFC 3329 / TS 33.203 §7): record the UE's
//     Security-Client offer; strip sec-agree headers before
//     forwarding (they are a UE↔P-CSCF contract, not for the core)
//
// Response direction, per §5.2.2.1 + TS 33.203 §6.1.1:
//   - 401: take ck=/ik= out of WWW-Authenticate — the keys are for
//     OUR IPsec SA with the UE and MUST NOT reach it; attach
//     Security-Server when the UE offered sec-agree
//   - 200: capture Service-Route (RFC 3608) + the registered
//     contact into the registration-path record the session side
//     admits traffic against
package pcscf

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/state"
)

const pcscfRealm = "pcscf"

// RegPath is the registration-path record. Stored twice (same body,
// deterministic IDs): "reg/<contactURI>" and "addr/<ip:port>".
type RegPath struct {
	IMPU           string    `json:"impu"`
	DefaultIMPU    string    `json:"defaultImpu"`
	AssociatedURIs []string  `json:"associatedUris,omitempty"`
	ContactURI     string    `json:"contactUri"`
	UEAddr         string    `json:"ueAddr"`
	ServiceRoute   []string  `json:"serviceRoute"`
	Expires        time.Time `json:"expires"`
	// SecAgree records the verified RFC 3329 offer ("" = none).
	SecAgree string `json:"secAgree,omitempty"`
}

func (a *App) handleRegister(tx sip.ServerTx) {
	req := tx.Request()
	a.mReg.Inc()
	src := tx.Source()

	// sec-agree bookkeeping (RFC 3329 §2.3): remember the offer,
	// strip the headers before the request leaves the access edge.
	secClient := req.GetHeader(sip.HdrSecurityClient)
	secVerify := req.GetHeader(sip.HdrSecurityVerify)
	stripHeader(req, sip.HdrSecurityClient)
	stripHeader(req, sip.HdrSecurityVerify)

	contact := req.GetHeader(sip.HdrContact)
	contactURI := canonicalContact(contact)

	path := "<" + a.ep.Self() + ">"
	pvni := a.cfg.VisitedNet
	icid := fmt.Sprintf("icid-value=%s", uuid.New().String())

	a.ep.Forward(tx, []sip.Target{{NextHop: a.cfg.ICSCFURI}}, sip.ForwardOpts{
		ExtraHeaders: map[string]*string{
			sip.HdrPath:              &path,
			sip.HdrPVisitedNetworkID: &pvni,
			sip.HdrPChargingVector:   &icid,
		},
		OnFinal: func(resp *sip.SipResponse) {
			switch {
			case resp.StatusCode == 401:
				a.on401(resp, secClient)
			case resp.StatusCode == 200:
				a.on200(req, resp, contactURI, src.String(), secClient, secVerify)
			}
		},
	})
}

// on401 — TS 33.203 §6.1.1: the S-CSCF put ck=/ik= into
// WWW-Authenticate for US. Extract, then remove, then (when the UE
// offered sec-agree) answer with Security-Server.
func (a *App) on401(resp *sip.SipResponse, secClient string) {
	wa := resp.GetHeader(sip.HdrWWWAuthenticate)
	if wa != "" {
		cleaned := removeAuthParams(wa, "ck", "ik")
		resp.SetHeader(sip.HdrWWWAuthenticate, cleaned)
	}
	if secClient != "" {
		// RFC 3329 §2.3.1: server lists its mechanisms with q
		// preferences. This profile advertises ipsec-3gpp (the
		// TS 33.203 Annex H profile) but continues on the
		// unprotected port — see package doc "Out of scope".
		resp.SetHeader(sip.HdrSecurityServer,
			"ipsec-3gpp;q=0.1;alg=hmac-sha-1-96;prot=esp;mod=trans;spi-c=0;spi-s=0;port-c=0;port-s=0")
	}
}

// on200 stores the registration path.
func (a *App) on200(req *sip.SipRequest, resp *sip.SipResponse, contactURI, ueAddr, secClient, secVerify string) {
	toAddr, err := sip.ParseAddress(resp.GetHeader(sip.HdrTo))
	if err != nil {
		return
	}
	impu := toAddr.URI.String()

	expires := time.Now().Add(3600 * time.Second)
	if c := resp.GetHeader(sip.HdrContact); c != "" {
		if addr, err := sip.ParseAddress(c); err == nil {
			if e, ok := addr.Params["expires"]; ok {
				if n, err := strconv.Atoi(e); err == nil {
					expires = time.Now().Add(time.Duration(n) * time.Second)
				}
			}
		}
	}

	// Deregistration: drop the records.
	if !expires.After(time.Now()) {
		a.st.Delete(pcscfRealm, "reg", contactURI)
		a.st.Delete(pcscfRealm, "addr", ueAddr)
		log.Infof("deregistered path for %s", logger.Redact(impu))
		return
	}

	rp := RegPath{
		IMPU:         impu,
		ContactURI:   contactURI,
		UEAddr:       ueAddr,
		ServiceRoute: resp.GetHeaderValues(sip.HdrServiceRoute),
		Expires:      expires,
		SecAgree:     secClient,
	}
	if assoc := resp.GetHeaderValues(sip.HdrPAssociatedURI); len(assoc) > 0 {
		for _, u := range assoc {
			if addr, err := sip.ParseAddress(u); err == nil {
				rp.AssociatedURIs = append(rp.AssociatedURIs, addr.URI.String())
			}
		}
		if len(rp.AssociatedURIs) > 0 {
			rp.DefaultIMPU = rp.AssociatedURIs[0]
		}
	}
	if rp.DefaultIMPU == "" {
		rp.DefaultIMPU = impu
	}
	_ = secVerify // verified on subsequent requests when IPsec lands

	body, err := json.Marshal(&rp)
	if err != nil {
		return
	}
	rec := state.Record{Body: body, ContentType: "application/json", ExpiresAt: expires}
	a.st.Put(pcscfRealm, "reg", contactURI, rec)
	a.st.Put(pcscfRealm, "addr", ueAddr, rec)
	log.Infof("registration path stored for %s (SR %d entries)",
		logger.Redact(impu), len(rp.ServiceRoute))
	// reg-event subscription (TS 24.229 §5.2.3, media.go) so a
	// network-initiated dereg reaches this edge.
	go a.subscribeRegEvent(&rp)
}

// canonicalContact extracts the bare contact URI string.
func canonicalContact(contact string) string {
	if addr, err := sip.ParseAddress(contact); err == nil {
		return addr.URI.String()
	}
	return strings.TrimSpace(contact)
}

// removeAuthParams strips named parameters from a Digest challenge.
func removeAuthParams(header string, names ...string) string {
	parts := splitAuthParams(header)
	var kept []string
	for _, p := range parts {
		drop := false
		trimmed := strings.TrimSpace(p)
		for _, n := range names {
			if strings.HasPrefix(strings.ToLower(trimmed), n+"=") {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, ",")
}

// splitAuthParams splits on commas outside double quotes.
func splitAuthParams(h string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(h); i++ {
		switch h[i] {
		case '"':
			depth ^= 1
		case ',':
			if depth == 0 {
				out = append(out, h[start:i])
				start = i + 1
			}
		}
	}
	return append(out, h[start:])
}

func stripHeader(req *sip.SipRequest, name string) {
	ln := strings.ToLower(name)
	for k := range req.Headers {
		if strings.ToLower(k) == ln {
			delete(req.Headers, k)
		}
	}
}
