// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF state-tier records. Realm "scscf", four storages:
//
//	"authctx"  id IMPI          → AuthCtx      TTL 60s
//	"reg"      id IMPU          → Registration TTL = binding expiry
//	"profile"  id IMPU          → ServiceProfile (from Cx User-Data)
//	"odi"      id token         → OdiCtx       TTL 30s (ISC round trip)
//
// Deterministic IDs: re-driving a REGISTER or an ISC continuation
// after a pod kill converges on the same records.
package scscf

import (
	"encoding/json"
	"time"

	"github.com/TelcoFoundry/ims/platform/state"
)

const realm = "scscf"

// AuthCtx is one outstanding IMS-AKA challenge (TS 33.203 §6.1:
// the S-CSCF holds XRES to compare against the protected REGISTER).
type AuthCtx struct {
	IMPI  string `json:"impi"`
	IMPU  string `json:"impu"`
	Nonce string `json:"nonce"` // base64(RAND ‖ AUTN), or random for SIP Digest
	XRES  []byte `json:"xres"`  // AKA XRES, or H(A1) hex for SIP Digest
	CK    []byte `json:"ck,omitempty"`
	IK    []byte `json:"ik,omitempty"`
	// Scheme: "" / "Digest-AKAv1-MD5" = IMS-AKA; "SIP Digest" = the
	// RFC 2617 fallback for non-ISIM subscribers.
	Scheme string `json:"scheme,omitempty"`
}

// Contact is one registered binding.
type Contact struct {
	URI     string    `json:"uri"`  // Contact URI as registered
	Path    []string  `json:"path"` // Path header values (RFC 3327), topmost = P-CSCF
	Expires time.Time `json:"expires"`
	// Source is the P-CSCF-observed UE address (diagnostics only —
	// routing uses Path).
	Source string `json:"source,omitempty"`
}

// Registration is the binding set for one IMPU.
type Registration struct {
	IMPI     string    `json:"impi"`
	Contacts []Contact `json:"contacts"`
}

// Live returns the non-expired contacts.
func (r *Registration) Live() []Contact {
	now := time.Now()
	var out []Contact
	for _, c := range r.Contacts {
		if c.Expires.After(now) {
			out = append(out, c)
		}
	}
	return out
}

// OdiCtx is a pending ISC continuation: the request was sent to an
// AS with Route <as>,<scscf;odi=token>; when it comes back we resume
// iFC evaluation at Index.
type OdiCtx struct {
	ServedUser  string `json:"servedUser"`
	SessionCase int    `json:"sessionCase"` // 0 orig, 1 term
	Index       int    `json:"index"`       // next iFC to evaluate
}

type store struct{ s state.Store }

func getJSON[T any](st state.Store, storage, id string) (*T, error) {
	rec, err := st.Get(realm, storage, id)
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(rec.Body, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func putJSON(st state.Store, storage, id string, v any, ttl time.Duration) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	rec := state.Record{Body: body, ContentType: "application/json"}
	if ttl > 0 {
		rec.ExpiresAt = time.Now().Add(ttl)
	}
	return st.Put(realm, storage, id, rec)
}
