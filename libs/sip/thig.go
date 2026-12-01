// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// THIG — Topology Hiding Internetwork Gateway (TS 24.229 §5.10.4).
//
// When SIP signalling crosses to an untrusted network the operator's
// internal topology — the chain of Via / Record-Route / Route / Path
// entries naming internal CSCFs — must not leak. THIG replaces that
// chain with a single ENCRYPTED token the hiding network can later
// decrypt to restore the original entries, so routing still works on
// the return path while the peer sees only the border gateway.
//
// This library is the reversible transform: AES-256-GCM over a key
// derived from a shared secret (SHA-256 of THIG_SECRET). A random
// 96-bit nonce is prepended to the ciphertext and the whole thing is
// base64url-encoded so it rides inside a SIP header parameter. GCM's
// authentication tag means a tampered token fails to decrypt rather
// than restoring forged routing.
//
// Spec anchor: specs/3gpp/... TS 24.229 §5.10.4 (loaded PDF);
// the encrypted-comment mechanism this modernises is the original
// RFC 3261 §26/§16 tokenised-by scheme.
package sip

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// THIG performs the reversible topology-hiding transform.
type THIG struct {
	aead cipher.AEAD
	host string // this gateway's identifier, stamped as tokenized-by
}

// NewTHIG builds a THIG from a shared secret and the gateway host.
// A empty secret returns nil (topology hiding disabled).
func NewTHIG(secret, host string) *THIG {
	if secret == "" {
		return nil
	}
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	return &THIG{aead: aead, host: host}
}

// sep joins/splits multiple header entries inside one token. A raw
// newline cannot appear in a SIP header value, so it is a safe
// in-token separator.
const thigSep = "\n"

// Encrypt tokenizes a list of header field values into one opaque
// base64url string.
func (t *THIG) Encrypt(entries []string) string {
	plain := []byte(strings.Join(entries, thigSep))
	nonce := make([]byte, t.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	ct := t.aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(ct)
}

// Decrypt restores the header field values from a token, or errors if
// the token is malformed or fails authentication.
func (t *THIG) Decrypt(token string) ([]string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, err
	}
	ns := t.aead.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("thig: token too short")
	}
	plain, err := t.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return nil, err
	}
	return strings.Split(string(plain), thigSep), nil
}

// Host is the gateway identifier (for the tokenized-by parameter).
func (t *THIG) Host() string { return t.host }
