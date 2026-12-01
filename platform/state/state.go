// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package state — the session-state tier of the IMS core.
//
// THE STATELESS CONTRACT (docs/ARCHITECTURE-AT-500M.md §2): no CSCF
// holds authoritative subscriber-visible state in process memory. A
// P/I/S-CSCF pod can be killed at any instant and a replica resumes
// every registration and every dialog, because the authoritative copy
// of that state is a Record in this tier.
//
// The tier is modelled on the 3GPP UDSF (Nudsf_DataRepository,
// TS 29.598): a Record is opaque bytes plus metadata, addressed by
// (realm, storage, recordID) where
//
//	realm    = the owning NF type   ("scscf", "pcscf", "hss")
//	storage  = the state class      ("reg", "dialog", "authctx")
//	recordID = DETERMINISTIC key derived from protocol identifiers
//	           ("reg-<impi>", "dlg-<callid>-<ltag>-<rtag>")
//
// Deterministic record IDs are what make every write idempotent: a
// replica re-driving a half-finished REGISTER converges on the same
// record instead of duplicating it.
//
// Three implementations share the Store interface:
//
//	Memory — sharded in-process map. Unit tests and single-binary lab.
//	Client — HTTP client to a statestore process (cmd/statestore).
//	(prod) — the same HTTP surface backed by a sharded Valkey/Redis
//	         cluster; NFs never see the difference. NFs NEVER talk to
//	         the backing engine directly — the API boundary is what
//	         lets the store shard/migrate without touching CSCF code.
package state

import (
	"errors"
	"time"
)

// Record is one unit of session state. Body is opaque to the tier
// (the owning NF defines the schema; JSON in this codebase).
type Record struct {
	Body        []byte    `json:"body"`
	ContentType string    `json:"contentType"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"` // zero = no TTL
}

// ErrNotFound is returned by Get for a missing/expired record.
var ErrNotFound = errors.New("state: record not found")

// Store is the one interface every NF binds to.
type Store interface {
	// Get returns the record or ErrNotFound.
	Get(realm, storage, id string) (Record, error)
	// Put creates or replaces the record (idempotent by design —
	// callers use deterministic IDs).
	Put(realm, storage, id string, rec Record) error
	// Delete removes the record. Deleting a missing record is a
	// no-op, not an error: deletes must be idempotent too.
	Delete(realm, storage, id string) error
	// List returns the IDs in (realm, storage) with the given prefix.
	// Operational/OAM surface — the fast path never scans.
	List(realm, storage, prefix string) ([]string, error)
	// Incr atomically increments and returns a named counter. This
	// is the tier's ONE consistency primitive: it gives monotonic,
	// collision-free sequence numbers across concurrent callers and
	// (via the HTTP statestore) across replicas — used for in-dialog
	// CSeq and event-version counters where last-writer-wins on a
	// Record would corrupt the sequence.
	Incr(realm, storage, id string) (uint64, error)
}

// Open returns a Store for the configured endpoint:
//
//	""            → in-process Memory store (single-binary lab / tests)
//	"http://host" → Client against a statestore process
func Open(endpoint string) Store {
	if endpoint == "" {
		return NewMemory()
	}
	return NewClient(endpoint)
}
