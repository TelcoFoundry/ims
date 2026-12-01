// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package state

import (
	"net/http/httptest"
	"testing"
	"time"
)

// storeContract exercises the Store interface — run against BOTH
// implementations so Memory and Client/Server can never diverge.
func storeContract(t *testing.T, s Store) {
	t.Helper()
	if _, err := s.Get("r", "st", "missing"); err != ErrNotFound {
		t.Fatalf("missing record: %v", err)
	}
	rec := Record{Body: []byte(`{"a":1}`), ContentType: "application/json"}
	if err := s.Put("r", "st", "reg-alice", rec); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("r", "st", "reg-alice")
	if err != nil || string(got.Body) != `{"a":1}` {
		t.Fatalf("get: %v %q", err, got.Body)
	}
	// Idempotent overwrite (deterministic-ID contract).
	rec.Body = []byte(`{"a":2}`)
	if err := s.Put("r", "st", "reg-alice", rec); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Get("r", "st", "reg-alice")
	if string(got.Body) != `{"a":2}` {
		t.Fatalf("overwrite: %q", got.Body)
	}
	// TTL: an expired record is invisible.
	exp := Record{Body: []byte("x"), ExpiresAt: time.Now().Add(-time.Second)}
	s.Put("r", "st", "expired", exp)
	if _, err := s.Get("r", "st", "expired"); err != ErrNotFound {
		t.Fatalf("expired visible: %v", err)
	}
	// List by prefix.
	s.Put("r", "st", "reg-bob", Record{Body: []byte("b")})
	ids, err := s.List("r", "st", "reg-")
	if err != nil || len(ids) != 2 {
		t.Fatalf("list: %v %v", err, ids)
	}
	// Idempotent delete.
	if err := s.Delete("r", "st", "reg-alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("r", "st", "reg-alice"); err != nil {
		t.Fatal("second delete must be a no-op")
	}
}

func TestMemoryStore(t *testing.T) {
	m := NewMemory()
	defer m.Close()
	storeContract(t, m)
}

func TestHTTPStore(t *testing.T) {
	m := NewMemory()
	defer m.Close()
	ts := httptest.NewServer(&Server{S: m})
	defer ts.Close()
	storeContract(t, NewClient(ts.URL))
}
