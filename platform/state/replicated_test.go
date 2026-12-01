// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package state

import (
	"net/http/httptest"
	"testing"
	"time"
)

// TestReplicatedMirrorsWrites: a Put on the primary reaches the backup
// store over the HTTP surface (asynchronously).
func TestReplicatedMirrorsWrites(t *testing.T) {
	backupMem := NewMemory()
	defer backupMem.Close()
	backup := httptest.NewServer(&Server{S: backupMem})
	defer backup.Close()

	primary := NewMemory()
	r := NewReplicated(primary, []string{backup.URL})
	defer r.Close()

	if err := r.Put("scscf", "reg", "impi-1", Record{Body: []byte("v1")}); err != nil {
		t.Fatal(err)
	}
	// Local is synchronous.
	if rec, err := r.Get("scscf", "reg", "impi-1"); err != nil || string(rec.Body) != "v1" {
		t.Fatalf("local read: %q %v", rec.Body, err)
	}
	// Backup receives it asynchronously — poll briefly.
	if !eventually(2*time.Second, func() bool {
		rec, err := backupMem.Get("scscf", "reg", "impi-1")
		return err == nil && string(rec.Body) == "v1"
	}) {
		t.Fatal("backup never received the mirrored write")
	}

	// Delete also mirrors.
	r.Delete("scscf", "reg", "impi-1")
	if !eventually(2*time.Second, func() bool {
		_, err := backupMem.Get("scscf", "reg", "impi-1")
		return err == ErrNotFound
	}) {
		t.Fatal("backup never received the mirrored delete")
	}
}

// TestReplicatedIncrAdvancesBackup: mirrored Incr advances the backup's
// counter so a promoted backup never reissues a handed-out value.
func TestReplicatedIncrAdvancesBackup(t *testing.T) {
	backupMem := NewMemory()
	defer backupMem.Close()
	backup := httptest.NewServer(&Server{S: backupMem})
	defer backup.Close()

	primary := NewMemory()
	r := NewReplicated(primary, []string{backup.URL})
	defer r.Close()

	var last uint64
	for i := 0; i < 5; i++ {
		last, _ = r.Incr("scscf", "cseq", "dlg-1")
	}
	if last != 5 {
		t.Fatalf("primary counter = %d, want 5", last)
	}
	if !eventually(2*time.Second, func() bool {
		// The backup should have advanced to 5; its next incr is > 5.
		v, _ := backupMem.Incr("scscf", "cseq", "dlg-1")
		return v > 5
	}) {
		t.Fatal("backup counter did not advance")
	}
}

// TestReplicatedNoBackupsIsPassthrough: with no backups, writes just
// hit the local store.
func TestReplicatedNoBackupsIsPassthrough(t *testing.T) {
	r := NewReplicated(NewMemory(), nil)
	defer r.Close()
	if err := r.Put("a", "b", "c", Record{Body: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if rec, err := r.Get("a", "b", "c"); err != nil || string(rec.Body) != "x" {
		t.Fatalf("passthrough read: %q %v", rec.Body, err)
	}
}

func eventually(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}
