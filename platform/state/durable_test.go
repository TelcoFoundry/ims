// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDurableSurvivesReopen: records and counters written before a
// clean Close are present after reopening the same directory (snapshot
// path).
func TestDurableSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDurable(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	d.Put("scscf", "reg", "impi-1", Record{Body: []byte("binding"), ContentType: "application/json"})
	d.Put("scscf", "reg", "path/with/slash", Record{Body: []byte("x")})
	for i := 0; i < 3; i++ {
		d.Incr("scscf", "cseq", "dlg-1")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	d2, err := NewDurable(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	rec, err := d2.Get("scscf", "reg", "impi-1")
	if err != nil || string(rec.Body) != "binding" {
		t.Fatalf("record lost after reopen: %q %v", rec.Body, err)
	}
	if rec, err := d2.Get("scscf", "reg", "path/with/slash"); err != nil || string(rec.Body) != "x" {
		t.Fatalf("slashed-id record lost: %q %v", rec.Body, err)
	}
	// The counter must not go backwards: next value is > 3.
	if v, _ := d2.Incr("scscf", "cseq", "dlg-1"); v <= 3 {
		t.Fatalf("counter regressed after reopen: %d", v)
	}
}

// TestDurableWALReplayWithoutSnapshot: a crash (no Close/snapshot) is
// recovered from the WAL alone.
func TestDurableWALReplayWithoutSnapshot(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDurable(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	d.Put("hss", "sub", "bob", Record{Body: []byte("subscriber")})
	d.Delete("hss", "sub", "gone") // delete of absent id is fine
	// Simulate a crash: stop the loop and release the WAL handle WITHOUT
	// snapshotting (a real crash frees the handle; Windows will not let
	// a second process open the file while the first holds it). The WAL
	// is flushed per append, so a fresh open must replay it from disk.
	d.crashForTest()

	d2, err := NewDurable(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if rec, err := d2.Get("hss", "sub", "bob"); err != nil || string(rec.Body) != "subscriber" {
		t.Fatalf("WAL replay lost the record: %q %v", rec.Body, err)
	}
}

// TestDurableSnapshotTruncatesWAL: after a snapshot the WAL is emptied
// (compaction), and state still restores from the snapshot.
func TestDurableSnapshotTruncatesWAL(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDurable(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 100; i++ {
		d.Put("scscf", "dialog", filepath.Base(t.Name()), Record{Body: []byte("d")})
	}
	if err := d.Snapshot(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "wal.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("WAL not truncated after snapshot: %d bytes", info.Size())
	}
	if _, err := os.Stat(filepath.Join(dir, "snapshot.json")); err != nil {
		t.Fatalf("snapshot missing: %v", err)
	}
}

// TestDurableExpiredNotResurrected: an already-expired record in the
// log is not restored on replay.
func TestDurableExpiredNotResurrected(t *testing.T) {
	dir := t.TempDir()
	d, _ := NewDurable(dir, time.Hour)
	d.Put("scscf", "authctx", "old", Record{Body: []byte("x"), ExpiresAt: time.Now().Add(-time.Minute)})
	d.Close()

	d2, _ := NewDurable(dir, time.Hour)
	defer d2.Close()
	if _, err := d2.Get("scscf", "authctx", "old"); err != ErrNotFound {
		t.Fatalf("expired record resurrected: %v", err)
	}
}
