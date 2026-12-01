// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Durable — crash-recoverable persistence for the in-process store.
//
// The Memory store loses everything on restart; for the standalone
// statestore process that means a full core restart would drop every
// registration and dialog. Durable wraps Memory with a write-ahead log
// plus periodic snapshots:
//
//	Put/Delete/Incr → append an entry to the WAL, then apply in memory.
//	interval + Close → write a snapshot (the full live image), fsync,
//	                   then truncate the WAL (a compaction checkpoint).
//	boot            → load the snapshot, replay any WAL entries newer
//	                  than it, and resume appending.
//
// This is single-node durability (survives process crash / restart),
// not consensus. Cross-node redundancy is Replicated (replicated.go).
// A record's TTL is honoured on replay: expired records are dropped
// rather than resurrected.
//
// Format: newline-delimited JSON. snapshot.json is an array-free
// stream of KV objects; wal.log is a stream of walEntry objects. Both
// are append/rewrite-only and readable with a plain JSON decoder, so
// no bespoke binary framing to get wrong.
package state

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var dlog = logger.Get("ims.state.durable")

func logSnapshotErr(err error) { dlog.Errorf("snapshot: %v", err) }

const (
	opPut    = 1
	opDelete = 2
	opIncr   = 3
)

type walEntry struct {
	Op      int     `json:"op"`
	Realm   string  `json:"realm"`
	Storage string  `json:"storage"`
	ID      string  `json:"id"`
	Rec     *Record `json:"rec,omitempty"`
	Counter uint64  `json:"counter,omitempty"` // opIncr: resulting value
}

// Durable is a Store that persists mutations to disk.
type Durable struct {
	mem *Memory
	dir string

	mu   sync.Mutex
	wal  *os.File
	walW *bufio.Writer

	stop chan struct{}
	once sync.Once
}

// NewDurable opens (creating if needed) the data directory, restores
// prior state, and starts the snapshot loop.
func NewDurable(dir string, snapshotEvery time.Duration) (*Durable, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("state: durable dir: %w", err)
	}
	d := &Durable{mem: NewMemory(), dir: dir, stop: make(chan struct{})}
	if err := d.restore(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(d.walPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("state: open wal: %w", err)
	}
	d.wal = f
	d.walW = bufio.NewWriter(f)
	if snapshotEvery <= 0 {
		snapshotEvery = 5 * time.Minute
	}
	go d.snapshotLoop(snapshotEvery)
	return d, nil
}

func (d *Durable) walPath() string      { return filepath.Join(d.dir, "wal.log") }
func (d *Durable) snapshotPath() string { return filepath.Join(d.dir, "snapshot.json") }

// restore loads snapshot then replays the WAL on top.
func (d *Durable) restore() error {
	if f, err := os.Open(d.snapshotPath()); err == nil {
		dec := json.NewDecoder(f)
		for {
			var kv KV
			if err := dec.Decode(&kv); err != nil {
				break
			}
			d.applyKV(kv)
		}
		f.Close()
	}
	f, err := os.Open(d.walPath())
	if err != nil {
		return nil // no WAL yet
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for {
		var e walEntry
		if err := dec.Decode(&e); err != nil {
			break // truncated tail (torn last write) stops replay cleanly
		}
		d.applyEntry(e)
	}
	return nil
}

func (d *Durable) applyKV(kv KV) {
	if kv.Rec != nil {
		if !expired(*kv.Rec) {
			d.mem.LoadRecord(kv.Realm, kv.Storage, kv.ID, *kv.Rec)
		}
		return
	}
	if kv.Counter > 0 {
		d.mem.LoadCounter(kv.Realm, kv.Storage, kv.ID, kv.Counter)
	}
}

func (d *Durable) applyEntry(e walEntry) {
	switch e.Op {
	case opPut:
		if e.Rec != nil && !expired(*e.Rec) {
			d.mem.LoadRecord(e.Realm, e.Storage, e.ID, *e.Rec)
		}
	case opDelete:
		d.mem.Delete(e.Realm, e.Storage, e.ID)
	case opIncr:
		d.mem.LoadCounter(e.Realm, e.Storage, e.ID, e.Counter)
	}
}

// append writes one WAL entry and flushes it to the OS (durable to the
// page cache; the periodic snapshot + Close fsync bound data loss to
// the last un-flushed entry on a hard power cut).
func (d *Durable) append(e walEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.walW == nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	d.walW.Write(b)
	d.walW.WriteByte('\n')
	d.walW.Flush()
}

// ── Store interface ───────────────────────────────────────────────

func (d *Durable) Get(realm, storage, id string) (Record, error) {
	return d.mem.Get(realm, storage, id)
}

func (d *Durable) Put(realm, storage, id string, rec Record) error {
	d.append(walEntry{Op: opPut, Realm: realm, Storage: storage, ID: id, Rec: &rec})
	return d.mem.Put(realm, storage, id, rec)
}

func (d *Durable) Delete(realm, storage, id string) error {
	d.append(walEntry{Op: opDelete, Realm: realm, Storage: storage, ID: id})
	return d.mem.Delete(realm, storage, id)
}

func (d *Durable) List(realm, storage, prefix string) ([]string, error) {
	return d.mem.List(realm, storage, prefix)
}

func (d *Durable) Incr(realm, storage, id string) (uint64, error) {
	v, err := d.mem.Incr(realm, storage, id)
	if err != nil {
		return 0, err
	}
	d.append(walEntry{Op: opIncr, Realm: realm, Storage: storage, ID: id, Counter: v})
	return v, nil
}

// ── snapshot / compaction ─────────────────────────────────────────

func (d *Durable) snapshotLoop(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			if err := d.Snapshot(); err != nil {
				logSnapshotErr(err)
			}
		}
	}
}

// Snapshot writes the full live image to a temp file, fsyncs, renames
// it over snapshot.json (atomic replace), and truncates the WAL. A
// crash mid-snapshot leaves the prior snapshot + full WAL intact.
func (d *Durable) Snapshot() error {
	image := d.mem.Snapshot()
	tmp := d.snapshotPath() + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, kv := range image {
		if err := enc.Encode(kv); err != nil {
			f.Close()
			return err
		}
	}
	w.Flush()
	f.Sync()
	f.Close()
	if err := os.Rename(tmp, d.snapshotPath()); err != nil {
		return err
	}
	// Truncate the WAL: every entry up to now is captured in the
	// snapshot. Hold the append lock so no write is lost in the gap.
	// Reopen with O_TRUNC rather than File.Truncate — the latter does
	// not reliably shrink a handle opened O_APPEND on Windows.
	d.mu.Lock()
	defer d.mu.Unlock()
	d.walW.Flush()
	d.wal.Close()
	nw, err := os.OpenFile(d.walPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	d.wal = nw
	d.walW = bufio.NewWriter(nw)
	return nil
}

// crashForTest simulates an unclean stop: it halts the snapshot loop
// and releases the WAL handle WITHOUT writing a snapshot, so a reopen
// must recover from the WAL alone. Test-only.
func (d *Durable) crashForTest() {
	d.once.Do(func() { close(d.stop) })
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mem.Close()
	if d.wal != nil {
		d.walW.Flush()
		d.wal.Close()
		d.wal = nil
		d.walW = nil
	}
}

// Close snapshots a final image and stops the loop.
func (d *Durable) Close() error {
	d.once.Do(func() { close(d.stop) })
	if err := d.Snapshot(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mem.Close()
	if d.wal != nil {
		d.wal.Close()
		d.wal = nil
		d.walW = nil
	}
	return nil
}
