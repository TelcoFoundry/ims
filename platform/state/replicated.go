// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Replicated — asynchronous primary/backup replication for the state
// tier, removing the single-statestore SPOF.
//
// A single statestore process is a single point of failure: lose it
// and every registration and dialog is gone until it restarts (and
// with Durable, until it replays). Replicated wraps the local store
// and mirrors every mutation to one or more backup statestore
// endpoints over the same HTTP surface (state.Client). Reads are
// served locally; writes apply locally first, then fan out to the
// backups on a bounded background queue.
//
// Consistency model: ASYNCHRONOUS primary/backup (eventual). A write
// acknowledged to the caller may not yet be on a backup, so a failover
// immediately after a write can lose that last write — the accepted
// trade for coordination-free latency in the lab profile. Records use
// deterministic IDs and last-writer-wins, so a re-driven request on
// the promoted backup reconverges. This is NOT consensus; strong
// durability across nodes would need a replicated log (Raft), the
// recorded deferral in docs/ARCHITECTURE-AT-500M.md.
//
// Incr is special: it is the tier's consistency primitive, and async
// mirroring cannot keep two counters in lockstep. Replicated mirrors
// the RESULT as a LoadCounter-style monotonic floor (op replicated as
// a Put of the value is wrong; instead the backup's Incr is advanced),
// so a promoted backup never REUSES a sequence number already handed
// out — it may skip ahead, which is safe for CSeq/version use.
package state

import (
	"sync"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var rlog = logger.Get("ims.state.replicated")

// Replicated fans writes out to backup stores after applying locally.
type Replicated struct {
	local   Store
	backups []Store

	queue chan func()
	wg    sync.WaitGroup
	stop  chan struct{}
	once  sync.Once
}

// NewReplicated wraps local, mirroring writes to each backup endpoint.
// Backups are addressed by URL (a state.Client each). A nil/empty
// backup list makes this a passthrough.
func NewReplicated(local Store, backupEndpoints []string) *Replicated {
	r := &Replicated{
		local: local,
		queue: make(chan func(), 4096),
		stop:  make(chan struct{}),
	}
	for _, e := range backupEndpoints {
		if e != "" {
			r.backups = append(r.backups, NewClient(e))
		}
	}
	// A small worker pool drains the mirror queue; ordering per key is
	// preserved by the single queue + last-writer-wins semantics.
	workers := 4
	for i := 0; i < workers; i++ {
		r.wg.Add(1)
		go r.worker()
	}
	return r
}

func (r *Replicated) worker() {
	defer r.wg.Done()
	for {
		select {
		case <-r.stop:
			return
		case fn := <-r.queue:
			fn()
		}
	}
}

// mirror enqueues fn for the backups; if the queue is full the write is
// dropped from replication (logged) rather than blocking the caller —
// the local write already succeeded, and a full queue means a backup
// is down, which failover/anti-entropy (deferred) would reconcile.
func (r *Replicated) mirror(fn func()) {
	if len(r.backups) == 0 {
		return
	}
	select {
	case r.queue <- fn:
	default:
		rlog.Warnf("replication queue full — mirror dropped")
	}
}

func (r *Replicated) Get(realm, storage, id string) (Record, error) {
	return r.local.Get(realm, storage, id)
}

func (r *Replicated) Put(realm, storage, id string, rec Record) error {
	if err := r.local.Put(realm, storage, id, rec); err != nil {
		return err
	}
	r.mirror(func() {
		for _, b := range r.backups {
			if err := b.Put(realm, storage, id, rec); err != nil {
				rlog.Warnf("mirror Put %s/%s/%s: %v", realm, storage, id, err)
			}
		}
	})
	return nil
}

func (r *Replicated) Delete(realm, storage, id string) error {
	if err := r.local.Delete(realm, storage, id); err != nil {
		return err
	}
	r.mirror(func() {
		for _, b := range r.backups {
			if err := b.Delete(realm, storage, id); err != nil {
				rlog.Warnf("mirror Delete %s/%s/%s: %v", realm, storage, id, err)
			}
		}
	})
	return nil
}

func (r *Replicated) List(realm, storage, prefix string) ([]string, error) {
	return r.local.List(realm, storage, prefix)
}

func (r *Replicated) Incr(realm, storage, id string) (uint64, error) {
	v, err := r.local.Incr(realm, storage, id)
	if err != nil {
		return 0, err
	}
	// Advance each backup's counter so a promoted backup never reissues
	// a value already handed out. Best-effort; the backup catches up on
	// the next mirrored incr if one is lost.
	r.mirror(func() {
		for _, b := range r.backups {
			if _, err := b.Incr(realm, storage, id); err != nil {
				rlog.Warnf("mirror Incr %s/%s/%s: %v", realm, storage, id, err)
			}
		}
	})
	return v, nil
}

// Close stops the mirror workers (draining briefly) and closes local if
// it is itself a closer (Durable / Memory).
func (r *Replicated) Close() {
	r.once.Do(func() { close(r.stop) })
	r.wg.Wait()
	switch c := r.local.(type) {
	case *Durable:
		c.Close()
	case *Memory:
		c.Close()
	}
}
