// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// In-memory Store: 256 lock-sharded maps.
//
// Sharding is by FNV-1a of the full record key. 256 shards is not
// tuned — it only needs to be well above the worker-goroutine count
// so the P99 lock hold time stays a map operation, not a queue.
// TTL enforcement is lazy (expired records are invisible to Get) plus
// a 30s janitor sweep so memory is actually reclaimed under the
// re-REGISTER churn of a big registrar.
package state

import (
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"time"
)

const memShards = 256

type memShard struct {
	mu   sync.RWMutex
	recs map[string]Record
}

// Memory is the in-process Store.
type Memory struct {
	shards [memShards]*memShard
	stop   chan struct{}
	once   sync.Once

	ctrMu    sync.Mutex
	counters map[string]uint64
}

func NewMemory() *Memory {
	m := &Memory{stop: make(chan struct{}), counters: map[string]uint64{}}
	for i := range m.shards {
		m.shards[i] = &memShard{recs: make(map[string]Record)}
	}
	go m.janitor()
	return m
}

// Incr atomically bumps a named counter.
func (m *Memory) Incr(realm, storage, id string) (uint64, error) {
	k := key(realm, storage, id)
	m.ctrMu.Lock()
	m.counters[k]++
	v := m.counters[k]
	m.ctrMu.Unlock()
	return v, nil
}

// Close stops the janitor goroutine (tests).
func (m *Memory) Close() { m.once.Do(func() { close(m.stop) }) }

// KV is one exported record (snapshot/replay unit). Counter is set and
// Rec nil for a counter entry; otherwise Rec holds the record.
type KV struct {
	Realm   string  `json:"realm"`
	Storage string  `json:"storage"`
	ID      string  `json:"id"`
	Rec     *Record `json:"rec,omitempty"`
	Counter uint64  `json:"counter,omitempty"`
}

// Snapshot exports every live (non-expired) record and every counter —
// the durable-tier point-in-time image (used by Durable to checkpoint).
func (m *Memory) Snapshot() []KV {
	var out []KV
	for _, s := range m.shards {
		s.mu.RLock()
		for k, rec := range s.recs {
			if expired(rec) {
				continue
			}
			r, st, id := splitKey(k)
			rc := rec
			out = append(out, KV{Realm: r, Storage: st, ID: id, Rec: &rc})
		}
		s.mu.RUnlock()
	}
	m.ctrMu.Lock()
	for k, v := range m.counters {
		r, st, id := splitKey(k)
		out = append(out, KV{Realm: r, Storage: st, ID: id, Counter: v})
	}
	m.ctrMu.Unlock()
	return out
}

// LoadRecord restores a record verbatim (snapshot/WAL replay).
func (m *Memory) LoadRecord(realm, storage, id string, rec Record) { m.Put(realm, storage, id, rec) }

// LoadCounter restores a counter to at least v (monotonic: a replayed
// value never moves a counter backwards).
func (m *Memory) LoadCounter(realm, storage, id string, v uint64) {
	k := key(realm, storage, id)
	m.ctrMu.Lock()
	if v > m.counters[k] {
		m.counters[k] = v
	}
	m.ctrMu.Unlock()
}

// splitKey is the inverse of key(): "realm/storage/id…" (id may itself
// contain slashes, so only the first two separators are structural).
func splitKey(k string) (realm, storage, id string) {
	first := strings.IndexByte(k, '/')
	if first < 0 {
		return k, "", ""
	}
	second := strings.IndexByte(k[first+1:], '/')
	if second < 0 {
		return k[:first], k[first+1:], ""
	}
	second += first + 1
	return k[:first], k[first+1 : second], k[second+1:]
}

func key(realm, storage, id string) string { return realm + "/" + storage + "/" + id }

func (m *Memory) shard(k string) *memShard {
	h := fnv.New32a()
	h.Write([]byte(k))
	return m.shards[h.Sum32()%memShards]
}

func (m *Memory) Get(realm, storage, id string) (Record, error) {
	k := key(realm, storage, id)
	s := m.shard(k)
	s.mu.RLock()
	rec, ok := s.recs[k]
	s.mu.RUnlock()
	if !ok || expired(rec) {
		return Record{}, ErrNotFound
	}
	return rec, nil
}

func (m *Memory) Put(realm, storage, id string, rec Record) error {
	k := key(realm, storage, id)
	s := m.shard(k)
	s.mu.Lock()
	s.recs[k] = rec
	s.mu.Unlock()
	return nil
}

func (m *Memory) Delete(realm, storage, id string) error {
	k := key(realm, storage, id)
	s := m.shard(k)
	s.mu.Lock()
	delete(s.recs, k)
	s.mu.Unlock()
	return nil
}

func (m *Memory) List(realm, storage, prefix string) ([]string, error) {
	want := key(realm, storage, prefix)
	base := key(realm, storage, "")
	var out []string
	for _, s := range m.shards {
		s.mu.RLock()
		for k, rec := range s.recs {
			if strings.HasPrefix(k, want) && !expired(rec) {
				out = append(out, strings.TrimPrefix(k, base))
			}
		}
		s.mu.RUnlock()
	}
	sort.Strings(out)
	return out, nil
}

func expired(r Record) bool {
	return !r.ExpiresAt.IsZero() && time.Now().After(r.ExpiresAt)
}

func (m *Memory) janitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			for _, s := range m.shards {
				s.mu.Lock()
				for k, rec := range s.recs {
					if expired(rec) {
						delete(s.recs, k)
					}
				}
				s.mu.Unlock()
			}
		}
	}
}
