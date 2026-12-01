// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package state

import (
	"sync"
	"testing"
)

// TestIncrAtomic: concurrent Incr on one counter yields every value
// exactly once (no lost updates) — the property event CSeq relies on.
func TestIncrAtomic(t *testing.T) {
	m := NewMemory()
	defer m.Close()

	const goroutines, per = 16, 500
	var wg sync.WaitGroup
	seen := make([]uint64, goroutines*per)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				v, err := m.Incr("r", "s", "k")
				if err != nil {
					t.Errorf("incr: %v", err)
					return
				}
				seen[g*per+i] = v
			}
		}(g)
	}
	wg.Wait()

	counts := map[uint64]int{}
	var max uint64
	for _, v := range seen {
		counts[v]++
		if v > max {
			max = v
		}
	}
	if max != uint64(goroutines*per) {
		t.Fatalf("max counter = %d, want %d", max, goroutines*per)
	}
	for v, c := range counts {
		if c != 1 {
			t.Fatalf("value %d issued %d times (want exactly 1)", v, c)
		}
	}
}
