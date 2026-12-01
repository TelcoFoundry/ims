// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package diameter

import "testing"

// TestCxPoolHRWDeterministic: the primary peer for a key is a pure
// function of the address set — every replica agrees, and the map
// is stable across calls.
func TestCxPoolHRWDeterministic(t *testing.T) {
	addrs := []string{"hss-a:3868", "hss-b:3868", "hss-c:3868"}
	for _, key := range []string{"001010000000001@ims", "bob@ims", "tel:+1555"} {
		first := hrwOwner(addrs, key)
		for i := 0; i < 20; i++ {
			if got := hrwOwner(addrs, key); got != first {
				t.Fatalf("key %q: unstable owner %q vs %q", key, got, first)
			}
		}
		// Reordering the member list must not change the winner.
		shuffled := []string{addrs[2], addrs[0], addrs[1]}
		if got := hrwOwner(shuffled, key); got != first {
			t.Fatalf("key %q: owner changed under reorder: %q vs %q", key, got, first)
		}
	}
}

// TestCxPoolSpread: keys distribute across the shard set (not all
// pinned to one peer).
func TestCxPoolSpread(t *testing.T) {
	addrs := []string{"a:1", "b:1", "c:1", "d:1"}
	seen := map[string]int{}
	for i := 0; i < 400; i++ {
		seen[hrwOwner(addrs, string(rune('A'+i%26))+itoa(i))]++
	}
	if len(seen) < len(addrs) {
		t.Fatalf("keys pinned to %d/%d peers: %v", len(seen), len(addrs), seen)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
