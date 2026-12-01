// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package membership

import "testing"

// TestDeterministic: the same inputs always elect the same owner
// regardless of member-list order — the property the I-CSCF's
// S-CSCF selection depends on.
func TestDeterministic(t *testing.T) {
	a := Owner([]string{"s1", "s2", "s3"}, "impi-1")
	b := Owner([]string{"s3", "s1", "s2"}, "impi-1")
	if a == "" || a != b {
		t.Fatalf("order dependence: %q vs %q", a, b)
	}
}

// TestMinimalReshuffle: removing one member moves only that member's
// keys (rendezvous property).
func TestMinimalReshuffle(t *testing.T) {
	members := []string{"s1", "s2", "s3", "s4"}
	moved := 0
	total := 1000
	for i := 0; i < total; i++ {
		key := string(rune('a'+i%26)) + string(rune('0'+i%10)) + string(rune(i))
		before := Owner(members, key)
		after := Owner([]string{"s1", "s2", "s3"}, key) // s4 leaves
		if before != "s4" && before != after {
			moved++
		}
	}
	if moved != 0 {
		t.Fatalf("%d keys moved that were not owned by the leaver", moved)
	}
}

func TestEmpty(t *testing.T) {
	if Owner(nil, "k") != "" {
		t.Fatal("empty set must elect nobody")
	}
}
