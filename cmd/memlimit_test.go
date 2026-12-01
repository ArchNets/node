//go:build linux

package cmd

import "testing"

func TestComputeAutoMemoryLimitBytes(t *testing.T) {
	const giB = 1024 * 1024 * 1024
	const miB = 1024 * 1024

	if got := computeAutoMemoryLimitBytes(0); got != 0 {
		t.Fatalf("expected 0 for 0 RAM, got %d", got)
	}
	// 2 GiB VPS -> 60% = ~1228 MiB
	got2 := computeAutoMemoryLimitBytes(2 * giB)
	if got2 < 1200*miB || got2 > 1250*miB {
		t.Fatalf("unexpected limit for 2GiB: %d MiB", got2/miB)
	}
	// 8 GiB VPS -> 75% = 6 GiB
	got8 := computeAutoMemoryLimitBytes(8 * giB)
	if got8 != 6*giB {
		t.Fatalf("expected 6GiB for 8GiB RAM, got %d MiB", got8/miB)
	}
	// Upgraded 16 GiB VPS -> scales automatically to 12 GiB
	got16 := computeAutoMemoryLimitBytes(16 * giB)
	if got16 != 12*giB {
		t.Fatalf("expected 12GiB for 16GiB RAM, got %d MiB", got16/miB)
	}
}
