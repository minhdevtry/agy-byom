package config

import "testing"

func TestNormalizeFallbackOnStatuses(t *testing.T) {
	got, err := normalizeFallbackOnStatuses([]string{" 402 ", "402", "4XX", "any", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"402", "4xx", "any"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNormalizeFallbackOnStatusesRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"abc", "42", "600", "402x", "1xx", "2xx", "3xx", "200", "302"} {
		if _, err := normalizeFallbackOnStatuses([]string{bad}); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}
