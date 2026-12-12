package store

import (
	"context"
	"testing"
	"time"
)

func TestRelayStateRoundTrip(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if r, err := s.RelayState(ctx); err != nil || r != (RelayState{}) {
		t.Fatalf("fresh: %+v %v", r, err)
	}
	want := RelayState{Source: "https://r.example/x", Cursor: 42, Dropped: 3, LastOK: time.UnixMilli(1765500000000).UTC(), LastError: "timeout", LastErrorAt: time.UnixMilli(1765400000000).UTC()}
	if err := s.SaveRelayState(ctx, want); err != nil {
		t.Fatal(err)
	}
	want.Cursor = 43
	if err := s.SaveRelayState(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.RelayState(ctx); err != nil || got != want {
		t.Fatalf("got %+v want %+v (%v)", got, want, err)
	}
}
