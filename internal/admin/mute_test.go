package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

// Muting a tripwire is never silent (docs/M19-solo-mode.md, Snare's own keys).
func TestMutingCallsOnMute(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	signer, _ := token.NewSigner(bytes.Repeat([]byte{1}, 32))
	var mu sync.Mutex
	var muted []store.Token
	api := &API{Key: []byte(opKey), Signer: signer, Store: st, PublicURL: "https://cb.example.com", Log: quiet,
		OnMute: func(tok store.Token) { mu.Lock(); muted = append(muted, tok); mu.Unlock() }}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	e := &env{t: t, srv: srv, st: st}

	var m MintResponse
	e.call("POST", "/api/tokens", opKey, "", MintRequest{Kind: "canary_url", Label: "honey .env in orders-api"}, 201, &m)
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(muted) }

	e.call("POST", "/api/tokens/"+m.ID+"/disable", opKey, "", nil, http.StatusNoContent, nil)
	if count() != 1 || muted[0].ID != m.ID || muted[0].Label != "honey .env in orders-api" || !muted[0].Disabled {
		t.Fatalf("after disable: %+v", muted)
	}
	e.call("POST", "/api/tokens/"+m.ID+"/enable", opKey, "", nil, http.StatusNoContent, nil)
	e.call("POST", "/api/tokens/no-such-token/disable", opKey, "", nil, http.StatusNotFound, nil)
	if count() != 1 {
		t.Fatalf("enable or a missing token notified: %+v", muted)
	}
}
