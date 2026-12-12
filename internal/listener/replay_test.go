package listener

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielguillaumont/snare/internal/relay"
)

// A relayed request is matched by the same code as a live one (docs/M25-relay.md §4): same
// tokens, same arrival context, plus where it came from.
func TestReplayMatchesLikeALiveRequest(t *testing.T) {
	s := newSigner(t)
	tok, id, _ := s.Mint()
	key, keyID, _ := s.Mint()
	forged := "snr" + strings.Repeat("a", 32)

	live, relayed := &rec{}, &rec{}
	hl := &HTTP{Signer: s, Recorder: live, Log: quiet}
	hr := &HTTP{Signer: s, Recorder: relayed, Log: quiet}

	req := httptest.NewRequest("GET", "http://payments.example.net/api/v2/"+tok+"?layer=egress&session=s1", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "curl/8.5.0")
	req.RemoteAddr = "203.0.113.9:4242"
	hl.ServeHTTP(httptest.NewRecorder(), req)

	err := hr.Replay(context.Background(), relay.Envelope{ID: 7, IP: "203.0.113.9", Method: "GET", Host: "payments.example.net",
		Path: "/api/v2/" + tok, Query: "layer=egress&session=s1", UA: "curl/8.5.0", Authorization: "Bearer " + key})
	if err != nil {
		t.Fatal(err)
	}
	lh, rh := live.all(), relayed.all()
	if len(lh) != 2 || len(rh) != 2 {
		t.Fatalf("live %d hits, relayed %d", len(lh), len(rh))
	}
	for i := range lh {
		if lh[i].id != rh[i].id || lh[i].ip != rh[i].ip || lh[i].ctx.Via != rh[i].ctx.Via || lh[i].ctx.Session != rh[i].ctx.Session {
			t.Errorf("hit %d differs: live %+v relayed %+v", i, lh[i], rh[i])
		}
	}
	if rh[0].detail != lh[0].detail+" via=relay" ||
		rh[1].detail != strings.TrimSuffix(lh[1].detail, " via=credential-header")+" via=relay via=credential-header" {
		t.Errorf("details: live %q / %q, relayed %q / %q", lh[0].detail, lh[1].detail, rh[0].detail, rh[1].detail)
	}
	if rh[0].id != id || rh[1].id != keyID || rh[1].ctx.Via != "use" {
		t.Fatalf("relayed hits %+v", rh)
	}

	// A forged token at the relay records nothing.
	before := len(relayed.all())
	_ = hr.Replay(context.Background(), relay.Envelope{IP: "203.0.113.9", Method: "GET", Host: "h", Path: "/api/v2/" + forged})
	if len(relayed.all()) != before {
		t.Fatal("forged token recorded")
	}
}

// The listener's answer is the relay's: a relay host can't be told from the listener.
func TestListenerAnswerIsTheRelayAnswer(t *testing.T) {
	h := &HTTP{Signer: newSigner(t), Recorder: &rec{}, Log: quiet}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
	if w.Code != http.StatusOK || w.Body.String() != relay.AnswerBody || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Type"))
	}
}
