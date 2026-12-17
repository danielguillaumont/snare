package relay

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// Server is the Go relay (snare relay serve).
type Server struct {
	cfg Config
	st  *Store
	log *slog.Logger
}

// NewServer checks cfg and applies its caps to st.
func NewServer(cfg Config, st *Store, log *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.MaxStored > 0 {
		st.MaxStored = cfg.MaxStored
	}
	if cfg.MaxPerDay > 0 {
		st.MaxPerDay = cfg.MaxPerDay
	}
	if cfg.MaxPerSource > 0 {
		st.MaxPerSource = cfg.MaxPerSource
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{cfg: cfg, st: st, log: log}, nil
}

func answer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, AnswerBody)
}

func (s *Server) authed(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return r.Method == http.MethodGet && r.URL.Path == s.cfg.PollPath &&
		subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Key)) == 1
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10)) // bodies are never kept
	if s.authed(r) {
		s.poll(w, r)
		return
	}
	if r.URL.Path != s.cfg.PollPath && Keep(r.URL.Path, s.cfg.URLPath, r.Header) {
		e := Envelope{IP: s.clientIP(r), Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery,
			UA: r.UserAgent(), Authorization: r.Header.Get("Authorization"), XAPIKey: r.Header.Get("X-Api-Key"), APIKey: r.Header.Get("Api-Key")}
		if _, err := s.st.Add(r.Context(), e); err != nil {
			s.log.Error("relay: store", "err", err)
		}
	}
	answer(w)
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	var after int64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"after must be an envelope id"}`)
			return
		}
		after = n
	}
	if after > 0 {
		if err := s.st.Ack(r.Context(), after); err != nil {
			s.log.Error("relay: ack", "err", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	b, err := s.st.After(r.Context(), after, MaxBatch)
	if err != nil {
		s.log.Error("relay: poll", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	b.URLPath = s.cfg.URLPath
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
