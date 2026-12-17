package alert

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// docs/M27-hardening.md §3: a failed delivery names the status, never the response body, so
// a sink test can't be used to read an internal service.
func TestSinkErrorsCarryStatusOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("internal-admin-panel secret=hunter2"))
	}))
	defer srv.Close()
	err := postJSON(context.Background(), srv.Client(), srv.URL, []byte(`{}`), nil)
	if err == nil || strings.Contains(err.Error(), "hunter2") || err.Error() != "status 403" {
		t.Fatalf("err = %v", err)
	}
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 403 || !strings.Contains(se.Excerpt, "hunter2") {
		t.Fatalf("excerpt for the server log: %+v", se)
	}
}
