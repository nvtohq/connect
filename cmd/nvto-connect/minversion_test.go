package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every request says which release sent it, and the platform's refusal of
// an old release comes back as clientOutdated.
func TestClientOutdated(t *testing.T) {
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusUpgradeRequired)
		w.Write([]byte(`{"error":{"code":"client_outdated","message":"NVTO Connect 0.1.15 or later is required"}}`))
	}))
	defer srv.Close()
	err := call(context.Background(), session{API: srv.URL}, "POST", "/v1/leases/x/connect-token", nil, nil)
	var ae *apiError
	if !errors.As(err, &ae) || ae.Code != clientOutdated || !strings.Contains(ae.Message, "0.1.15") {
		t.Fatalf("err = %v", err)
	}
	if ua != "nvto-connect/"+version {
		t.Errorf("User-Agent = %q", ua)
	}
}
