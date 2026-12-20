package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tokenServer issues tokens "t1", "t2", ... lasting life, or fails with
// the status and code set in mode.
type tokenServer struct {
	*httptest.Server
	calls atomic.Int32
	mu    sync.Mutex
	life  time.Duration
	fail  int    // HTTP status to fail with; 0 issues a token
	code  string // error code when failing
}

func newTokenServer(t *testing.T, life time.Duration) *tokenServer {
	ts := &tokenServer{life: life}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := ts.calls.Add(1)
		ts.mu.Lock()
		fail, code, life := ts.fail, ts.code, ts.life
		ts.mu.Unlock()
		if fail != 0 {
			w.WriteHeader(fail)
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": code}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"token": "t" + string(rune('0'+n)), "expires_at": time.Now().Add(life),
		})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (ts *tokenServer) set(fail int, code string, life time.Duration) {
	ts.mu.Lock()
	ts.fail, ts.code, ts.life = fail, code, life
	ts.mu.Unlock()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTokensCachedWhileFresh(t *testing.T) {
	ts := newTokenServer(t, 30*time.Minute)
	tok := &tokens{s: session{API: ts.URL}, lease: "l"}
	for range 3 {
		if got, err := tok.get(context.Background()); err != nil || got != "t1" {
			t.Fatalf("get = %q, %v", got, err)
		}
	}
	if n := ts.calls.Load(); n != 1 {
		t.Errorf("%d fetches for a fresh token, want 1", n)
	}
}

func TestTokensRefreshAheadInBackground(t *testing.T) {
	// A token inside the refresh window is still handed out, and the next
	// one is fetched behind it.
	ts := newTokenServer(t, tokenRefreshAhead-time.Minute)
	tok := &tokens{s: session{API: ts.URL}, lease: "l"}
	if got, _ := tok.get(context.Background()); got != "t1" {
		t.Fatalf("first get = %q", got)
	}
	ts.set(0, "", 30*time.Minute)
	if got, _ := tok.get(context.Background()); got != "t1" {
		t.Errorf("get in the refresh window = %q, want the current t1", got)
	}
	waitFor(t, "background refresh", func() bool { got, _ := tok.get(context.Background()); return got == "t2" })
}

func TestTokensKeepCurrentWhenPlatformDown(t *testing.T) {
	ts := newTokenServer(t, tokenRefreshAhead-time.Minute)
	tok := &tokens{s: session{API: ts.URL}, lease: "l"}
	tok.get(context.Background())
	ts.set(http.StatusBadGateway, "http_error", 0)
	for range 3 {
		if got, err := tok.get(context.Background()); err != nil || got != "t1" {
			t.Fatalf("get with the platform down = %q, %v; want the current t1", got, err)
		}
		waitFor(t, "refresh to finish", func() bool { tok.mu.Lock(); defer tok.mu.Unlock(); return !tok.refreshing })
	}
}

func TestTokensLeaseEndedDropsCurrent(t *testing.T) {
	ts := newTokenServer(t, tokenRefreshAhead-time.Minute)
	tok := &tokens{s: session{API: ts.URL}, lease: "l"}
	tok.get(context.Background())
	ts.set(http.StatusConflict, "lease_not_active", 0)
	tok.get(context.Background()) // starts the refresh that learns the lease ended
	waitFor(t, "refresh to finish", func() bool { tok.mu.Lock(); defer tok.mu.Unlock(); return !tok.refreshing })
	_, err := tok.get(context.Background())
	var ae *apiError
	if !errors.As(err, &ae) || ae.Code != "lease_not_active" {
		t.Errorf("get after the lease ended: %v, want lease_not_active", err)
	}
}

func TestTokensNoTokenPlatformDown(t *testing.T) {
	ts := newTokenServer(t, 30*time.Minute)
	ts.set(http.StatusBadGateway, "http_error", 0)
	tok := &tokens{s: session{API: ts.URL}, lease: "l"}
	if _, err := tok.get(context.Background()); err == nil {
		t.Error("get with no token and the platform down succeeded")
	}
}
