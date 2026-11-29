package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A lease ended more than 30 days ago is forgotten, keychain and file; a
// recent end, an active lease and a lease the platform does not list stay.
func TestPurgeEnded(t *testing.T) {
	store := newFakeStore()
	withStore(t, store)
	dir := t.TempDir()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	old := now.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	recent := now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"leases":[
			{"id":"old","status":"ended","ended_at":"` + old + `","ends_at":"` + old + `"},
			{"id":"recent","status":"ended","ended_at":"` + recent + `","ends_at":"` + recent + `"},
			{"id":"live","status":"active","ends_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `"}]}`))
	}))
	defer srv.Close()
	for _, id := range []string{"old", "recent", "live", "unlisted"} {
		if err := os.MkdirAll(filepath.Join(dir, "leases"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(accessPath(dir, id), []byte(`{"host_key":"k"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		store.items[secretAccount(id, "private-passphrase")] = "pass-" + id
	}
	if n := purgeEnded(context.Background(), session{API: srv.URL}, dir, now); n != 1 {
		t.Fatalf("forgot %d leases, want 1", n)
	}
	if _, err := os.Stat(accessPath(dir, "old")); !os.IsNotExist(err) {
		t.Error("the old lease's file is still there")
	}
	if _, ok := store.items[secretAccount("old", "private-passphrase")]; ok {
		t.Error("the old lease's passphrase is still in the keychain")
	}
	for _, id := range []string{"recent", "live", "unlisted"} {
		if _, err := os.Stat(accessPath(dir, id)); err != nil {
			t.Errorf("%s: file gone", id)
		}
		if _, ok := store.items[secretAccount(id, "private-passphrase")]; !ok {
			t.Errorf("%s: passphrase gone", id)
		}
	}
	// The platform unreachable: nothing is forgotten.
	srv.Close()
	if n := purgeEnded(context.Background(), session{API: srv.URL}, dir, now.Add(365*24*time.Hour)); n != 0 {
		t.Errorf("forgot %d with the platform down", n)
	}
}
