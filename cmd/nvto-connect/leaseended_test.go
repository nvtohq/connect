package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLeaseEnded(t *testing.T) {
	status := map[string]string{"a": "active", "b": "ended"}
	for _, single := range []bool{true, false} {
		fail := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case fail:
				http.Error(w, "down", http.StatusBadGateway)
			case r.URL.Path == "/v1/leases":
				w.Write([]byte(`{"leases":[{"id":"a","status":"active"},{"id":"b","status":"ended"}]}`))
			case single && strings.HasPrefix(r.URL.Path, "/v1/leases/"):
				id := strings.TrimPrefix(r.URL.Path, "/v1/leases/")
				if st, ok := status[id]; ok {
					w.Write([]byte(`{"id":"` + id + `","status":"` + st + `"}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"error":{"code":"not_found","message":"not found"}}`))
			default:
				// A platform from before the single-lease endpoint.
				http.NotFound(w, r)
			}
		}))
		s := session{API: srv.URL, Token: "t"}
		ctx := context.Background()
		if ended, known := leaseEnded(ctx, s, "a"); ended || !known {
			t.Errorf("single=%v active lease: ended=%v known=%v", single, ended, known)
		}
		if ended, known := leaseEnded(ctx, s, "b"); !ended || !known {
			t.Errorf("single=%v ended lease: ended=%v known=%v", single, ended, known)
		}
		// A lease the platform does not know, or a platform that cannot
		// be asked, is no reason to disconnect.
		if ended, known := leaseEnded(ctx, s, "c"); ended || known {
			t.Errorf("single=%v unknown lease: ended=%v known=%v", single, ended, known)
		}
		fail = true
		if ended, known := leaseEnded(ctx, s, "b"); ended || known {
			t.Errorf("single=%v platform down: ended=%v known=%v", single, ended, known)
		}
		srv.Close()
	}
}
