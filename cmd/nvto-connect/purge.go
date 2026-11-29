package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// keepAfterEnd is how long a lease's secrets are kept on this computer
// after the platform says the lease ended: a lease that comes back (an
// operator's correction, a mistaken end) still opens its private folder
// in that time, and after it nothing of the lease is left here.
const keepAfterEnd = 30 * 24 * time.Hour

// purgeEnded forgets the leases on this computer that the platform reports
// ended more than keepAfterEnd ago: their keychain items and their files.
// A lease the platform does not list, or cannot be asked about, is kept.
// It returns how many were forgotten. Best effort.
func purgeEnded(ctx context.Context, s session, dir string, now time.Time) int {
	entries, err := os.ReadDir(filepath.Join(dir, "leases"))
	if err != nil {
		return 0
	}
	var res struct {
		Leases []struct {
			ID      string     `json:"id"`
			Status  string     `json:"status"`
			EndedAt *time.Time `json:"ended_at"`
			EndsAt  time.Time  `json:"ends_at"`
		} `json:"leases"`
	}
	if err := call(ctx, s, "GET", "/v1/leases", nil, &res); err != nil {
		return 0
	}
	ended := map[string]time.Time{}
	for _, l := range res.Leases {
		if l.Status != "ended" {
			continue
		}
		at := l.EndsAt
		if l.EndedAt != nil {
			at = *l.EndedAt
		}
		ended[l.ID] = at
	}
	n := 0
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() {
			continue
		}
		at, isEnded := ended[id]
		if !isEnded || now.Sub(at) < keepAfterEnd {
			continue
		}
		if forgetLease(dir, id) == nil {
			n++
		}
	}
	return n
}

// forgetLease deletes a lease's secrets and its file. The keychain items
// go first: if one cannot be deleted the file stays, so it is tried again.
func forgetLease(dir, leaseID string) error {
	accessMu.Lock()
	defer accessMu.Unlock()
	if secretsStore != nil {
		for _, f := range secretFields {
			if err := secretsStore.Delete(secretAccount(leaseID, f.name)); err != nil {
				return err
			}
		}
	}
	err := os.Remove(accessPath(dir, leaseID))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
