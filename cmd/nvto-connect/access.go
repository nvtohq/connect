package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A lease's machine as this computer knows it. It is kept in
// <state dir>/leases/<lease>.json, except for its secrets on macOS, which
// are in the login keychain (see secretStore).
type machineAccess struct {
	// DesktopPassword is the account's password on a machine whose node
	// does not make one (see machineSecrets): there the guest's own Screen
	// Sharing is the remote desktop and asks for it. Connect chose it and
	// set it in the machine; it is kept on this computer and nowhere else.
	// (The JSON name is older than nodes that serve the desktop themselves.)
	// A secret.
	DesktopPassword string `json:"desktop_password,omitempty"`
	// PrivatePassphrase locks the machine's private disk image. Like the
	// password, Connect chose it and it is kept on this computer and
	// nowhere else. A secret.
	PrivatePassphrase string `json:"private_passphrase,omitempty"`
	// HostKey is the machine's SSH host key, in authorized_keys form, as
	// first seen when this computer logged in to it (see machineLogin).
	HostKey string `json:"host_key,omitempty"`
	// CheckedAt is when this computer last checked the machine.
	CheckedAt time.Time `json:"checked_at,omitempty"`
}

// secretStore keeps a lease's secrets apart from its file. On macOS it is
// the user's login keychain; elsewhere there is none (platformSecrets
// returns nil), and the secrets stay in the file, which only this user can
// read (mode 0600).
type secretStore interface {
	// Get returns the secret, and whether there is one.
	Get(account string) (value string, found bool, err error)
	// Set adds or replaces the secret; label is what Keychain Access shows.
	Set(account, label, value string) error
	Delete(account string) error
}

// secretsStore is where this computer keeps leases' secrets; tests replace it.
var secretsStore = platformSecrets()

// accessMu serializes changes to leases' files and secrets: the connection,
// its machine check and the restart watch each change them.
var accessMu sync.Mutex

// secretField is one of machineAccess's secrets, by its keychain account
// (<lease>/<name>).
type secretField struct {
	name, label string
	field       func(*machineAccess) *string
}

var secretFields = []secretField{
	{"account-password", "NVTO Connect: machine account password", func(a *machineAccess) *string { return &a.DesktopPassword }},
	{"private-passphrase", "NVTO Connect: private folder passphrase", func(a *machineAccess) *string { return &a.PrivatePassphrase }},
}

func secretAccount(leaseID, name string) string { return leaseID + "/" + name }

func accessPath(dir, leaseID string) string { return filepath.Join(dir, "leases", leaseID+".json") }

// readAccessFile is the lease's file as it is, secrets or not. A file that
// is not there, or cannot be read, is an empty one.
func readAccessFile(dir, leaseID string) machineAccess {
	var a machineAccess
	if b, err := os.ReadFile(accessPath(dir, leaseID)); err == nil {
		json.Unmarshal(b, &a)
	}
	return a
}

// writeAccessFile replaces the lease's file with a, whole: it is written
// beside the old one and renamed over it.
func writeAccessFile(dir, leaseID string, a machineAccess) error {
	path := accessPath(dir, leaseID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(a)
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// loadAccess returns the lease's file with its secrets. Secrets an older
// Connect left in the file are moved into the keychain first, and out of
// the file. An error means the keychain could not be read: the secrets are
// then unknown, not missing, and nothing must replace them. The fields
// kept in the file are filled in even then.
func loadAccess(dir, leaseID string) (machineAccess, error) {
	accessMu.Lock()
	defer accessMu.Unlock()
	return loadAccessLocked(dir, leaseID)
}

func loadAccessLocked(dir, leaseID string) (machineAccess, error) {
	a := readAccessFile(dir, leaseID)
	if secretsStore == nil {
		return a, nil
	}
	moved := false
	for _, f := range secretFields {
		inFile := f.field(&a)
		account := secretAccount(leaseID, f.name)
		kept, found, err := secretsStore.Get(account)
		if err != nil {
			return withoutSecrets(a), err
		}
		if *inFile != "" {
			// What is in the keychain wins: only an older Connect, run after
			// this one moved the secret, could have written another.
			if !found {
				if err := secretsStore.Set(account, f.label+" (lease "+leaseID+")", *inFile); err != nil {
					return withoutSecrets(a), err
				}
				kept, found = *inFile, true
			}
			moved = true
		}
		*inFile = ""
		if found {
			*inFile = kept
		}
	}
	if moved {
		// Once every secret is in the keychain, the file loses them. Should
		// that fail, they are moved again next time.
		writeAccessFile(dir, leaseID, withoutSecrets(a))
	}
	return a, nil
}

func withoutSecrets(a machineAccess) machineAccess {
	for _, f := range secretFields {
		*f.field(&a) = ""
	}
	return a
}

// updateAccess changes the lease's file and secrets with change, which sees
// them as loadAccess returns them. Nothing changes if they cannot be read.
// A secret change empties is left as it was: secrets are never deleted here.
func updateAccess(dir, leaseID string, change func(*machineAccess)) error {
	accessMu.Lock()
	defer accessMu.Unlock()
	a, err := loadAccessLocked(dir, leaseID)
	if err != nil {
		return err
	}
	before := a
	change(&a)
	if secretsStore == nil {
		for _, f := range secretFields {
			if *f.field(&a) == "" {
				*f.field(&a) = *f.field(&before)
			}
		}
		return writeAccessFile(dir, leaseID, a)
	}
	for _, f := range secretFields {
		v := *f.field(&a)
		if v == "" || v == *f.field(&before) {
			continue
		}
		if err := secretsStore.Set(secretAccount(leaseID, f.name), f.label+" (lease "+leaseID+")", v); err != nil {
			return err
		}
	}
	return writeAccessFile(dir, leaseID, withoutSecrets(a))
}

// updateAccessFile changes only what the lease's file keeps besides its
// secrets (its host key, when it was checked), without the keychain: a
// connection logs in to its machine often, and need not read secrets each
// time. Secrets in the file are left as they are.
func updateAccessFile(dir, leaseID string, change func(*machineAccess)) error {
	accessMu.Lock()
	defer accessMu.Unlock()
	a := readAccessFile(dir, leaseID)
	keep := a
	change(&a)
	for _, f := range secretFields {
		*f.field(&a) = *f.field(&keep)
	}
	if a == keep {
		return nil
	}
	return writeAccessFile(dir, leaseID, a)
}
