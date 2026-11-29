package main

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests never touch this computer's keychain: they all run with a fake
// one unless they choose the file instead.
func TestMain(m *testing.M) {
	secretsStore = newFakeStore()
	os.Exit(m.Run())
}

type fakeStore struct {
	mu     sync.Mutex
	items  map[string]string
	labels map[string]string
	calls  int
	getErr error
	setErr error
}

func newFakeStore() *fakeStore {
	return &fakeStore{items: map[string]string{}, labels: map[string]string{}}
}

func (f *fakeStore) Get(account string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.getErr != nil {
		return "", false, f.getErr
	}
	v, ok := f.items[account]
	return v, ok, nil
}

func (f *fakeStore) Set(account, label, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.setErr != nil {
		return f.setErr
	}
	f.items[account], f.labels[account] = value, label
	return nil
}

func (f *fakeStore) Delete(account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	delete(f.items, account)
	return nil
}

// withStore runs the test with store as the keychain (nil: none, the file).
func withStore(t *testing.T, store secretStore) {
	t.Helper()
	saved := secretsStore
	secretsStore = store
	t.Cleanup(func() { secretsStore = saved })
}

func rawFile(t *testing.T, dir, lease string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(accessPath(dir, lease))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSecretsGoToTheKeychain(t *testing.T) {
	store := newFakeStore()
	withStore(t, store)
	dir := t.TempDir()
	err := updateAccess(dir, "L1", func(a *machineAccess) {
		a.PrivatePassphrase, a.DesktopPassword, a.HostKey = "pass-phrase", "pass-word", "ssh-ed25519 AAAA"
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.items["L1/private-passphrase"] != "pass-phrase" || store.items["L1/account-password"] != "pass-word" {
		t.Fatalf("keychain: %v", store.items)
	}
	if !strings.Contains(store.labels["L1/private-passphrase"], "lease L1") {
		t.Errorf("label: %q", store.labels["L1/private-passphrase"])
	}
	m := rawFile(t, dir, "L1")
	if _, ok := m["private_passphrase"]; ok {
		t.Errorf("passphrase in the file: %v", m)
	}
	if _, ok := m["desktop_password"]; ok {
		t.Errorf("password in the file: %v", m)
	}
	if m["host_key"] != "ssh-ed25519 AAAA" {
		t.Errorf("host key not in the file: %v", m)
	}
	a, err := loadAccess(dir, "L1")
	if err != nil || a.PrivatePassphrase != "pass-phrase" || a.DesktopPassword != "pass-word" || a.HostKey != "ssh-ed25519 AAAA" {
		t.Fatalf("loaded %+v %v", a, err)
	}
	// A change that empties a secret leaves it as it was.
	updateAccess(dir, "L1", func(a *machineAccess) { a.PrivatePassphrase = "" })
	if store.items["L1/private-passphrase"] != "pass-phrase" {
		t.Error("a secret was deleted")
	}
}

func TestSecretsMoveFromTheFile(t *testing.T) {
	store := newFakeStore()
	withStore(t, store)
	dir := t.TempDir()
	checked := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	old := machineAccess{DesktopPassword: "old-word", PrivatePassphrase: "old-phrase", CheckedAt: checked}
	if err := writeAccessFile(dir, "L1", old); err != nil {
		t.Fatal(err)
	}
	a, err := loadAccess(dir, "L1")
	if err != nil || a.DesktopPassword != "old-word" || a.PrivatePassphrase != "old-phrase" || !a.CheckedAt.Equal(checked) {
		t.Fatalf("loaded %+v %v", a, err)
	}
	if store.items["L1/account-password"] != "old-word" || store.items["L1/private-passphrase"] != "old-phrase" {
		t.Fatalf("not moved: %v", store.items)
	}
	m := rawFile(t, dir, "L1")
	if _, ok := m["private_passphrase"]; ok {
		t.Errorf("passphrase left in the file: %v", m)
	}
	if _, ok := m["desktop_password"]; ok {
		t.Errorf("password left in the file: %v", m)
	}
	if m["checked_at"] == nil {
		t.Errorf("checked_at lost: %v", m)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(accessPath(dir, "L1")); st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	// Loaded again, from the keychain alone.
	if a, err := loadAccess(dir, "L1"); err != nil || a.PrivatePassphrase != "old-phrase" {
		t.Fatalf("again %+v %v", a, err)
	}
}

// A secret already in the keychain wins over one in the file, which only
// an older Connect run later could have written.
func TestKeychainWinsOverTheFile(t *testing.T) {
	store := newFakeStore()
	store.items["L1/private-passphrase"] = "keychain-phrase"
	withStore(t, store)
	dir := t.TempDir()
	writeAccessFile(dir, "L1", machineAccess{PrivatePassphrase: "file-phrase"})
	a, err := loadAccess(dir, "L1")
	if err != nil || a.PrivatePassphrase != "keychain-phrase" {
		t.Fatalf("%+v %v", a, err)
	}
	if store.items["L1/private-passphrase"] != "keychain-phrase" {
		t.Error("keychain overwritten")
	}
	if _, ok := rawFile(t, dir, "L1")["private_passphrase"]; ok {
		t.Error("left in the file")
	}
}

// A keychain that cannot be read (locked, or access refused) makes the
// secrets unknown: nothing replaces them, and the file keeps what it has.
func TestKeychainUnreadable(t *testing.T) {
	store := newFakeStore()
	withStore(t, store)
	dir := t.TempDir()
	writeAccessFile(dir, "L1", machineAccess{PrivatePassphrase: "file-phrase", HostKey: "ssh-ed25519 AAAA"})
	store.getErr = errors.New("user canceled")
	a, err := loadAccess(dir, "L1")
	if err == nil {
		t.Fatal("no error")
	}
	if a.PrivatePassphrase != "" || a.HostKey != "ssh-ed25519 AAAA" {
		t.Errorf("loaded %+v", a)
	}
	if err := updateAccess(dir, "L1", func(a *machineAccess) { a.PrivatePassphrase = "new" }); err == nil {
		t.Error("updated without reading")
	}
	if rawFile(t, dir, "L1")["private_passphrase"] != "file-phrase" {
		t.Error("the file lost its secret")
	}
	// Nor is it moved when the keychain refuses to keep it.
	store.getErr, store.setErr = nil, errors.New("no room")
	if _, err := loadAccess(dir, "L1"); err == nil {
		t.Error("no error from a failed move")
	}
	if rawFile(t, dir, "L1")["private_passphrase"] != "file-phrase" {
		t.Error("the file lost its secret")
	}
}

// Without a keychain (Windows, Linux), secrets stay in the file, which
// only this user can read.
func TestSecretsInTheFileWithoutAKeychain(t *testing.T) {
	withStore(t, nil)
	dir := t.TempDir()
	if err := updateAccess(dir, "L1", func(a *machineAccess) { a.PrivatePassphrase = "phrase" }); err != nil {
		t.Fatal(err)
	}
	updateAccess(dir, "L1", func(a *machineAccess) { a.DesktopPassword = "word" })
	m := rawFile(t, dir, "L1")
	if m["private_passphrase"] != "phrase" || m["desktop_password"] != "word" {
		t.Fatalf("file: %v", m)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(accessPath(dir, "L1")); st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	if a, err := loadAccess(dir, "L1"); err != nil || a.PrivatePassphrase != "phrase" || a.DesktopPassword != "word" {
		t.Fatalf("%+v %v", a, err)
	}
}

// Keeping the host key or the check's time does not read the keychain, and
// leaves secrets in the file where they are.
func TestFileOnlyUpdates(t *testing.T) {
	store := newFakeStore()
	withStore(t, store)
	dir := t.TempDir()
	writeAccessFile(dir, "L1", machineAccess{PrivatePassphrase: "file-phrase"})
	if err := updateAccessFile(dir, "L1", func(a *machineAccess) {
		a.HostKey = "ssh-ed25519 AAAA"
		a.PrivatePassphrase = "ignored"
	}); err != nil {
		t.Fatal(err)
	}
	if store.calls != 0 {
		t.Errorf("keychain used %d times", store.calls)
	}
	m := rawFile(t, dir, "L1")
	if m["host_key"] != "ssh-ed25519 AAAA" || m["private_passphrase"] != "file-phrase" {
		t.Errorf("file: %v", m)
	}
}
