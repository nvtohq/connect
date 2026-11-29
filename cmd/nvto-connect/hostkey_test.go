package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// machineServer is a machine that shows the given host keys and lets in
// any public key (or none, when refuse), and returns its port.
func machineServer(t *testing.T, home string, refuse bool, keys ...ssh.Signer) int {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		if refuse {
			return nil, errors.New("not yet")
		}
		return nil, nil
	}}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	_, port, _ := net.SplitHostPort(serveShellSSH(t, home, cfg))
	n, _ := strconv.Atoi(port)
	return n
}

func stateWithKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := ensureSSHKey(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func authorized(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestHostKeyTrustedOnFirstUse(t *testing.T) {
	ctx := context.Background()
	dir := stateWithKey(t)
	first := newHostSigner(t)
	port := machineServer(t, t.TempDir(), false, first)

	c, err := machineLogin(ctx, dir, "L1", port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := readAccessFile(dir, "L1").HostKey; got != authorized(first.PublicKey()) {
		t.Fatalf("kept %q", got)
	}
	// The same machine again.
	c, err = machineLogin(ctx, dir, "L1", port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// Another machine on the port: refused, with what to do.
	other := machineServer(t, t.TempDir(), false, newHostSigner(t))
	_, err = machineLogin(ctx, dir, "L1", other)
	if !errors.Is(err, errHostKeyChanged) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "nvto-connect open L1 -forget-host-key") {
		t.Errorf("message: %v", err)
	}
	if got := readAccessFile(dir, "L1").HostKey; got != authorized(first.PublicKey()) {
		t.Errorf("kept key changed to %q", got)
	}
	// prepareMachine gives up at once instead of waiting for it.
	start := time.Now()
	if _, err := prepareMachine(ctx, dir, "L1", other, time.Minute); !errors.Is(err, errHostKeyChanged) {
		t.Errorf("prepareMachine: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("prepareMachine waited")
	}

	// Forgotten, the next machine's key is kept instead.
	updateAccessFile(dir, "L1", func(a *machineAccess) { a.HostKey = "" })
	c, err = machineLogin(ctx, dir, "L1", other)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := readAccessFile(dir, "L1").HostKey; got == authorized(first.PublicKey()) || got == "" {
		t.Errorf("kept %q", got)
	}
	// Each lease has its own.
	if got := readAccessFile(dir, "L2").HostKey; got != "" {
		t.Errorf("L2 has %q", got)
	}
}

// A key is kept only once the machine has let this computer in.
func TestHostKeyNotKeptBeforeLogin(t *testing.T) {
	dir := stateWithKey(t)
	port := machineServer(t, t.TempDir(), true, newHostSigner(t))
	if _, err := machineLogin(context.Background(), dir, "L1", port); err == nil {
		t.Fatal("logged in")
	}
	if got := readAccessFile(dir, "L1").HostKey; got != "" {
		t.Errorf("kept %q", got)
	}
}

// A machine with keys of several kinds is asked for the kind that was
// kept.
func TestHostKeyOfTheKeptKind(t *testing.T) {
	dir := stateWithKey(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, _ := ssh.NewSignerFromKey(ec)
	port := machineServer(t, t.TempDir(), false, newHostSigner(t), ecSigner)
	updateAccessFile(dir, "L1", func(a *machineAccess) { a.HostKey = authorized(ecSigner.PublicKey()) })
	c, err := machineLogin(context.Background(), dir, "L1", port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestHostKeyUnreadable(t *testing.T) {
	dir := stateWithKey(t)
	port := machineServer(t, t.TempDir(), false, newHostSigner(t))
	updateAccessFile(dir, "L1", func(a *machineAccess) { a.HostKey = "nonsense" })
	if _, err := machineLogin(context.Background(), dir, "L1", port); !errors.Is(err, errHostKeyChanged) {
		t.Fatalf("got %v", err)
	}
}

// The passwords are still found over a pinned login, and the one Connect
// sets goes to the keychain, not the file.
func TestPrepareMachineWithPinnedKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	store := newFakeStore()
	withStore(t, store)
	saved := setAccountPassword
	setAccountPassword = `read -r p && printf '%s' "$p" > "$HOME/set-password"`
	defer func() { setAccountPassword = saved }()

	dir, home := stateWithKey(t), t.TempDir()
	port := machineServer(t, home, false, newHostSigner(t))
	ctx := context.Background()
	s, err := prepareMachine(ctx, dir, "L1", port, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := os.ReadFile(filepath.Join(home, "set-password"))
	if s.AccountPassword == "" || string(set) != s.AccountPassword || store.items["L1/account-password"] != s.AccountPassword {
		t.Fatalf("got %+v, set %q, keychain %v", s, set, store.items)
	}
	if strings.Contains(string(mustRead(t, accessPath(dir, "L1"))), s.AccountPassword) {
		t.Error("the password is in the file")
	}
	again, err := prepareMachine(ctx, dir, "L1", port, time.Minute)
	if err != nil || again != s {
		t.Fatalf("again %+v %v", again, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
