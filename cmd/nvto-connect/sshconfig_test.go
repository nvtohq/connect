package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHHostEntry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	existing := "Host work\n  HostName example.com\n"
	os.WriteFile(filepath.Join(sshDir, "config"), []byte(existing), 0o644)

	state := filepath.Join(home, "Library", "Application Support", "NVTO")
	host, err := writeSSHHost(state, "3f9a1c2e-1111-2222-3333-444455556666", 10022, "")
	if err != nil || host != "nvto-3f9a1c2e" {
		t.Fatalf("host %q, %v", host, err)
	}
	conf, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	if !strings.HasPrefix(string(conf), "# Added by NVTO Connect") || !strings.Contains(string(conf), sshInclude+"\n") || !strings.HasSuffix(string(conf), existing) {
		t.Errorf("config:\n%s", conf)
	}
	if st, _ := os.Stat(filepath.Join(sshDir, "config")); st.Mode().Perm() != 0o644 {
		t.Errorf("config mode changed to %v", st.Mode().Perm())
	}
	entry, _ := os.ReadFile(filepath.Join(sshDir, "nvto", "3f9a1c2e.conf"))
	for _, want := range []string{"Host nvto-3f9a1c2e", "Port 10022", "User renter", `IdentityFile "` + state + `/id_ed25519"`, "IdentitiesOnly yes"} {
		if !strings.Contains(string(entry), want) {
			t.Errorf("entry lacks %q:\n%s", want, entry)
		}
	}
	// A second lease does not add the Include again.
	// With the machine's host key kept, ssh trusts that key only, under a
	// name that does not depend on the port.
	writeSSHHost(state, "aaaaaaaa-0000", 10023, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample")
	entry, _ = os.ReadFile(filepath.Join(sshDir, "nvto", "aaaaaaaa.conf"))
	for _, want := range []string{"HostKeyAlias nvto-aaaaaaaa", "StrictHostKeyChecking yes"} {
		if !strings.Contains(string(entry), want) {
			t.Errorf("entry lacks %q:\n%s", want, entry)
		}
	}
	if strings.Contains(string(entry), "accept-new") {
		t.Errorf("entry still accepts a new key:\n%s", entry)
	}
	if known, _ := os.ReadFile(filepath.Join(sshDir, "nvto", "known_hosts-aaaaaaaa")); string(known) != "nvto-aaaaaaaa ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n" {
		t.Errorf("known hosts: %q", known)
	}
	conf, _ = os.ReadFile(filepath.Join(sshDir, "config"))
	if strings.Count(string(conf), sshInclude) != 1 {
		t.Errorf("Include added twice:\n%s", conf)
	}
	removeSSHHost("3f9a1c2e-1111-2222-3333-444455556666")
	if _, err := os.Stat(filepath.Join(sshDir, "nvto", "3f9a1c2e.conf")); !os.IsNotExist(err) {
		t.Error("entry left behind after disconnect")
	}
	// The host key of a lease that has ended is forgotten.
	known := filepath.Join(sshDir, "nvto", "known_hosts-3f9a1c2e")
	os.WriteFile(known, []byte("x"), 0o600)
	forgetSSHHost("3f9a1c2e-1111-2222-3333-444455556666")
	if _, err := os.Stat(known); !os.IsNotExist(err) {
		t.Error("host key left behind after the lease ended")
	}
}
