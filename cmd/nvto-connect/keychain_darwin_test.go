//go:build darwin && cgo

package main

import (
	"os"
	"testing"
)

// The real login keychain, under a service of its own. It changes this
// user's keychain, so it runs only when asked: NVTO_TEST_KEYCHAIN=1.
func TestLoginKeychain(t *testing.T) {
	if os.Getenv("NVTO_TEST_KEYCHAIN") != "1" {
		t.Skip("set NVTO_TEST_KEYCHAIN=1 to use the login keychain")
	}
	k := keychain{service: keychainService + ".test"}
	const account = "test-lease/private-passphrase"
	k.Delete(account)
	defer k.Delete(account)
	if _, found, err := k.Get(account); err != nil || found {
		t.Fatalf("before: %v %v", found, err)
	}
	for _, v := range []string{"abcde-fghjk", "replaced-value with spaces and ünïcode"} {
		if err := k.Set(account, "NVTO Connect test", v); err != nil {
			t.Fatal(err)
		}
		if got, found, err := k.Get(account); err != nil || !found || got != v {
			t.Fatalf("got %q %v %v", got, found, err)
		}
	}
	if err := k.Delete(account); err != nil {
		t.Fatal(err)
	}
	if _, found, err := k.Get(account); err != nil || found {
		t.Fatalf("after: %v %v", found, err)
	}
}
