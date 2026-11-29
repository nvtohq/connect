//go:build !darwin || !cgo

package main

// There is no keychain here: on Windows and Linux (and in a macOS build
// without cgo, which a release never is) a lease's secrets stay in its
// file under the state directory, readable by this user only (mode 0600).
// Anyone who can read the user's files, or a backup of them, can read the
// secrets too.
func platformSecrets() secretStore { return nil }
