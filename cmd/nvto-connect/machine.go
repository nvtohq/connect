package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// machineAccount is the account in a machine that a node creates for a
// lease. A node that forwards to an existing system instead has whatever
// accounts its owner made, and Connect cannot know them.
const machineAccount = "renter"

// newPassword is a password a person can read aloud and type: twenty
// characters without the ones that are easy to confuse.
func newPassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, r := range raw {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		// 31 symbols: the slight bias of the modulo is of no account here.
		b.WriteByte(alphabet[int(r)%len(alphabet)])
	}
	return b.String(), nil
}

// machineLogin opens an SSH session to the lease's machine through the
// local port, as the machine account with this computer's key.
//
// The machine's host key is trusted on first use: every lease gets a newly
// made machine, so there is no earlier key to compare with the first time.
// The key it shows then (once this computer's key has been let in) is kept
// with the lease, and from then on a machine with any other key is refused
// (errHostKeyChanged). The connection runs inside the overlay to a gate
// that admitted this lease's token in any case; the pin makes sure the
// passphrase and passwords go to the same machine each time.
func machineLogin(ctx context.Context, dir, leaseID string, port int) (*ssh.Client, error) {
	pem, err := os.ReadFile(sshKeyPath(dir))
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, err
	}
	var pinned ssh.PublicKey
	if line := readAccessFile(dir, leaseID).HostKey; line != "" {
		if pinned, _, _, _, err = ssh.ParseAuthorizedKey([]byte(line)); err != nil {
			return nil, &hostKeyChangedError{lease: leaseID, unreadable: true}
		}
	}
	var seen ssh.PublicKey
	changed := false
	config := &ssh.ClientConfig{
		User: machineAccount,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if pinned != nil && !bytes.Equal(key.Marshal(), pinned.Marshal()) {
				changed = true
				return &hostKeyChangedError{lease: leaseID}
			}
			seen = key
			return nil
		},
		Timeout: 8 * time.Second,
	}
	if pinned != nil {
		// Ask for the kind of key that was kept: a machine with several
		// would otherwise be free to show another of its keys.
		config.HostKeyAlgorithms = hostKeyAlgorithms(pinned)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		if changed {
			return nil, &hostKeyChangedError{lease: leaseID}
		}
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	if pinned == nil {
		// The first login that got in: keep the key it saw, unless another
		// connection kept one meanwhile, which must then be the same.
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(seen)))
		other := false
		err := updateAccessFile(dir, leaseID, func(a *machineAccess) {
			if a.HostKey == "" {
				a.HostKey = line
			} else if a.HostKey != line {
				other = true
			}
		})
		if err != nil || other {
			client.Close()
			if other {
				return nil, &hostKeyChangedError{lease: leaseID}
			}
			return nil, fmt.Errorf("could not keep the machine's host key: %v", err)
		}
	}
	return client, nil
}

// hostKeyAlgorithms are the algorithms that show a key of k's kind.
func hostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{k.Type()}
}

// errHostKeyChanged is what a machine whose host key is not the one kept
// for its lease is refused with (see hostKeyChangedError).
var errHostKeyChanged = errors.New("the machine's host key has changed")

type hostKeyChangedError struct {
	lease      string
	unreadable bool
}

func (e *hostKeyChangedError) Error() string {
	what := "the machine's SSH host key is not the one this computer saw when it first connected to this lease"
	if e.unreadable {
		what = "the SSH host key this computer kept for this lease cannot be read"
	}
	return what + ". A lease's machine keeps its key unless its node rebuilt the machine " +
		"(which also erases it); otherwise something else may be answering. Connect has sent it nothing. " +
		"If the node's owner or NVTO support confirms that the machine was rebuilt, connect again with: " +
		"nvto-connect open " + e.lease + " -forget-host-key"
}

func (e *hostKeyChangedError) Is(target error) bool { return target == errHostKeyChanged }

// What the renter needs to use a lease's machine.
type machineSecrets struct {
	// AccountPassword is the password of the machine's account. A node
	// that serves the desktop itself makes the account log itself in, so
	// the desktop does not ask for it; System Settings, installers and the
	// login window (after logging out) do. On older nodes it is also the
	// remote desktop's password.
	AccountPassword string
	// DesktopPassword is the password of the remote desktop the node
	// serves from outside the machine (classic VNC authentication, eight
	// characters). Empty when the node does not: then the guest's Screen
	// Sharing is the remote desktop, and it asks for the account's name
	// and password.
	DesktopPassword string
}

// Where a node that serves the desktop itself leaves the machine's
// passwords for the renter, relative to the account's home. Only the
// account (and the guest's administrators) can read them.
const (
	desktopPasswordFile = ".nvto/desktop-password"
	accountPasswordFile = ".nvto/account-password"
)

// readNodeSecrets is the command that prints the passwords a node left in
// the account, one "name value" line each, and nothing for a file that is
// not there. It runs in the account's shell, which is zsh: it has no
// patterns that could fail to match.
const readNodeSecrets = `for f in ` + desktopPasswordFile + ` ` + accountPasswordFile + `; do ` +
	`if [ -r "$HOME/$f" ]; then printf '%s %s\n' "$f" "$(/usr/bin/head -n 1 "$HOME/$f")"; fi; done; true`

// parseNodeSecrets reads readNodeSecrets' output. A desktop password must
// be the eight characters VNC authentication uses (it would be cut short
// otherwise, and any other length means the file is not the node's); an
// account password must be one plain line. Anything else is ignored, as if
// the file were not there.
func parseNodeSecrets(out string) (desktop, account string) {
	for _, line := range strings.Split(out, "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), " ")
		if !ok || !printable(value) {
			continue
		}
		switch name {
		case desktopPasswordFile:
			if len(value) == 8 {
				desktop = value
			}
		case accountPasswordFile:
			if len(value) >= 8 && len(value) <= 128 {
				account = value
			}
		}
	}
	return desktop, account
}

// printable is true for a non-empty string of visible ASCII without
// spaces: what a password a node makes looks like.
func printable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// setAccountPassword sets the account's password to the line on standard
// input. Only an older node needs it, one that leaves the password to
// Connect; tests replace it.
var setAccountPassword = `read -r p && sudo -n /usr/bin/dscl . -passwd /Users/` + machineAccount + ` "$p"`

// prepareMachine waits until the lease's machine lets this computer's key
// in, then returns its passwords (see machineSecrets). errNoMachine means
// the node never accepted the key: it does not give leases a machine of
// their own.
func prepareMachine(ctx context.Context, dir, leaseID string, port int, wait time.Duration) (machineSecrets, error) {
	deadline := time.Now().Add(wait)
	var client *ssh.Client
	for {
		c, err := machineLogin(ctx, dir, leaseID, port)
		if err == nil {
			client = c
			break
		}
		if errors.Is(err, errHostKeyChanged) {
			return machineSecrets{}, err
		}
		if ctx.Err() != nil {
			return machineSecrets{}, ctx.Err()
		}
		if time.Now().After(deadline) {
			return machineSecrets{}, errNoMachine
		}
		select {
		case <-ctx.Done():
			return machineSecrets{}, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	defer client.Close()
	return machineSecretsOver(client, dir, leaseID)
}

// machineSecretsOver finds the machine's passwords over a login. A node
// that serves the desktop itself made the account's password and left it
// in the account, with the desktop's: both are read on every connection,
// and nothing in the machine is changed. Changing the password here would
// break the account's automatic login, which the node set up with it.
// Without the account's password there (an older node, or an account an
// older node made), Connect gives the account a password of its own the
// first time, as before, and keeps it.
func machineSecretsOver(client *ssh.Client, dir, leaseID string) (machineSecrets, error) {
	var secrets machineSecrets
	// An older node has neither file, which is no error; a failed read
	// counts as that.
	if out, err := runOn(client, readNodeSecrets, ""); err == nil {
		secrets.DesktopPassword, secrets.AccountPassword = parseNodeSecrets(out)
	}
	if secrets.AccountPassword != "" {
		return secrets, nil
	}
	access, err := loadAccess(dir, leaseID)
	if err != nil {
		return secrets, err
	}
	if access.DesktopPassword != "" {
		secrets.AccountPassword = access.DesktopPassword
		return secrets, nil
	}
	password, err := newPassword()
	if err != nil {
		return secrets, err
	}
	// The password travels on standard input, not on a command line.
	if out, err := runOn(client, setAccountPassword, password+"\n"); err != nil {
		return secrets, fmt.Errorf("could not set the machine's password: %v %s", err, strings.TrimSpace(out))
	}
	secrets.AccountPassword = password
	return secrets, updateAccess(dir, leaseID, func(a *machineAccess) { a.DesktopPassword = password })
}

var errNoMachine = errors.New("the machine did not accept this computer's key")

// privateVolume is the name of the encrypted volume Connect makes in a
// lease's machine for the renter's files and keys, mounted at
// /Volumes/NVTO Private and shown as ~/Private. Its passphrase exists only
// on the renter's computer (in the login keychain, on a Mac): whenever the
// machine is not running (the node went offline and was shut down, was
// restarted, or its disk was copied) the volume is locked and its contents are unreadable, the owner's
// included. While the machine runs, the volume stays unlocked; an owner set
// on it could reach it then, which the security page says plainly.
//
// The volume lives in an encrypted disk image in the account's home
// (privateImage), which nothing opens but Connect. Connect 0.1.13 and
// earlier made an encrypted APFS volume on the machine's disk instead;
// macOS mounts those by itself at startup, so after each restart the
// machine's screen asked for the passphrase, which the renter does not know
// and could have left in the account's login keychain, which is no secret
// from the node's owner (automatic login keeps the account's password on
// the machine's disk). /etc/fstab could once mark such a volume noauto; on
// macOS 27 the system protects that file, even from root. A disk image is
// not mounted at startup at all, so nothing asks. A volume made the old way
// is moved into an image the next time Connect opens it (migratePrivate).
const privateVolume = "NVTO Private"

// privateImage is the disk image that holds the private volume, relative
// to the account's home. It is a sparse bundle: it takes the room its files
// take, not its size.
const privateImage = ".nvto/private.sparsebundle"

// privateLink is where the renter finds the volume in their home folder.
const privateLink = "Private"

type apfsList struct {
	Containers []struct {
		ContainerReference string `json:"ContainerReference"`
		Volumes            []struct {
			Name             string `json:"Name"`
			DeviceIdentifier string `json:"DeviceIdentifier"`
			Locked           bool   `json:"Locked"`
		} `json:"Volumes"`
	} `json:"Containers"`
}

// oldVolume finds a private volume made the old way: in the container of
// the machine's own disk (an attached image has a container of its own,
// with a volume of the same name).
func (l apfsList) oldVolume(boot string) (device string, locked bool) {
	for _, c := range l.Containers {
		if c.ContainerReference != boot {
			continue
		}
		for _, v := range c.Volumes {
			if v.Name == privateVolume {
				return v.DeviceIdentifier, v.Locked
			}
		}
	}
	return "", false
}

func runOn(client *ssh.Client, command, input string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	if input != "" {
		session.Stdin = strings.NewReader(input)
	}
	out, err := session.CombinedOutput(command)
	return string(out), err
}

// The image's commands. Each reads the passphrase as the first line of
// standard input: it never goes on a command line.
const (
	// makeImage makes the image if there is none yet.
	makeImage = `IFS= read -r p && img="$HOME/` + privateImage + `" && ` +
		`{ [ -d "$img" ] || { /bin/mkdir -p -m 700 "$HOME/.nvto" && printf '%s' "$p" | ` +
		`/usr/bin/hdiutil create -quiet -size 1t -type SPARSEBUNDLE -fs APFS -volname "` + privateVolume + `" -encryption AES-256 -stdinpass "$img"; }; }`
	// attachImage opens the image at /Volumes/NVTO Private unless it is
	// open already.
	attachImage = `IFS= read -r p && img="$HOME/` + privateImage + `" && ` +
		`{ /usr/bin/hdiutil info | /usr/bin/grep -qF "$img" || printf '%s' "$p" | /usr/bin/hdiutil attach -quiet -owners on -stdinpass "$img"; }`
	// linkPrivate shows the volume as ~/Private.
	linkPrivate = `[ -e "$HOME/` + privateLink + `" ] || /bin/ln -s "/Volumes/` + privateVolume + `" "$HOME/` + privateLink + `"`
)

// migratePrivate moves an old private volume (device, unlocked by now)
// into the image: it opens the image away from /Volumes, where the old
// volume is mounted, copies the old volume's files in, and only once all
// of them are copied deletes the old volume. A copy that fails leaves the
// old volume as it was, and the next connection tries again.
const migratePrivate = `set -e
IFS= read -r p
dev="$1"
img="$HOME/` + privateImage + `"
old=$(/usr/sbin/diskutil info -plist "$dev" | /usr/bin/plutil -extract MountPoint raw -)
[ -d "$old" ]
new="$HOME/.nvto/private-new"
/bin/mkdir -p "$new"
/usr/bin/hdiutil detach -quiet "$new" >/dev/null 2>&1 || true
trap '/usr/bin/hdiutil detach -quiet "$new" >/dev/null 2>&1; /bin/rmdir "$new" 2>/dev/null; true' EXIT
printf '%s' "$p" | /usr/bin/hdiutil attach -quiet -owners on -nobrowse -mountpoint "$new" -stdinpass "$img"
sudo -n /usr/bin/rsync -a --exclude=/.fseventsd --exclude=/.Spotlight-V100 --exclude=/.Trashes --exclude=/.TemporaryItems --exclude=/.DocumentRevisions-V100 "$old/" "$new/"
/usr/bin/hdiutil detach -quiet "$new"
trap - EXIT
/bin/rmdir "$new"
sudo -n /usr/sbin/diskutil apfs deleteVolume "$dev" >/dev/null
echo moved`

// preparePrivateVolume makes the lease's private volume on first use and
// unlocks it on later connections, and returns where the renter finds it.
// The passphrase is saved before the volume is made, so a volume never
// exists whose passphrase was lost.
func preparePrivateVolume(ctx context.Context, dir, leaseID string, port int) (string, error) {
	client, err := machineLogin(ctx, dir, leaseID, port)
	if err != nil {
		return "", err
	}
	defer client.Close()
	// A passphrase that cannot be read (the keychain is locked, or access
	// was refused) is not replaced: the image may already be locked with it.
	a, err := loadAccess(dir, leaseID)
	if err != nil {
		return "", err
	}
	if a.PrivatePassphrase == "" {
		p, err := newPassword()
		if err != nil {
			return "", err
		}
		a.PrivatePassphrase = p
		if err := updateAccess(dir, leaseID, func(a *machineAccess) { a.PrivatePassphrase = p }); err != nil {
			return "", err
		}
	}
	pass := a.PrivatePassphrase + "\n"
	if err := moveOldVolume(client, pass); err != nil {
		return "", err
	}
	if out, err := runOn(client, makeImage, pass); err != nil {
		return "", fmt.Errorf("could not make the private volume: %v %s", err, lastLine(out))
	}
	if out, err := runOn(client, attachImage, pass); err != nil {
		return "", fmt.Errorf("could not unlock the private volume: %v %s", err, lastLine(out))
	}
	if out, err := runOn(client, linkPrivate, ""); err != nil {
		return "", fmt.Errorf("could not set up the private volume: %v %s", err, lastLine(out))
	}
	return "~/" + privateLink, nil
}

// moveOldVolume moves a private volume made by Connect 0.1.13 or earlier
// into the image (see privateVolume), unlocking it first if it is locked.
// A machine without one is left alone.
func moveOldVolume(client *ssh.Client, pass string) error {
	out, err := runOn(client, `/usr/sbin/diskutil apfs list -plist | /usr/bin/plutil -convert json -o - -`, "")
	if err != nil {
		return fmt.Errorf("could not list the machine's volumes: %v", err)
	}
	var list apfsList
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return errors.New("could not read the machine's volume list")
	}
	boot, err := runOn(client, `/usr/sbin/diskutil info -plist / | /usr/bin/plutil -extract APFSContainerReference raw -`, "")
	boot = strings.TrimSpace(boot)
	if err != nil || !validDisk(boot) {
		return fmt.Errorf("could not find the machine's disk: %v %s", err, boot)
	}
	device, locked := list.oldVolume(boot)
	if device == "" {
		return nil
	}
	if !validDisk(device) {
		return fmt.Errorf("unexpected volume %q", device)
	}
	if locked {
		if out, err := runOn(client, `IFS= read -r p && printf '%s\n' "$p" | sudo -n /usr/sbin/diskutil apfs unlockVolume `+device+` -stdinpassphrase`, pass); err != nil {
			return fmt.Errorf("could not unlock the private volume: %v %s", err, lastLine(out))
		}
	}
	if out, err := runOn(client, makeImage, pass); err != nil {
		return fmt.Errorf("could not make the private volume: %v %s", err, lastLine(out))
	}
	if out, err := runOn(client, "/bin/sh -c "+shellQuote(migratePrivate)+" migrate "+device, pass); err != nil || !strings.Contains(out, "moved") {
		return fmt.Errorf("could not move the private volume into its disk image: %v %s", err, lastLine(out))
	}
	return nil
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// reopenPrivateVolume unlocks the private volume again if the machine has
// lost it, which is what a restart does. again is false when the volume is
// in place or the machine cannot be reached just now, which is not worth a
// word: a paused machine answers nothing, and comes back as it was.
func reopenPrivateVolume(ctx context.Context, dir, leaseID string, port int) (again bool, err error) {
	client, err := machineLogin(ctx, dir, leaseID, port)
	if err != nil {
		return false, nil
	}
	out, err := runOn(client, `[ -d "/Volumes/`+privateVolume+`" ] && echo mounted || echo missing`, "")
	client.Close()
	if err != nil || strings.TrimSpace(out) != "missing" {
		return false, nil
	}
	_, err = preparePrivateVolume(ctx, dir, leaseID, port)
	return true, err
}

// validDisk accepts a disk identifier such as disk3 or disk3s7, and
// nothing that could change the meaning of the command it goes into.
func validDisk(s string) bool {
	if !strings.HasPrefix(s, "disk") || len(s) > 16 {
		return false
	}
	for _, c := range s[4:] {
		if !(c >= '0' && c <= '9' || c == 's') {
			return false
		}
	}
	return len(s) > 4
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
