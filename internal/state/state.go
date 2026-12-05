// Package state holds what the connector must keep secret: its Ed25519 seed and the agent's Stav
// key, plus the agent and workspace ids. Everything lives in one directory that only the
// connector's own OS user can open (mode 0700), and every file in it has mode 0600.
//
// The connector refuses to start when the directory or a file in it is looser than that, is not
// owned by the user the connector runs as, or is a link. Nothing in this package logs or returns
// a secret in an error.
package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// File names inside the state directory.
const (
	SeedFile        = "key.seed"         // the connector's Ed25519 seed, base64
	PendingSeedFile = "key.seed.pending" // a seed made by `enrol`, kept until Stav welcomes it
	StavKeyFile     = "stav.key"         // the agent's Stav key, minted at enrolment
	AgentFile       = "agent.json"       // agent and workspace ids
	RefusedFile     = "refused"          // Stav refused this credential for good
	OutboxFile      = "outbox.json"      // the frames of the last task, to send again after a hello
	SignedFile      = "signed.json"      // the last good signed lists, and what was ever withdrawn
	WatchKeyFile    = "watch.key"        // the connector's X25519 key for paired computers
	DevicesFile     = "devices.json"     // the paired computers
	PairingFile     = "pairing.json"     // the key of the pairing code that is valid now
)

// DefaultDir is the state directory when no flag or environment variable names another.
const DefaultDir = "/var/lib/stav-agent-connector"

// maxFile bounds every read but the outbox, which holds up to three frames, the signed lists,
// which hold a whole bundle as a JSON string, and the paired computers: no other state file is anywhere near this.
const (
	maxFile   = 4096
	maxOutbox = 256 << 10
	maxSigned = 2 << 20
	// MaxDevices computers with the longest passkeys.
	maxDevicesFile = 256 << 10
)

// ErrNotEnrolled: no agent.json yet.
var ErrNotEnrolled = errors.New("not enrolled: run `stav-agent-connector enrol` with the enrolment token first")

var errNotAStavKey = errors.New("the welcome carried a value that is not a Stav key")

// Dir is an opened, checked state directory.
type Dir struct {
	Path string
}

// Agent is what agent.json holds.
type Agent struct {
	AgentID string `json:"agent_id"`
	TeamID  string `json:"team_id"`
}

var (
	idPattern      = regexp.MustCompile(`^[0-9A-Za-z-]{36}$`)
	stavKeyPattern = regexp.MustCompile(`^sk_stav_(live|test)_[A-Za-z0-9_-]{20,200}$`)
)

// IDOK reports whether s looks like a 36-character agent or workspace id.
func IDOK(s string) bool { return idPattern.MatchString(s) }

// StavKeyOK reports whether s has the shape of a Stav team key.
func StavKeyOK(s string) bool { return stavKeyPattern.MatchString(s) }

// checkPerms is false on Windows, which has no Unix owner or mode bits.
var checkPerms = runtime.GOOS != "windows"

// Open checks an existing state directory.
func Open(path string) (*Dir, error) {
	if err := checkDir(path); err != nil {
		return nil, err
	}
	return &Dir{Path: path}, nil
}

// Create makes the state directory with mode 0700 when it is missing, then checks it.
func Create(path string) (*Dir, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("making the parent of %s: %w", path, err)
		}
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("making %s: %w", path, err)
		}
		// The umask cannot widen 0700, but it can narrow it; set it exactly.
		if err := os.Chmod(path, 0o700); err != nil {
			return nil, fmt.Errorf("setting the mode of %s: %w", path, err)
		}
	}
	return Open(path)
}

func checkDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("state directory %s: %w", path, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("state directory %s is a link; give the real path", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("state directory %s is not a directory", path)
	}
	if !checkPerms {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state directory %s can be opened by other users (mode %o): run chmod 700 on it", path, info.Mode().Perm())
	}
	if uid, ok := OwnerOf(info); ok && uid != os.Geteuid() {
		return fmt.Errorf("state directory %s belongs to uid %d, not to the user this runs as (uid %d)", path, uid, os.Geteuid())
	}
	return nil
}

// checkFile checks one file in the directory: a regular file, owned by us, mode 0600 or tighter.
func checkFile(path string, info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if !checkPerms {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s can be read by other users (mode %o): run chmod 600 on it", path, info.Mode().Perm())
	}
	if uid, ok := OwnerOf(info); ok && uid != os.Geteuid() {
		return fmt.Errorf("%s belongs to uid %d, not to the user this runs as (uid %d)", path, uid, os.Geteuid())
	}
	return nil
}

// read returns a file's bytes after the checks. A missing file is fs.ErrNotExist.
func (d *Dir) read(name string) ([]byte, error) {
	if err := checkDir(d.Path); err != nil {
		return nil, err
	}
	p := filepath.Join(d.Path, name)
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if err := checkFile(p, info); err != nil {
		return nil, err
	}
	max := int64(maxFile)
	switch name {
	case OutboxFile:
		max = maxOutbox
	case SignedFile:
		max = maxSigned
	case DevicesFile:
		max = maxDevicesFile
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s is too large to be a state file", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", p, err)
	}
	return raw, nil
}

// write replaces a file atomically: a new 0600 file beside it, synced, then renamed over it.
func (d *Dir) write(name string, data []byte) error {
	if err := checkDir(d.Path); err != nil {
		return err
	}
	f, err := os.CreateTemp(d.Path, "."+name+".tmp-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil && checkPerms {
		f.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := os.Rename(tmp, filepath.Join(d.Path, name)); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	ok = true
	syncDir(d.Path)
	return nil
}

func syncDir(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	if f, err := os.Open(path); err == nil {
		_ = f.Sync() // best effort: the rename itself already happened
		f.Close()
	}
}

// remove deletes a file; a missing file is fine.
func (d *Dir) remove(name string) error {
	err := os.Remove(filepath.Join(d.Path, name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	syncDir(d.Path)
	return nil
}

// --- seed ---

func encodeSeed(seed []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(seed) + "\n")
}

func decodeSeed(raw []byte, path string) (ed25519.PrivateKey, error) {
	s := strings.TrimSuffix(string(raw), "\n")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s || len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: not a 32-byte seed in base64", path)
	}
	key := ed25519.NewKeyFromSeed(b)
	clear(b)
	return key, nil
}

// Key reads the connector's own key.
func (d *Dir) Key() (ed25519.PrivateKey, error) {
	raw, err := d.read(SeedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return decodeSeed(raw, filepath.Join(d.Path, SeedFile))
}

// NewPendingKey makes a fresh key for an enrolment and keeps it as key.seed.pending. The current
// key, if any, stays in place until CommitEnrolment.
func (d *Dir) NewPendingKey() (ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer clear(seed)
	enc := encodeSeed(seed)
	defer clear(enc)
	if err := d.write(PendingSeedFile, enc); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PendingKey reads key.seed.pending.
func (d *Dir) PendingKey() (ed25519.PrivateKey, error) {
	raw, err := d.read(PendingSeedFile)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return decodeSeed(raw, filepath.Join(d.Path, PendingSeedFile))
}

// --- Stav key and agent ---

// StavKey reads the agent's Stav key. The value is a secret: never log it.
func (d *Dir) StavKey() (string, error) {
	raw, err := d.read(StavKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNotEnrolled
	}
	if err != nil {
		return "", err
	}
	k := strings.TrimSuffix(string(raw), "\n")
	if !StavKeyOK(k) {
		return "", fmt.Errorf("%s does not hold a Stav key", filepath.Join(d.Path, StavKeyFile))
	}
	return k, nil
}

// ReplaceStavKey stores the Stav key a welcome carries after a rotation. Everything else stays: the
// connector is the same one, with the same key of its own, paired computers and outbox. When it fails
// the key before is still there.
func (d *Dir) ReplaceStavKey(stavKey string) error {
	if !StavKeyOK(stavKey) {
		return errNotAStavKey
	}
	kb := []byte(stavKey + "\n")
	defer clear(kb)
	return d.write(StavKeyFile, kb)
}

// Agent reads agent.json.
func (d *Dir) Agent() (Agent, error) {
	raw, err := d.read(AgentFile)
	if errors.Is(err, fs.ErrNotExist) {
		return Agent{}, ErrNotEnrolled
	}
	if err != nil {
		return Agent{}, err
	}
	var a Agent
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || !IDOK(a.AgentID) || !IDOK(a.TeamID) {
		return Agent{}, fmt.Errorf("%s is not a valid agent file", filepath.Join(d.Path, AgentFile))
	}
	return a, nil
}

// CommitEnrolment stores what a welcome after a token-mode auth carries, in this order: the Stav
// key, the agent ids, then the pending seed becomes the key. It runs before the connector sends
// any other frame (PROTOCOL.md § Connecting). It also clears an earlier refusal and every paired
// computer.
func (d *Dir) CommitEnrolment(a Agent, stavKey string) error {
	if !IDOK(a.AgentID) || !IDOK(a.TeamID) {
		return errors.New("the welcome carried an invalid agent or workspace id")
	}
	if !StavKeyOK(stavKey) {
		return errNotAStavKey
	}
	// First: a computer paired before must never meet the new credential.
	if err := d.forgetWatch(); err != nil {
		return err
	}
	if err := d.ReplaceStavKey(stavKey); err != nil {
		return err
	}
	ab, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if err := d.write(AgentFile, append(ab, '\n')); err != nil {
		return err
	}
	if err := d.checkPendingThenRename(); err != nil {
		return err
	}
	// A new credential may be a new agent: the old agent's frames are not for it.
	if err := d.remove(OutboxFile); err != nil {
		return err
	}
	return d.remove(RefusedFile)
}

func (d *Dir) checkPendingThenRename() error {
	p := filepath.Join(d.Path, PendingSeedFile)
	info, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("the enrolment key %s is gone: %w", p, err)
	}
	if err := checkFile(p, info); err != nil {
		return err
	}
	if err := os.Rename(p, filepath.Join(d.Path, SeedFile)); err != nil {
		return fmt.Errorf("keeping the enrolment key: %w", err)
	}
	syncDir(d.Path)
	return nil
}

// --- outbox ---

// Outbox reads the outbox; nil when there is none.
func (d *Dir) Outbox() ([]byte, error) {
	raw, err := d.read(OutboxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

// WriteOutbox replaces the outbox.
func (d *Dir) WriteOutbox(b []byte) error { return d.write(OutboxFile, b) }

// --- signed lists ---

// Signed reads the signed lists; nil when there are none. CommitEnrolment keeps them: a withdrawn
// definition stays withdrawn for the next agent too.
func (d *Dir) Signed() ([]byte, error) {
	raw, err := d.read(SignedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

// WriteSigned replaces the signed lists.
func (d *Dir) WriteSigned(b []byte) error { return d.write(SignedFile, b) }

// --- refusal marker ---

// MarkRefused records that Stav refused this credential for good (close 4004, token_invalid,
// key_rejected or removed), so a restart does not try it again. code is a protocol error code or
// a close code, never free text.
func (d *Dir) MarkRefused(code string) error {
	return d.write(RefusedFile, []byte(code+"\n"))
}

// Refused returns the recorded refusal code, or "" when there is none.
func (d *Dir) Refused() (string, error) {
	raw, err := d.read(RefusedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	code := strings.TrimSpace(string(raw))
	if code == "" {
		code = "refused"
	}
	return code, nil
}
