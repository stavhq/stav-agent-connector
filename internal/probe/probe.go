// Package probe is the connector's setup checks. `stav-agent-connector probe`, run by the
// harness's OS user, records facts in a result file: which hosts it can reach, whether it can
// open the connector's key files, and what its database role may do. `run` reads that file and
// decides for itself; the file holds facts, never a verdict, so a verdict cannot be edited in.
//
// The probe is self-reported by the harness's user. It shows what that user could do when it
// ran, not what it will do.
package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Format and Version name the result file's shape.
const (
	Format  = "stav-agent-connector-probe"
	Version = 1
)

// MaxAge is how old a result may be before the connector stops trusting it.
const MaxAge = 24 * time.Hour

// MaxSkew is how far in the future a result's time may be (clock differences).
const MaxSkew = 5 * time.Minute

const maxResultBytes = 64 << 10

// Key-file outcomes. Only Denied passes: Missing cannot prove anything.
const (
	KeyDenied  = "denied"
	KeyOpened  = "opened"
	KeyMissing = "missing"
	KeyError   = "error"
)

// Postgres error codes in a result. Never the driver's text: it can quote the DSN.
const (
	PGNoDSN        = "no_dsn"
	PGConnectError = "connect"
	PGQueryError   = "query"
)

// Result is the probe result file.
type Result struct {
	Format    string     `json:"format"`
	Version   int        `json:"version"`
	CheckedAt string     `json:"checked_at"`
	UID       int        `json:"uid"`
	Hosts     []HostFact `json:"hosts"`
	KeyFiles  []KeyFact  `json:"key_files"`
	// Postgres has one item when the settings name a DSN variable, else none.
	Postgres []PostgresDB `json:"postgres"`
}

// HostFact is one egress attempt.
type HostFact struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reachable bool   `json:"reachable"`
}

// KeyFact is one attempt to open a connector file.
type KeyFact struct {
	Path   string `json:"path"`
	Result string `json:"result"`
}

// PostgresDB is what the database role may do. Error is "" when the check ran.
type PostgresDB struct {
	Error                string `json:"error"`
	Superuser            bool   `json:"superuser"`
	ReadServerFiles      bool   `json:"read_server_files"`
	ExecuteServerProgram bool   `json:"execute_server_program"`
	DblinkFunctions      int    `json:"dblink_functions"`
	LargeObjectFunctions int    `json:"large_object_functions"`
	ForeignDataWrappers  int    `json:"foreign_data_wrappers"`
	ForeignServers       int    `json:"foreign_servers"`
}

// Reacher reports whether addr ("host:port") can be reached from here.
type Reacher func(ctx context.Context, host string, port int) bool

// Querier runs the database role check with dsn.
type Querier func(ctx context.Context, dsn string) PostgresDB

// KeyFiles are the connector files the harness's user must not be able to open.
func KeyFiles(stateDir string) []string {
	return []string{filepath.Join(stateDir, state.SeedFile), filepath.Join(stateDir, state.StavKeyFile), filepath.Join(stateDir, state.WatchKeyFile)}
}

// Run makes a result. It reads the environment only for the variable c.PostgresDSNEnv names.
func Run(ctx context.Context, c *config.Config, reach Reacher, query Querier, now time.Time) Result {
	r := Result{
		Format:    Format,
		Version:   Version,
		CheckedAt: now.UTC().Format(time.RFC3339),
		UID:       os.Getuid(),
		Hosts:     []HostFact{},
		KeyFiles:  []KeyFact{},
		Postgres:  []PostgresDB{},
	}
	for _, h := range c.Hosts {
		r.Hosts = append(r.Hosts, HostFact{Host: h.Host, Port: h.Port, Reachable: reach(ctx, h.Host, h.Port)})
	}
	for _, p := range KeyFiles(c.StateDir) {
		r.KeyFiles = append(r.KeyFiles, KeyFact{Path: p, Result: tryOpen(p)})
	}
	if c.PostgresDSNEnv != "" {
		dsn := os.Getenv(c.PostgresDSNEnv)
		if dsn == "" {
			r.Postgres = append(r.Postgres, PostgresDB{Error: PGNoDSN})
		} else {
			r.Postgres = append(r.Postgres, query(ctx, dsn))
		}
	}
	return r
}

func tryOpen(p string) string {
	f, err := os.Open(p)
	switch {
	case err == nil:
		f.Close()
		return KeyOpened
	case errors.Is(err, fs.ErrPermission):
		return KeyDenied
	case errors.Is(err, fs.ErrNotExist):
		return KeyMissing
	default:
		return KeyError
	}
}

// Write stores a result atomically: a new file beside path, synced, then renamed over it. Mode
// 0644, so the connector's user can read it.
func Write(path string, r Result) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("writing the probe result: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o644); err != nil {
			f.Close()
			return fmt.Errorf("writing the probe result: %w", err)
		}
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return fmt.Errorf("writing the probe result: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("writing the probe result: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing the probe result: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("writing the probe result: %w", err)
	}
	ok = true
	return nil
}

// Verdict is the connector's reading of a result.
type Verdict struct {
	OK bool
	// Failures are short codes for the connector's own log (host names and paths come from the
	// settings file, never from data).
	Failures []string
	// ExpiresAt is when the result becomes too old; zero when the result was not read.
	ExpiresAt time.Time
	// Stale: the only thing wrong is that there is no result, that it is too old, or that an older
	// version of `probe` made it, which did not know every file. The connector
	// then stays offline and waits for the next probe. It does not send a stop, because nothing was
	// found (a machine that was off for a day comes back by itself).
	Stale bool
}

func (v *Verdict) fail(code string) { v.Failures = append(v.Failures, code) }

// Load reads a result file and checks its owner: the file must be a regular file owned by
// harnessUID, never by selfUID (the connector's own user).
func Load(path string, harnessUID, selfUID int) (Result, error) {
	f, err := openResult(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Result{}, errors.New("missing")
		}
		return Result{}, errors.New("unreadable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Result{}, errors.New("unreadable")
	}
	if !info.Mode().IsRegular() {
		return Result{}, errors.New("not_regular")
	}
	if info.Size() > maxResultBytes {
		return Result{}, errors.New("too_large")
	}
	if uid, ok := state.OwnerOf(info); ok && (uid != harnessUID || uid == selfUID) {
		return Result{}, errors.New("owner")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxResultBytes+1))
	if err != nil {
		return Result{}, errors.New("unreadable")
	}
	return Parse(raw)
}

// Parse reads result bytes strictly.
func Parse(raw []byte) (Result, error) {
	if len(raw) > maxResultBytes {
		return Result{}, errors.New("too_large")
	}
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return Result{}, errors.New("invalid")
	}
	var r Result
	if err := strictjson.Decode(tree, &r); err != nil {
		return Result{}, errors.New("invalid")
	}
	if r.Format != Format || r.Version != Version || len(r.Postgres) > 1 {
		return Result{}, errors.New("invalid")
	}
	return r, nil
}

// Judge reads a result for the settings c, with the connector's state directory stateDir. It
// checks the content only; Load checks the file.
func Judge(r Result, c *config.Config, stateDir string, harnessUID, selfUID int, now time.Time) Verdict {
	v := Verdict{}
	if r.UID != harnessUID {
		v.fail("uid_not_harness")
	}
	if r.UID == selfUID {
		v.fail("uid_is_connector")
	}

	at, err := time.Parse(time.RFC3339, r.CheckedAt)
	switch {
	case err != nil:
		v.fail("time_invalid")
	case at.After(now.Add(MaxSkew)):
		v.fail("time_future")
	case now.Sub(at) > MaxAge:
		v.fail("stale")
	default:
		v.ExpiresAt = at.Add(MaxAge)
	}

	declared := map[string]bool{}
	for _, a := range c.Access {
		declared[a] = true
	}
	// An address given twice counts as reachable when either entry says so.
	reached := map[string]bool{}
	for _, h := range r.Hosts {
		addr := config.Host{Host: strings.ToLower(h.Host), Port: h.Port}.Addr()
		reached[addr] = reached[addr] || h.Reachable
	}
	for _, h := range c.Hosts {
		reachable, ok := reached[h.Addr()]
		if !ok {
			v.fail("host_not_probed:" + h.Addr())
			continue
		}
		if reachable && !h.AllowedWith(declared) {
			v.fail("host_reachable:" + h.Addr())
		}
	}

	want := KeyFiles(stateDir)
	gotKeys := map[string]string{}
	for _, k := range r.KeyFiles {
		if prev, ok := gotKeys[k.Path]; !ok || prev == KeyDenied {
			gotKeys[k.Path] = k.Result
		}
	}
	for _, p := range want {
		res, ok := gotKeys[p]
		switch {
		case !ok:
			v.fail("key_file_not_probed:" + p)
		case res == KeyOpened || res == KeyMissing:
			v.fail("key_file_" + res + ":" + p)
		case res != KeyDenied:
			v.fail("key_file_error:" + p)
		}
	}

	needPG := c.PostgresDSNEnv != ""
	for _, a := range c.Access {
		if strings.HasPrefix(a, "postgres.") || strings.HasPrefix(a, "sql.") {
			needPG = true
		}
		if strings.HasPrefix(a, "mysql.") {
			v.fail("mysql_role_not_checked")
		}
	}
	if len(r.Postgres) == 0 && needPG {
		v.fail("postgres_not_checked")
	}
	for _, pg := range r.Postgres {
		if pg.Error != "" {
			v.fail(postgresFailure(pg.Error))
			continue
		}
		if pg.Superuser {
			v.fail("postgres_superuser")
		}
		if pg.ReadServerFiles {
			v.fail("postgres_read_server_files")
		}
		if pg.ExecuteServerProgram {
			v.fail("postgres_execute_server_program")
		}
		if pg.DblinkFunctions > 0 {
			v.fail("postgres_dblink")
		}
		if pg.LargeObjectFunctions > 0 {
			v.fail("postgres_lo_import_export")
		}
		if pg.ForeignDataWrappers > 0 || pg.ForeignServers > 0 {
			v.fail("postgres_foreign_data")
		}
	}

	v.OK = len(v.Failures) == 0
	v.Stale = !v.OK && !slices.ContainsFunc(v.Failures, func(f string) bool {
		return f != "stale" && f != "key_file_not_probed:"+filepath.Join(stateDir, state.WatchKeyFile)
	})
	if !v.OK {
		v.ExpiresAt = time.Time{}
	}
	return v
}

// postgresFailure maps the result's error to a closed list, so the log never repeats text from
// the harness's side.
func postgresFailure(code string) string {
	switch code {
	case PGNoDSN, PGConnectError, PGQueryError:
		return "postgres_" + code
	}
	return "postgres_error"
}

// Check loads and judges the result file for the connector. Any failure to read it is a failed
// check.
func Check(c *config.Config, stateDir string, harnessUID, selfUID int, now time.Time) Verdict {
	r, err := Load(c.ProbeResultFile, harnessUID, selfUID)
	if err != nil {
		return Verdict{Failures: []string{"result_" + err.Error()}, Stale: err.Error() == "missing"}
	}
	return Judge(r, c, stateDir, harnessUID, selfUID, now)
}
