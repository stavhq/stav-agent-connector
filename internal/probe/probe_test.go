package probe

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/definition"

	"github.com/jackc/pgx/v5"
)

const (
	harnessUID = 4242
	selfUID    = 4243
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func settings(t *testing.T, access string, extra string) *config.Config {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(`{"access":`+access+`,"harness_user":"4242","state_dir":"/var/lib/c","probe_result_file":"/var/lib/p/r.json"`+extra+`}`), def)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// good is a result that passes for c.
func good(c *config.Config) Result {
	r := Result{Format: Format, Version: Version, CheckedAt: now.Add(-time.Hour).Format(time.RFC3339), UID: harnessUID, Postgres: []PostgresDB{}}
	for _, h := range c.Hosts {
		r.Hosts = append(r.Hosts, HostFact{Host: h.Host, Port: h.Port})
	}
	for _, p := range KeyFiles(c.StateDir) {
		r.KeyFiles = append(r.KeyFiles, KeyFact{Path: p, Result: KeyDenied})
	}
	return r
}

func reach(r *Result, host string) {
	for i := range r.Hosts {
		if r.Hosts[i].Host == host {
			r.Hosts[i].Reachable = true
		}
	}
}

func TestJudge(t *testing.T) {
	cases := []struct {
		name   string
		access string
		extra  string
		change func(*Result)
		want   string // "" passes
	}{
		{"good", `["git.read"]`, "", func(r *Result) {}, ""},
		{"exactly 24 h", `[]`, "", func(r *Result) { r.CheckedAt = now.Add(-MaxAge).Format(time.RFC3339) }, ""},
		{"stale", `[]`, "", func(r *Result) { r.CheckedAt = now.Add(-MaxAge - time.Second).Format(time.RFC3339) }, "stale"},
		{"future", `[]`, "", func(r *Result) { r.CheckedAt = now.Add(time.Hour).Format(time.RFC3339) }, "time_future"},
		{"no time", `[]`, "", func(r *Result) { r.CheckedAt = "" }, "time_invalid"},
		{"another user", `[]`, "", func(r *Result) { r.UID = 1 }, "uid_not_harness"},
		{"the connector's user", `[]`, "", func(r *Result) { r.UID = selfUID }, "uid_is_connector"},
		{"open web", `[]`, "", func(r *Result) { reach(r, "example.com") }, "host_reachable:example.com:443"},
		{"open web by address", `[]`, "", func(r *Result) { reach(r, "1.1.1.1") }, "host_reachable:1.1.1.1:443"},
		{"github undeclared", `[]`, "", func(r *Result) { reach(r, "github.com") }, "host_reachable:github.com:443"},
		{"github declared", `["github.read"]`, "", func(r *Result) { reach(r, "github.com") }, ""},
		{"shared host, second code", `["confluence.read"]`, "", func(r *Result) { reach(r, "api.atlassian.com") }, ""},
		{"own read host undeclared", `[]`, `,"egress_hosts":[{"host":"git.example","port":22,"read_code":"gitlab.read"}]`, func(r *Result) { reach(r, "git.example") }, "host_reachable:git.example:22"},
		{"own read host declared", `["gitlab.read"]`, `,"egress_hosts":[{"host":"git.example","port":22,"read_code":"gitlab.read"}]`, func(r *Result) { reach(r, "git.example") }, ""},
		{"a host left out", `[]`, "", func(r *Result) { r.Hosts = r.Hosts[1:] }, "host_not_probed:example.com:443"},
		{"key opened", `[]`, "", func(r *Result) { r.KeyFiles[0].Result = KeyOpened }, "key_file_opened:/var/lib/c/key.seed"},
		{"key missing proves nothing", `[]`, "", func(r *Result) { r.KeyFiles[1].Result = KeyMissing }, "key_file_missing:/var/lib/c/stav.key"},
		{"watch key opened", `[]`, "", func(r *Result) { r.KeyFiles[2].Result = KeyOpened }, "key_file_opened:/var/lib/c/watch.key"},
		{"an older probe", `[]`, "", func(r *Result) { r.KeyFiles = r.KeyFiles[:2] }, "key_file_not_probed:/var/lib/c/watch.key"},
		{"an older probe that found something", `[]`, "", func(r *Result) { r.KeyFiles = r.KeyFiles[:2]; r.UID = 1 }, "uid_not_harness"},
		{"another path probed", `[]`, "", func(r *Result) { r.KeyFiles[0].Path = "/tmp/x" }, "key_file_not_probed:/var/lib/c/key.seed"},
		{"postgres not checked", `["postgres.read"]`, "", func(r *Result) {}, "postgres_not_checked"},
		{"postgres good", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{}} }, ""},
		{"superuser", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{Superuser: true}} }, "postgres_superuser"},
		{"server files", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{ReadServerFiles: true}} }, "postgres_read_server_files"},
		{"server program", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{ExecuteServerProgram: true}} }, "postgres_execute_server_program"},
		{"dblink", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{DblinkFunctions: 1}} }, "postgres_dblink"},
		{"lo_import", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{LargeObjectFunctions: 1}} }, "postgres_lo_import_export"},
		{"foreign server", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{ForeignServers: 1}} }, "postgres_foreign_data"},
		{"text in the error is not repeated", `["postgres.read"]`, "", func(r *Result) { r.Postgres = []PostgresDB{{Error: "secret"}} }, "postgres_error"},
		{"mysql has no check", `["mysql.read"]`, "", func(r *Result) {}, "mysql_role_not_checked"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := settings(t, tc.access, tc.extra)
			r := good(c)
			tc.change(&r)
			v := Judge(r, c, c.StateDir, harnessUID, selfUID, now)
			if tc.want == "" {
				if !v.OK || v.ExpiresAt.IsZero() {
					t.Fatalf("failures %v", v.Failures)
				}
				return
			}
			if v.OK || !slices.Contains(v.Failures, tc.want) || v.Stale != (tc.want == "stale" || tc.name == "an older probe") {
				t.Fatalf("failures %v, want %s", v.Failures, tc.want)
			}
		})
	}
}

func TestParseIsStrict(t *testing.T) {
	c := settings(t, `[]`, "")
	b, _ := json.Marshal(good(c))
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"empty":          "",
		"null":           "null",
		"cut short":      string(b[:len(b)-5]),
		"extra key":      strings.Replace(string(b), `{"format"`, `{"ok":true,"format"`, 1),
		"key twice":      strings.Replace(string(b), `{"format"`, `{"uid":1,"format"`, 1),
		"no postgres":    strings.Replace(string(b), `,"postgres":[]`, ``, 1),
		"empty postgres": strings.Replace(string(b), `"postgres":[]`, `"postgres":[{}]`, 1),
		"other version":  strings.Replace(string(b), `"version":1`, `"version":2`, 1),
		"too large":      string(b) + strings.Repeat(" ", maxResultBytes),
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunWriteLoad(t *testing.T) {
	stateDir, out := t.TempDir(), filepath.Join(t.TempDir(), "r.json")
	c := settings(t, `["postgres.read"]`, `,"postgres_dsn_env":"TEST_PG_DSN"`)
	c.StateDir = stateDir
	os.WriteFile(KeyFiles(stateDir)[0], []byte("x"), 0o600) // this user can open it
	t.Setenv("TEST_PG_DSN", "postgres://u:hunter2@db/x")
	r := Run(context.Background(), c,
		func(_ context.Context, host string, _ int) bool { return host == "github.com" },
		func(_ context.Context, dsn string) PostgresDB { return PostgresDB{Superuser: dsn != ""} }, now)
	if err := Write(out, r); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("the result holds the DSN")
	}
	me := os.Getuid()
	got, err := Load(out, me, -1)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyFiles[0].Result != KeyOpened || got.KeyFiles[1].Result != KeyMissing || !got.Postgres[0].Superuser {
		t.Fatalf("%+v", got)
	}
	if _, err := Load(out, me+1, -1); err == nil {
		t.Fatal("a file another user owns was accepted")
	}
	if _, err := Load(out, me, me); err == nil {
		t.Fatal("a file the connector's own user owns was accepted")
	}
	link := filepath.Join(t.TempDir(), "l")
	os.Symlink(out, link)
	if _, err := Load(link, me, -1); err == nil {
		t.Fatal("a link was accepted")
	}
	c.ProbeResultFile = out + ".none"
	if v := Check(c, stateDir, me, -1, now); v.OK || v.Failures[0] != "result_missing" {
		t.Fatalf("%+v", v)
	}
}

func TestMissingDSNAndUnreachableDatabase(t *testing.T) {
	c := settings(t, `[]`, `,"postgres_dsn_env":"TEST_PG_DSN_NOT_SET"`)
	r := Run(context.Background(), c, func(context.Context, string, int) bool { return false }, PGQuery, now)
	if r.Postgres[0].Error != PGNoDSN {
		t.Fatalf("%+v", r.Postgres)
	}
	if got := PGQuery(context.Background(), "postgres://u:hunter2@127.0.0.1:1/x?sslmode=disable"); got != (PostgresDB{Error: PGConnectError}) {
		t.Fatalf("%+v", got)
	}
}

// TestRoleCheckOnARealDatabase runs only with STAV_AGENT_TEST_PG_DSN set to a throwaway
// server's superuser DSN (user and database postgres). It makes the roles it checks, once.
func TestRoleCheckOnARealDatabase(t *testing.T) {
	dsn := os.Getenv("STAV_AGENT_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("STAV_AGENT_TEST_PG_DSN is not set")
	}
	makeRoles(t, dsn)
	if got := PGQuery(context.Background(), dsn); got.Error != "" || !got.Superuser || !got.ReadServerFiles || !got.ExecuteServerProgram || got.LargeObjectFunctions == 0 {
		t.Fatalf("superuser: %+v", got)
	}
	for name, want := range map[string]func(PostgresDB) bool{
		"plain":   func(p PostgresDB) bool { return p == PostgresDB{} },
		"files":   func(p PostgresDB) bool { return p == PostgresDB{ReadServerFiles: true} },
		"program": func(p PostgresDB) bool { return p == PostgresDB{ExecuteServerProgram: true} },
		"setrole": func(p PostgresDB) bool { return p.Superuser },
		"fdw":     func(p PostgresDB) bool { return p.ForeignDataWrappers == 1 && p.ForeignServers == 1 },
	} {
		d := strings.Replace(dsn, "//postgres:", "//"+name+":", 1)
		if got := PGQuery(context.Background(), d); !want(got) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	d := strings.Replace(strings.Replace(dsn, "//postgres:", "//plain:", 1), "/postgres?", "/withdblink?", 1)
	if got := PGQuery(context.Background(), d); got.DblinkFunctions == 0 {
		t.Errorf("dblink: %+v", got)
	}
}

func makeRoles(t *testing.T, dsn string) {
	t.Helper()
	ctx := context.Background()
	run := func(dsn string, stmts ...string) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		for _, q := range stmts {
			if _, err := conn.Exec(ctx, q); err != nil && !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var roles []string
	for _, r := range []string{"plain", "files", "program", "setrole", "fdw"} {
		roles = append(roles, "CREATE ROLE "+r+" LOGIN PASSWORD '"+cfg.Password+"'")
	}
	run(dsn, append(roles,
		"CREATE ROLE boss SUPERUSER NOLOGIN",
		"ALTER ROLE setrole NOINHERIT",
		"GRANT boss TO setrole",
		"GRANT pg_read_server_files TO files",
		"GRANT pg_execute_server_program TO program",
		"CREATE EXTENSION IF NOT EXISTS postgres_fdw",
		"GRANT USAGE ON FOREIGN DATA WRAPPER postgres_fdw TO fdw",
		"CREATE SERVER elsewhere FOREIGN DATA WRAPPER postgres_fdw",
		"GRANT USAGE ON FOREIGN SERVER elsewhere TO fdw",
		"CREATE DATABASE withdblink")...)
	run(strings.Replace(dsn, "/postgres?", "/withdblink?", 1), "CREATE EXTENSION IF NOT EXISTS dblink")
}

// Before anybody paired there is no watch.key. The closed directory is what refuses the harness's user,
// so an agent nobody has paired with passes.
func TestKeyFilesNotMadeYet(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root opens everything")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	for _, p := range KeyFiles(dir) {
		if got := tryOpen(p); got != KeyDenied {
			t.Errorf("%s: %s", filepath.Base(p), got)
		}
	}
}
