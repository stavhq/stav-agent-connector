package probe

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RoleCheckSQL asks what the login role may do that reaches outside the database. It works on
// PostgreSQL 14 to 17, and on a server without the dblink extension or any foreign-data wrapper:
// those give zero rows, not an error. A predefined role that does not exist is simply not found.
//
// It starts from session_user and follows every role it is a member of (MEMBER, not USAGE): a
// role the harness could SET ROLE into counts as much as its own.
const RoleCheckSQL = `
WITH mine AS (
  SELECT r.oid, r.rolname, r.rolsuper
  FROM pg_catalog.pg_roles r
  WHERE pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
)
SELECT
  EXISTS (SELECT 1 FROM mine WHERE rolsuper),
  EXISTS (SELECT 1 FROM mine WHERE rolname = 'pg_read_server_files'),
  EXISTS (SELECT 1 FROM mine WHERE rolname = 'pg_execute_server_program'),
  (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.proname LIKE 'dblink%'
     AND EXISTS (SELECT 1 FROM mine m WHERE pg_catalog.has_function_privilege(m.oid, p.oid, 'EXECUTE'))),
  (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.proname IN ('lo_import', 'lo_export')
     AND EXISTS (SELECT 1 FROM mine m WHERE pg_catalog.has_function_privilege(m.oid, p.oid, 'EXECUTE'))),
  (SELECT count(*) FROM pg_catalog.pg_foreign_data_wrapper w
     WHERE EXISTS (SELECT 1 FROM mine m WHERE pg_catalog.has_foreign_data_wrapper_privilege(m.oid, w.oid, 'USAGE'))),
  (SELECT count(*) FROM pg_catalog.pg_foreign_server s
     WHERE EXISTS (SELECT 1 FROM mine m WHERE pg_catalog.has_server_privilege(m.oid, s.oid, 'USAGE')))`

// PGQuery is the real Querier: one read-only transaction with a 5 s statement timeout. It never
// returns the driver's error text, which can quote the DSN.
func PGQuery(ctx context.Context, dsn string) PostgresDB {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return PostgresDB{Error: PGConnectError}
	}
	cfg.ConnectTimeout = 10 * time.Second
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol // works through a pooler
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return PostgresDB{Error: PGConnectError}
	}
	defer conn.Close(context.Background())

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return PostgresDB{Error: PGQueryError}
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		return PostgresDB{Error: PGQueryError}
	}
	var r PostgresDB
	var dblink, lo, fdw, srv int64
	err = tx.QueryRow(ctx, RoleCheckSQL).Scan(&r.Superuser, &r.ReadServerFiles, &r.ExecuteServerProgram, &dblink, &lo, &fdw, &srv)
	if err != nil {
		return PostgresDB{Error: PGQueryError}
	}
	r.DblinkFunctions, r.LargeObjectFunctions, r.ForeignDataWrappers, r.ForeignServers = int(dblink), int(lo), int(fdw), int(srv)
	return r
}
