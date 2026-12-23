package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
)

// Migrations of the ARTEX Offline fork. They are numbered and recorded apart
// from upstream's (migrations/, schema_migrations): both projects append to
// their own sequence, so a fork migration can never take a number that upstream
// uses later, and the "never insert below the newest" rule holds in each.
//
// Fork migrations run after upstream's and must only touch the fork's own
// tables. Numbering starts at 0015 because the first two were published as
// 0015 and 0016 of the shared sequence; see adoptForkMigrations.
//
//go:embed fork_migrations/*.sql
var embeddedForkMigrationFiles embed.FS

const forkMigrationsTable = "fork_schema_migrations"

func forkMigrationsFS() fs.FS {
	sub, err := fs.Sub(embeddedForkMigrationFiles, "fork_migrations")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory exists
	}
	return sub
}

func applyForkMigrations(ctx context.Context, conn *sql.Conn) error {
	return applyMigrationSet(ctx, conn, forkMigrationsFS(), forkMigrationsTable)
}

// sharedForkMigrations are the fork migrations that earlier fork releases
// recorded in schema_migrations, under numbers upstream then used for others.
var sharedForkMigrations = []string{"0015_knowledge.sql", "0016_knowledge_attack.sql"}

// adoptForkMigrations moves the records of sharedForkMigrations from
// schema_migrations to the fork's table, unchanged, in one transaction. Without
// it such a database would be refused: its version 15 names another file. The
// rows are matched by file name, so upstream's 0015 and 0016 are never touched,
// and on any other database this does nothing. conn holds the schema lock.
func adoptForkMigrations(ctx context.Context, conn *sql.Conn) error {
	var exists bool
	if err := conn.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil // a new database
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(schemaMigrationsTable, forkMigrationsTable)); err != nil {
		return err
	}
	for _, name := range sharedForkMigrations {
		if _, err := tx.ExecContext(ctx, `
			WITH moved AS (DELETE FROM schema_migrations WHERE name = $1 RETURNING version, name, checksum, applied_at)
			INSERT INTO fork_schema_migrations(version, name, checksum, applied_at)
			SELECT version, name, checksum, applied_at FROM moved`, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return tx.Commit()
}
