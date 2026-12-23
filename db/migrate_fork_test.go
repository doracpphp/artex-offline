package db

import (
	"slices"
	"testing"
	"testing/fstest"
)

func forkApplied(t *testing.T, d *DB) []string {
	t.Helper()
	rows, err := d.Query(`SELECT name FROM fork_schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestForkMigrationsLoad(t *testing.T) {
	ms, err := loadMigrations(forkMigrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.name)
	}
	if len(names) < len(sharedForkMigrations) || !slices.Equal(names[:len(sharedForkMigrations)], sharedForkMigrations) {
		t.Fatalf("fork migrations = %v, want them to start with %v", names, sharedForkMigrations)
	}
}

// A database of an earlier fork release recorded 0015_knowledge.sql and
// 0016_knowledge_attack.sql as versions 15 and 16 of the shared sequence. Open
// must move the records, keep the imported data, and apply upstream's own 0015
// and later.
func TestOpenAdoptsForkMigrationsOfTheSharedSequence(t *testing.T) {
	dsn := scratchDSN(t, "forkadopt")
	all, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	old := withEmbedded(t, nil)
	for _, m := range all[:14] {
		old[m.name] = &fstest.MapFile{Data: []byte(m.sql)}
	}
	fork, err := loadMigrations(forkMigrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	d, err := openWithMigrations(dsn, old)
	if err != nil {
		t.Fatal(err)
	}
	// Rebuild the earlier record: both sets in schema_migrations.
	if _, err := d.Exec(`DROP TABLE fork_schema_migrations`); err != nil {
		t.Fatal(err)
	}
	for _, m := range fork[:2] {
		if _, err := d.Exec(`INSERT INTO schema_migrations(version, name, checksum) VALUES ($1,$2,$3)`, m.version, m.name, m.checksum); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO kb_packs(pack_id, version, key_id, key_fingerprint, manifest_sha256) VALUES ('p','1','k','f','m')`); err != nil {
		t.Fatal(err)
	}
	d.Close()

	for pass := 1; pass <= 2; pass++ {
		d, err = Open(dsn)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		assertEmbeddedApplied(t, d)
		if got := forkApplied(t, d); len(got) != len(fork) || !slices.Equal(got[:2], sharedForkMigrations) {
			t.Fatalf("pass %d: fork_schema_migrations = %v", pass, got)
		}
		var packs int
		if err := d.QueryRow(`SELECT count(*) FROM kb_packs WHERE pack_id='p'`).Scan(&packs); err != nil || packs != 1 {
			t.Fatalf("pass %d: kb_packs rows = %d (%v), want the imported pack kept", pass, packs, err)
		}
		d.Close()
	}
}
