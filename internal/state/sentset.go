package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/safedep/dry/localdb"

	"github.com/safedep/vet/v2/internal/config/appdir"
)

// sentSetMigrations is the schema of the sent set. A row is one package
// version that vet wrote to the sync log for one endpoint and audit scope.
var sentSetMigrations = []string{
	`CREATE TABLE vet_inventory_sent (
		endpoint  TEXT NOT NULL,
		scope     TEXT NOT NULL,
		ecosystem TEXT NOT NULL,
		name      TEXT NOT NULL,
		version   TEXT NOT NULL,
		digest    TEXT NOT NULL,
		sent_at   INTEGER NOT NULL,
		PRIMARY KEY (endpoint, scope, ecosystem, name, version)
	)`,
	`CREATE INDEX vet_inventory_sent_at ON vet_inventory_sent (sent_at)`,
}

// SentVersion is a package version as the wire names it: the ecosystem
// enum name, the raw name and the raw version. It holds no identity rule
// version, so a new rule in vet or dry keeps the rows.
type SentVersion struct {
	Ecosystem string
	Name      string
	Version   string
}

// Sent is what vet last wrote to the sync log for a package version.
type Sent struct {
	// Digest is the digest of the locations of the version.
	Digest string
	SentAt time.Time
}

// SentRow is one row of the sent set.
type SentRow struct {
	SentVersion
	Sent
}

// SentSet is the sent set of the inventory sync: each package version that
// vet wrote to its sync log, for each endpoint and audit scope. Several
// vet processes can share it.
type SentSet struct {
	mgr localdb.FileManager
	db  *sql.DB
}

// OpenSentSet opens the sent set name in the state directory dir.
func OpenSentSet(ctx context.Context, dir, name string) (*SentSet, error) {
	if err := appdir.Ensure(dir); err != nil {
		return nil, err
	}
	mgr, err := openFile(dir, name)
	if err != nil {
		return nil, err
	}
	st, err := mgr.Store(ctx, localdb.Descriptor{Name: "vet_inventory_sent", Migrations: sentSetMigrations})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open the sent set: %w", err), mgr.Close())
	}
	return &SentSet{mgr: mgr, db: st.DB()}, nil
}

// Close closes the sent set.
func (s *SentSet) Close() error { return s.mgr.Close() }

// Load returns the rows of one endpoint and audit scope.
func (s *SentSet) Load(ctx context.Context, endpoint, scope string) (map[SentVersion]Sent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, name, version, digest, sent_at
		FROM vet_inventory_sent WHERE endpoint = ? AND scope = ?`, endpoint, scope)
	if err != nil {
		return nil, fmt.Errorf("read the sent set: %w", err)
	}
	defer closeRows(rows)
	out := map[SentVersion]Sent{}
	for rows.Next() {
		var v SentVersion
		var digest string
		var at int64
		if err := rows.Scan(&v.Ecosystem, &v.Name, &v.Version, &digest, &at); err != nil {
			return nil, fmt.Errorf("read the sent set: %w", err)
		}
		out[v] = Sent{Digest: digest, SentAt: time.UnixMilli(at)}
	}
	return out, rows.Err()
}

// Mark writes the rows of one endpoint and audit scope in one transaction.
// A row replaces the row of the same version.
func (s *SentSet) Mark(ctx context.Context, endpoint, scope string, rows []SentRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("write the sent set: %w", err)
	}
	st, err := prepare(ctx, tx, `INSERT INTO vet_inventory_sent (endpoint, scope, ecosystem, name, version, digest, sent_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (endpoint, scope, ecosystem, name, version) DO UPDATE SET digest = excluded.digest, sent_at = excluded.sent_at`)
	if err != nil {
		return errors.Join(fmt.Errorf("write the sent set: %w", err), tx.Rollback())
	}
	defer st.close()
	for _, r := range rows {
		if _, err := st[0].ExecContext(ctx, endpoint, scope, r.Ecosystem, r.Name, r.Version, r.Digest, r.SentAt.UnixMilli()); err != nil {
			return errors.Join(fmt.Errorf("write the sent set: %w", err), tx.Rollback())
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("write the sent set: %w", err)
	}
	return nil
}

// Forget deletes each row of the endpoint, for each audit scope.
func (s *SentSet) Forget(ctx context.Context, endpoint string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vet_inventory_sent WHERE endpoint = ?`, endpoint); err != nil {
		return fmt.Errorf("clear the sent set: %w", err)
	}
	return nil
}

// Prune deletes each row of each endpoint and audit scope that vet wrote
// before the time.
func (s *SentSet) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vet_inventory_sent WHERE sent_at < ?`, before.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("prune the sent set: %w", err)
	}
	return res.RowsAffected()
}
