package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/safedep/dry/localdb"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// scanFormat is the format of a scan file. Raise it when a change makes the
// scan files of an older vet unreadable. vet does not migrate a scan file:
// it refuses an older one, and a stopped scan of an older format starts
// again. The tables key packages by model.PackageKey, which holds the
// identity rule version of dry. A new rule version in dry is a format
// change, because the keys of an older file then name no package. Format 6
// follows the NuGet rule 1 of dry. Format 7 records the stage that wrote
// each diagnostic.
const scanFormat = 7

// CodeScanFormat is the error code of a scan file of another format.
const CodeScanFormat = "state_scan_format"

// scanMigrations is the schema of one scan file. The scan file is not a
// public format: the report stream is the contract. Rows hold the record
// JSON next to the columns that queries filter on.
var scanMigrations = []string{
	`CREATE TABLE vet_scan_meta (
		key   TEXT PRIMARY KEY,
		value BLOB NOT NULL
	)`,
	`CREATE TABLE vet_scan_stages (
		name        TEXT PRIMARY KEY,
		status      TEXT NOT NULL,
		started_at  INTEGER NOT NULL DEFAULT 0,
		finished_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE vet_scan_artifacts (
		key        TEXT PRIMARY KEY,
		kind       TEXT NOT NULL,
		path       TEXT NOT NULL,
		size       INTEGER NOT NULL DEFAULT 0,
		mtime      INTEGER NOT NULL DEFAULT 0,
		status     TEXT NOT NULL,
		error      TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE vet_scan_manifests (
		id           TEXT PRIMARY KEY,
		seq          INTEGER NOT NULL,
		artifact_key TEXT NOT NULL,
		path         TEXT NOT NULL,
		ecosystem    TEXT NOT NULL,
		kind         TEXT NOT NULL,
		evaluated    INTEGER NOT NULL DEFAULT 0,
		data         BLOB NOT NULL
	)`,
	`CREATE TABLE vet_scan_packages (
		pkey        TEXT PRIMARY KEY,
		ecosystem   TEXT NOT NULL,
		raw_name    TEXT NOT NULL,
		raw_version TEXT NOT NULL,
		enrichment  BLOB
	)`,
	`CREATE TABLE vet_scan_manifest_packages (
		manifest_id TEXT NOT NULL,
		pkey        TEXT NOT NULL,
		seq         INTEGER NOT NULL,
		change      TEXT NOT NULL,
		data        BLOB NOT NULL,
		PRIMARY KEY (manifest_id, pkey)
	)`,
	`CREATE INDEX vet_scan_manifest_packages_pkey ON vet_scan_manifest_packages (pkey)`,
	`CREATE TABLE vet_scan_edges (
		manifest_id TEXT NOT NULL,
		parent      TEXT NOT NULL,
		child       TEXT NOT NULL,
		PRIMARY KEY (manifest_id, parent, child)
	)`,
	`CREATE INDEX vet_scan_edges_child ON vet_scan_edges (child)`,
	`CREATE TABLE vet_scan_roots (
		manifest_id TEXT NOT NULL,
		pkey        TEXT NOT NULL,
		PRIMARY KEY (manifest_id, pkey)
	)`,
	`CREATE TABLE vet_scan_enrichments (
		pkey       TEXT NOT NULL,
		enricher   TEXT NOT NULL,
		status     TEXT NOT NULL,
		fetched_at INTEGER NOT NULL,
		PRIMARY KEY (pkey, enricher)
	)`,
	`CREATE TABLE vet_scan_findings (
		id            TEXT PRIMARY KEY,
		control_id    TEXT NOT NULL,
		manifest_id   TEXT NOT NULL,
		attack        INTEGER NOT NULL,
		severity_rank INTEGER NOT NULL,
		suppressed    INTEGER NOT NULL,
		data          BLOB NOT NULL
	)`,
	`CREATE TABLE vet_scan_inventory (
		seq  INTEGER PRIMARY KEY,
		data BLOB NOT NULL
	)`,
	`CREATE TABLE vet_scan_diagnostics (
		seq       INTEGER PRIMARY KEY,
		stage     TEXT NOT NULL,
		code      TEXT NOT NULL,
		component TEXT NOT NULL,
		data      BLOB NOT NULL
	)`,
	// The Insights data of the previous version of each upgraded or
	// downgraded package, in pull request mode.
	`CREATE TABLE vet_scan_prior (
		pkey    TEXT PRIMARY KEY,
		insight BLOB NOT NULL
	)`,
	// The capabilities that the code signatures find (the xBOM).
	`CREATE TABLE vet_scan_capabilities (
		id   TEXT PRIMARY KEY,
		data BLOB NOT NULL
	)`,
	// An extracted file replaces its manifests and their findings by
	// artifact key, so a scan of many files needs these indexes.
	`CREATE INDEX vet_scan_manifests_artifact ON vet_scan_manifests (artifact_key)`,
	`CREATE INDEX vet_scan_findings_manifest ON vet_scan_findings (manifest_id)`,
	// The open nodes of each graph: packages whose dependencies vet does not
	// know, such as a Go module with no source on the disk.
	`CREATE TABLE vet_scan_open_nodes (
		manifest_id TEXT NOT NULL,
		pkey        TEXT NOT NULL,
		PRIMARY KEY (manifest_id, pkey)
	)`,
	// The graphs of imports, as the module graph of a go.mod.
	`CREATE TABLE vet_scan_import_graphs (
		manifest_id TEXT PRIMARY KEY
	)`,
	// The roots of each graph that only test files import.
	`CREATE TABLE vet_scan_test_roots (
		manifest_id TEXT NOT NULL,
		pkey        TEXT NOT NULL,
		PRIMARY KEY (manifest_id, pkey)
	)`,
}

const (
	metaHeader  = "header"
	metaOptions = "options"
	metaTrailer = "trailer"
	metaFormat  = "format"
	metaHomes   = "homes"
)

// Artifact statuses in the scan file.
const (
	ArtifactPending   = "pending"
	ArtifactExtracted = "extracted"
	ArtifactFailed    = "failed"
)

// Scan is one scan file. It implements plugin.State and plugin.Report.
type Scan struct {
	id   string
	mgr  localdb.FileManager
	db   *sql.DB
	lock *scanLock

	mu      sync.Mutex
	header  *report.Header
	trailer *report.Trailer
}

func openScanFile(ctx context.Context, dir, id string) (*Scan, error) {
	mgr, err := openFile(dir, id+".db")
	if err != nil {
		return nil, err
	}
	st, err := mgr.Store(ctx, localdb.Descriptor{Name: "vet_scan", Migrations: scanMigrations})
	if err != nil {
		return nil, fmt.Errorf("open scan file %s: %w", id, err)
	}
	s := &Scan{id: id, mgr: mgr, db: st.DB()}
	if err := s.loadMeta(ctx); err != nil {
		return nil, errors.Join(err, mgr.Close())
	}
	return s, nil
}

// ID returns the scan id.
func (s *Scan) ID() string { return s.id }

// Path returns the path of the scan file.
func (s *Scan) Path() string { return s.mgr.Path() }

// Size returns the size of the scan file in bytes.
func (s *Scan) Size() (int64, error) { return s.mgr.Size() }

// Close flushes and closes the scan file.
// Close closes the scan file and releases the lock of a running scan.
func (s *Scan) Close() error {
	err := errors.Join(s.mgr.Close(), s.lock.release())
	s.lock = nil
	return err
}

func (s *Scan) setMeta(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO vet_scan_meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, b)
	if err != nil {
		return fmt.Errorf("write %s: %w", key, err)
	}
	return nil
}

// checkFormat refuses a scan file of another format.
func (s *Scan) checkFormat(ctx context.Context) error {
	var format int
	if _, err := s.getMeta(ctx, metaFormat, &format); err != nil {
		return err
	}
	if format == scanFormat {
		return nil
	}
	msg := fmt.Sprintf("scan %s was saved by another version of vet", s.id)
	return usefulerror.NewUsefulError().WithCode(CodeScanFormat).WithHumanError(msg).
		WithHelp("Run vet scan again. vet does not read the scan files of another version.").WithMsg(msg)
}

func (s *Scan) getMeta(ctx context.Context, key string, v any) (bool, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM vet_scan_meta WHERE key = ?`, key).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", key, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("decode %s: %w", key, err)
	}
	return true, nil
}

// EndpointHomes is the volume root of an endpoint audit and the home
// directories that it read.
type EndpointHomes struct {
	Root  string        `json:"root"`
	Homes []plugin.Home `json:"homes,omitempty"`
}

// SetEndpointHomes writes the homes of an endpoint audit.
func (s *Scan) SetEndpointHomes(ctx context.Context, h EndpointHomes) error {
	return s.setMeta(ctx, metaHomes, h)
}

// EndpointHomes returns the homes of an endpoint audit, or the zero value
// for another scan.
func (s *Scan) EndpointHomes(ctx context.Context) (EndpointHomes, error) {
	var h EndpointHomes
	_, err := s.getMeta(ctx, metaHomes, &h)
	return h, err
}

// SetHeader writes the report header.
func (s *Scan) SetHeader(ctx context.Context, h *report.Header) error {
	if err := s.setMeta(ctx, metaHeader, h); err != nil {
		return err
	}
	s.mu.Lock()
	s.header = h
	s.mu.Unlock()
	return nil
}

// SetOptions writes the scan options that the options hash covers.
func (s *Scan) SetOptions(ctx context.Context, opts any) error {
	return s.setMeta(ctx, metaOptions, opts)
}

// Options reads the scan options into v.
func (s *Scan) Options(ctx context.Context, v any) (bool, error) {
	return s.getMeta(ctx, metaOptions, v)
}

// SetTrailer writes the report trailer. A scan with a trailer is complete.
func (s *Scan) SetTrailer(ctx context.Context, t *report.Trailer) error {
	if err := s.setMeta(ctx, metaTrailer, t); err != nil {
		return err
	}
	s.mu.Lock()
	s.trailer = t
	s.mu.Unlock()
	return nil
}

// SetStage records the status of a pipeline stage.
func (s *Scan) SetStage(ctx context.Context, name, status string) error {
	now := time.Now().UnixMilli()
	_, err := s.db.ExecContext(ctx, `INSERT INTO vet_scan_stages (name, status, started_at) VALUES (?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET status = excluded.status,
		finished_at = CASE WHEN excluded.status IN ('done', 'failed') THEN ? ELSE finished_at END`,
		name, status, now, now)
	if err != nil {
		return fmt.Errorf("write stage %s: %w", name, err)
	}
	return nil
}

// Stage returns the status of a stage, or "".
func (s *Scan) Stage(ctx context.Context, name string) (string, error) {
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM vet_scan_stages WHERE name = ?`, name).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read stage %s: %w", name, err)
	}
	return status, nil
}

// ArtifactRecord is one input file or target of a scan.
type ArtifactRecord struct {
	Key    string
	Kind   string
	Path   string
	Size   int64
	MTime  time.Time
	Status string
	Error  string
}

// PutArtifact writes an artifact row.
func (s *Scan) PutArtifact(ctx context.Context, a ArtifactRecord) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vet_scan_artifacts (key, kind, path, size, mtime, status, error)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET kind = excluded.kind, path = excluded.path, size = excluded.size,
		mtime = excluded.mtime, status = excluded.status, error = excluded.error`,
		a.Key, a.Kind, a.Path, a.Size, unixMilli(a.MTime), a.Status, a.Error)
	if err != nil {
		return fmt.Errorf("write artifact %s: %w", a.Key, err)
	}
	return nil
}

// Artifact returns the artifact row of a key, or nil.
func (s *Scan) Artifact(ctx context.Context, key string) (*ArtifactRecord, error) {
	var a ArtifactRecord
	var mtime int64
	err := s.db.QueryRowContext(ctx, `SELECT key, kind, path, size, mtime, status, error FROM vet_scan_artifacts WHERE key = ?`, key).
		Scan(&a.Key, &a.Kind, &a.Path, &a.Size, &mtime, &a.Status, &a.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read artifact %s: %w", key, err)
	}
	a.MTime = fromMilli(mtime)
	return &a, nil
}

// manifestData is the JSON of a manifest row.
type manifestData struct {
	Manifest *model.Manifest `json:"manifest"`
}

// packageData is the JSON of a manifest package row: the package without
// its data fields, which the packages table holds once for each PURL.
type packageData struct {
	model.Package
}

// AddManifest writes a manifest with its packages and graph, and marks its
// artifact extracted, in one transaction. A stopped scan then never holds
// half a manifest.
func (s *Scan) AddManifest(ctx context.Context, artifactKey string, m *model.Manifest) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := addManifestTx(ctx, tx, artifactKey, m); err != nil {
			return err
		}
		if artifactKey == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE vet_scan_artifacts SET status = ? WHERE key = ?`, ArtifactExtracted, artifactKey)
		return err
	})
}

func addManifestTx(ctx context.Context, tx *sql.Tx, artifactKey string, m *model.Manifest) error {
	var seq int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM vet_scan_manifests`).Scan(&seq); err != nil {
		return err
	}
	md, err := json.Marshal(manifestData{Manifest: m})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO vet_scan_manifests (id, seq, artifact_key, path, ecosystem, kind, data)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET artifact_key = excluded.artifact_key, path = excluded.path,
		ecosystem = excluded.ecosystem, kind = excluded.kind, data = excluded.data`,
		m.ID, seq, artifactKey, m.Path, string(m.Ecosystem), string(m.Kind), md); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vet_scan_manifest_packages WHERE manifest_id = ?`, m.ID); err != nil {
		return err
	}
	st, err := prepare(ctx, tx,
		`INSERT INTO vet_scan_packages (pkey, ecosystem, raw_name, raw_version)
			VALUES (?, ?, ?, ?) ON CONFLICT (pkey) DO NOTHING`,
		`INSERT INTO vet_scan_manifest_packages (manifest_id, pkey, seq, change, data)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (manifest_id, pkey) DO UPDATE SET data = excluded.data, change = excluded.change`,
		`INSERT OR IGNORE INTO vet_scan_edges (manifest_id, parent, child) VALUES (?, ?, ?)`)
	if err != nil {
		return err
	}
	defer st.close()
	insertPackage, insertManifestPackage, insertEdge := st[0], st[1], st[2]
	for i, p := range m.Packages {
		pkey := string(p.ID.Key())
		if _, err := insertPackage.ExecContext(ctx, pkey, string(p.ID.Ecosystem()), p.ID.RawName(), p.ID.RawVersion()); err != nil {
			return err
		}
		bare := *p
		bare.Enrichment, bare.PreviousInsight = model.Enrichment{}, nil
		pd, err := json.Marshal(packageData{Package: bare})
		if err != nil {
			return err
		}
		if _, err := insertManifestPackage.ExecContext(ctx, m.ID, pkey, i, string(p.Change), pd); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vet_scan_edges WHERE manifest_id = ?`, m.ID); err != nil {
		return err
	}
	for _, table := range []string{"vet_scan_roots", "vet_scan_test_roots", "vet_scan_open_nodes", "vet_scan_import_graphs"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE manifest_id = ?`, m.ID); err != nil {
			return err
		}
	}
	if m.Graph != nil {
		for _, r := range m.Graph.Roots() {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vet_scan_roots (manifest_id, pkey) VALUES (?, ?)`,
				m.ID, string(r.Key())); err != nil {
				return err
			}
		}
		if m.Graph.Imports() {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vet_scan_import_graphs (manifest_id) VALUES (?)`, m.ID); err != nil {
				return err
			}
		}
		for _, r := range m.Graph.TestRoots() {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vet_scan_test_roots (manifest_id, pkey) VALUES (?, ?)`,
				m.ID, string(r.Key())); err != nil {
				return err
			}
		}
		for _, o := range m.Graph.Open() {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vet_scan_open_nodes (manifest_id, pkey) VALUES (?, ?)`,
				m.ID, string(o.Key())); err != nil {
				return err
			}
		}
		var edgeErr error
		m.Graph.Edges(func(parent, child model.PackageVersion) {
			if edgeErr != nil {
				return
			}
			_, edgeErr = insertEdge.ExecContext(ctx, m.ID, string(parent.Key()), string(child.Key()))
		})
		if edgeErr != nil {
			return edgeErr
		}
	}
	return nil
}

// stmts are the prepared statements of one transaction. SQLite parses a
// statement on each call, so a loop prepares it once.
type stmts []*sql.Stmt

func prepare(ctx context.Context, tx *sql.Tx, queries ...string) (stmts, error) {
	var st stmts
	for _, q := range queries {
		s, err := tx.PrepareContext(ctx, q)
		if err != nil {
			st.close()
			return nil, err
		}
		st = append(st, s)
	}
	return st, nil
}

func (st stmts) close() {
	for _, s := range st {
		if err := s.Close(); err != nil {
			log.Warnf("state: close a statement: %v", err)
		}
	}
}

// Enrichment statuses.
const (
	EnrichmentOK       = "ok"
	EnrichmentNotFound = "not_found"
	EnrichmentFailed   = "failed"
)

// ArtifactStale marks an artifact of a continued scan that the current run
// has not seen yet.
const ArtifactStale = "stale"

// CommitArtifact writes the manifests of one artifact and marks it
// extracted, in one transaction. It first deletes the manifests that an
// earlier run read from the artifact.
func (s *Scan) CommitArtifact(ctx context.Context, a ArtifactRecord, ms []*model.Manifest) error {
	a.Status = ArtifactExtracted
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := deleteManifestsTx(ctx, tx, `artifact_key = ?`, a.Key); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vet_scan_artifacts (key, kind, path, size, mtime, status, error)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET kind = excluded.kind, path = excluded.path, size = excluded.size,
			mtime = excluded.mtime, status = excluded.status, error = excluded.error`,
			a.Key, a.Kind, a.Path, a.Size, unixMilli(a.MTime), a.Status, a.Error); err != nil {
			return fmt.Errorf("write artifact %s: %w", a.Key, err)
		}
		for _, m := range ms {
			if err := addManifestTx(ctx, tx, a.Key, m); err != nil {
				return err
			}
		}
		return nil
	})
}

// deleteManifestsTx deletes the manifests that match a condition, with
// their packages, graphs and findings.
func deleteManifestsTx(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	sub := `SELECT id FROM vet_scan_manifests WHERE ` + where
	for _, table := range []string{"vet_scan_manifest_packages", "vet_scan_edges", "vet_scan_roots", "vet_scan_test_roots", "vet_scan_open_nodes", "vet_scan_import_graphs", "vet_scan_findings"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE manifest_id IN (`+sub+`)`, args...); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM vet_scan_manifests WHERE `+where, args...)
	return err
}

// MarkArtifactsStale marks each extracted artifact stale. A continued scan
// calls it before it walks the target again.
func (s *Scan) MarkArtifactsStale(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vet_scan_artifacts SET status = ? WHERE status = ?`, ArtifactStale, ArtifactExtracted)
	return err
}

// ReviveArtifact marks a stale artifact extracted again, when the file has
// not changed.
func (s *Scan) ReviveArtifact(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vet_scan_artifacts SET status = ? WHERE key = ?`, ArtifactExtracted, key)
	return err
}

// DropStaleArtifacts deletes the artifacts that the run did not see, with
// their manifests. It returns how many it deleted.
func (s *Scan) DropStaleArtifacts(ctx context.Context) (int64, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := deleteManifestsTx(ctx, tx, `artifact_key IN (SELECT key FROM vet_scan_artifacts WHERE status = ?)`, ArtifactStale); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM vet_scan_artifacts WHERE status = ?`, ArtifactStale)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// ClearFindings deletes every finding and marks each manifest not
// evaluated. A run evaluates the controls again, because the policy can
// change between runs.
func (s *Scan) ClearFindings(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vet_scan_findings`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE vet_scan_manifests SET evaluated = 0`)
		return err
	})
}

// Counts returns the number of distinct packages and of findings.
func (s *Scan) Counts(ctx context.Context) (packages, findings int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(DISTINCT pkey) FROM vet_scan_manifest_packages),
		(SELECT COUNT(*) FROM vet_scan_findings)`).Scan(&packages, &findings)
	return packages, findings, err
}

// EnrichmentResult is the data that one enricher set on one package.
type EnrichmentResult struct {
	Package  *model.Package
	Enricher string
	// Status is EnrichmentOK, EnrichmentNotFound or EnrichmentFailed.
	Status string
}

// SaveEnrichments writes the data fields of a batch and marks each package
// enriched by the enricher, in one transaction.
func (s *Scan) SaveEnrichments(ctx context.Context, results []EnrichmentResult) error {
	if len(results) == 0 {
		return nil
	}
	now := time.Now().UnixMilli()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, r := range results {
			pkey := string(r.Package.ID.Key())
			if err := mergeEnrichment(ctx, tx, pkey, r.Package.Enrichment); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO vet_scan_enrichments (pkey, enricher, status, fetched_at)
				VALUES (?, ?, ?, ?) ON CONFLICT (pkey, enricher) DO UPDATE SET status = excluded.status,
				fetched_at = excluded.fetched_at`, pkey, r.Enricher, r.Status, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddFindings writes the findings of one manifest and marks the manifest
// evaluated, in one transaction.
func (s *Scan) AddFindings(ctx context.Context, manifestID string, findings []finding.Finding) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for i := range findings {
			if err := insertFinding(ctx, tx, manifestID, &findings[i]); err != nil {
				return err
			}
		}
		if manifestID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE vet_scan_manifests SET evaluated = 1 WHERE id = ?`, manifestID); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteFindings deletes the findings of a control.
func (s *Scan) DeleteFindings(ctx context.Context, controlID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vet_scan_findings WHERE control_id = ?`, controlID); err != nil {
		return fmt.Errorf("scan file: delete findings: %w", err)
	}
	return nil
}

// ReplaceFinding writes a finding again, for example after a policy
// suppression. It adds a finding that the scan does not have.
func (s *Scan) ReplaceFinding(ctx context.Context, manifestID string, f *finding.Finding) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return insertFinding(ctx, tx, manifestID, f) })
}

func insertFinding(ctx context.Context, tx *sql.Tx, manifestID string, f *finding.Finding) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO vet_scan_findings (id, control_id, manifest_id, attack, severity_rank, suppressed, data)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET attack = excluded.attack, severity_rank = excluded.severity_rank,
		suppressed = excluded.suppressed, data = excluded.data`,
		f.ID, f.ControlID, manifestID, boolInt(f.Attack != nil), f.Severity.Rank(), boolInt(f.Suppressed()), b)
	return err
}

// ReplaceInventory writes the inventory of the scan in one transaction. It
// deletes the items of an earlier run, so a continued scan holds the
// inventory of its last run only.
func (s *Scan) ReplaceInventory(ctx context.Context, items []report.InventoryItem) error {
	return replaceRows(ctx, s, `DELETE FROM vet_scan_inventory`, `INSERT INTO vet_scan_inventory (data) VALUES (?)`,
		items, func(*report.InventoryItem) []any { return nil })
}

// ReplaceCapabilities writes the capabilities of the scan in one
// transaction, in place of those of an earlier run.
func (s *Scan) ReplaceCapabilities(ctx context.Context, caps []report.Capability) error {
	return replaceRows(ctx, s, `DELETE FROM vet_scan_capabilities`, `INSERT INTO vet_scan_capabilities (id, data) VALUES (?, ?)`,
		caps, func(c *report.Capability) []any { return []any{c.ID} })
}

// replaceRows deletes the rows of a table and inserts one row for each
// item: the key columns that keys returns, then the item as JSON.
func replaceRows[T any](ctx context.Context, s *Scan, del, insert string, items []T, keys func(*T) []any) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, del); err != nil {
			return err
		}
		st, err := prepare(ctx, tx, insert)
		if err != nil {
			return err
		}
		defer st.close()
		for i := range items {
			b, err := json.Marshal(&items[i])
			if err != nil {
				return err
			}
			if _, err := st[0].ExecContext(ctx, append(keys(&items[i]), b)...); err != nil {
				return fmt.Errorf("write row: %w", err)
			}
		}
		return nil
	})
}

// AddDiagnostic writes a diagnostic that no later run replaces.
func (s *Scan) AddDiagnostic(ctx context.Context, d *report.Diagnostic) error {
	return s.AddStageDiagnostic(ctx, "", d)
}

// AddStageDiagnostic writes a diagnostic of a stage. ClearDiagnostics of the
// stage deletes it.
func (s *Scan) AddStageDiagnostic(ctx context.Context, stage string, d *report.Diagnostic) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO vet_scan_diagnostics (stage, code, component, data) VALUES (?, ?, ?, ?)`,
		stage, d.Code, d.Component, b); err != nil {
		return fmt.Errorf("write diagnostic: %w", err)
	}
	return nil
}

// ClearDiagnostics deletes the diagnostics of a stage. A continued scan that
// does the work of the stage again writes them again, so the old rows would
// repeat them, or keep a problem that the scan no longer has.
func (s *Scan) ClearDiagnostics(ctx context.Context, stage string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vet_scan_diagnostics WHERE stage = ?`, stage)
	return err
}

func (s *Scan) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("scan file: begin: %w", err)
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return errors.Join(fmt.Errorf("scan file: %w", err), rbErr)
		}
		return fmt.Errorf("scan file: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("scan file: commit: %w", err)
	}
	return nil
}

// mergeEnrichment sets the fields of e on the stored enrichment data of a
// package and keeps the other fields.
func mergeEnrichment(ctx context.Context, tx *sql.Tx, pkey string, e model.Enrichment) error {
	if e.Empty() {
		return nil
	}
	var stored []byte
	err := tx.QueryRowContext(ctx, `SELECT enrichment FROM vet_scan_packages WHERE pkey = ?`, pkey).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	cur, err := decodeEnrichment(stored)
	if err != nil {
		return err
	}
	data, err := json.Marshal(cur.Merge(e))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE vet_scan_packages SET enrichment = ? WHERE pkey = ?`, data, pkey)
	return err
}
