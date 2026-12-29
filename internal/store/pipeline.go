package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// EvidenceQuery selects stored evidence for an idempotency check. Zero
// LedgerSeq and nil Payload match any value.
type EvidenceQuery struct {
	EntityID  int64
	Detector  string
	LedgerSeq int64
	Payload   json.RawMessage // compared as JSON (jsonb equality)
}

// HasEvidence reports whether a matching evidence row exists. The pipeline
// uses it so that replaying a ledger, or seeing the same asset again, does
// not append duplicate rows.
func (s *Postgres) HasEvidence(ctx context.Context, q EvidenceQuery) (bool, error) {
	if q.EntityID <= 0 || q.Detector == "" {
		return false, errors.New("store: evidence query needs entity and detector")
	}
	var ledger *int64
	if q.LedgerSeq > 0 {
		ledger = &q.LedgerSeq
	}
	var payload []byte
	if q.Payload != nil {
		payload = q.Payload
	}
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM evidence
		WHERE entity_id = $1 AND detector = $2
		AND ($3::bigint IS NULL OR ledger_seq = $3)
		AND ($4::jsonb IS NULL OR payload = $4::jsonb))`,
		q.EntityID, q.Detector, ledger, payload).Scan(&ok)
	return ok, err
}

// EnsureEntity lazily creates the entity row for the normalized key. Concurrent
// callers for the same key all observe the same ID: the INSERT conflicts
// without an error and the existing row is selected.
func (s *Postgres) EnsureEntity(ctx context.Context, network entity.Network, typ entity.Type, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if network != entity.Public && network != entity.Testnet {
		return 0, &entity.Error{Code: entity.ErrUnknownNetwork}
	}
	norm, err := entity.NormalizeKey(typ, key)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.pool.QueryRow(ctx, `
		INSERT INTO entity (network, type, key) VALUES ($1, $2, $3)
		ON CONFLICT (network, type, key) DO NOTHING
		RETURNING id`, string(network), string(typ), norm).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT id FROM entity WHERE network = $1 AND type = $2 AND key = $3`,
		string(network), string(typ), norm).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

// RecentEvidence reports whether detector recorded anything about the entity
// after since that no human confirmation has followed.
func (s *Postgres) RecentEvidence(ctx context.Context, entityID int64, detector string, since time.Time) (bool, error) {
	if entityID <= 0 || detector == "" || since.IsZero() {
		return false, errors.New("store: recent evidence needs entity, detector and time")
	}
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM evidence e
		WHERE e.entity_id = $1 AND e.detector = $2 AND e.observed_at > $3
		AND NOT EXISTS (SELECT 1 FROM evidence h
			WHERE h.entity_id = $1 AND h.confirmed_level IS NOT NULL AND h.observed_at >= e.observed_at))`,
		entityID, detector, dbTime(since)).Scan(&ok)
	return ok, err
}

// Asset is an asset entity: its row ID and its key (CODE:ISSUER).
type Asset struct {
	EntityID int64
	Key      string
}

// AssetsOfIssuers returns up to limit asset entities on network issued by one of
// issuers. Only assets that already have an entity row (lazy creation) are
// returned. Every issuer's first asset comes before anyone's second, so an
// issuer with very many assets cannot crowd out the others.
//
// It is one query for all issuers of a ledger because it reads every asset
// entity of the network: there is no index on the issuer.
func (s *Postgres) AssetsOfIssuers(ctx context.Context, network entity.Network, issuers []string, limit int) ([]Asset, error) {
	if err := checkNetwork(network); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, errors.New("store: assets of issuers needs a limit")
	}
	for _, i := range issuers {
		if _, err := entity.NormalizeKey(entity.Account, i); err != nil {
			return nil, err
		}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, key FROM (
			SELECT e.id, e.key, row_number() OVER (PARTITION BY i.issuer ORDER BY e.key) AS n
			FROM entity e JOIN (SELECT DISTINCT unnest($2::text[]) AS issuer) i ON right(e.key, 57) = ':' || i.issuer
			WHERE e.network = $1 AND e.type = 'asset'
		) a ORDER BY n, key LIMIT $3`, string(network), issuers, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Asset])
}

// SnapshotRecord is one row of the snapshot table.
type SnapshotRecord struct {
	Network        entity.Network
	Version        uint64
	GeneratedAt    time.Time
	RulesetVersion string
	EntryCount     int
	ObjectKey      string
	SigningKeyID   string
	Signature      []byte
}

// NextSnapshotVersion returns one more than the highest recorded version for
// network (1 for the first). Call it under the network's WriterLock.
func (s *Postgres) NextSnapshotVersion(ctx context.Context, network entity.Network) (uint64, error) {
	if err := checkNetwork(network); err != nil {
		return 0, err
	}
	var v int64
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM snapshot WHERE network = $1`,
		string(network)).Scan(&v); err != nil {
		return 0, err
	}
	if v < 0 || v == math.MaxInt64 {
		return 0, errors.New("store: snapshot version out of range")
	}
	return uint64(v) + 1, nil
}

// RecordSnapshot inserts the row for a published snapshot. A version that is
// already recorded is an error, never an overwrite.
func (s *Postgres) RecordSnapshot(ctx context.Context, r SnapshotRecord) error {
	if err := checkNetwork(r.Network); err != nil {
		return err
	}
	if r.Version < 1 || r.Version > math.MaxInt64 || r.GeneratedAt.IsZero() || r.EntryCount < 0 ||
		r.ObjectKey == "" || r.SigningKeyID == "" || len(r.Signature) == 0 {
		return errors.New("store: incomplete snapshot record")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO snapshot (network, version, generated_at, ruleset_version,
		entry_count, object_key, signing_key_id, signature) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		string(r.Network), int64(r.Version), dbTime(r.GeneratedAt), r.RulesetVersion, r.EntryCount,
		r.ObjectKey, r.SigningKeyID, r.Signature)
	return err
}
