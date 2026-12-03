package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/jackc/pgx/v5"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
)

// SEP-41 allowance projection (BUILD_PLAN #9, table allowance). Ingestion
// writes one row per (network, owner, token, spender) from approve events;
// GET /v1/allowances/{account} reads them. Amounts are exact i128 base units
// held as NUMERIC, never floating point.

// Allowance is one approve event to project. Amount is the exact i128 value
// as a decimal string; 0 is a revocation and keeps its row.
type Allowance struct {
	Owner            string // G... account; a muxed M... address is an error
	Token            string // C... contract
	Spender          string // G... account
	Amount           string
	ExpirationLedger uint32
}

// AllowanceEntry is one live allowance row for the read endpoint.
type AllowanceEntry struct {
	Token            string
	Spender          string
	Amount           string // exact decimal string
	ExpirationLedger uint32
	LastEventLedger  uint32
}

// AllowancePage is the read endpoint's view of one account: the projection's
// coverage, the latest ingested ledger, and the live (non-zero) allowances.
// HasLatest/HasCoverage are false when ingestion has never populated them;
// Entries is never nil.
type AllowancePage struct {
	LatestLedger uint32
	HasLatest    bool
	CoveredFrom  uint32
	CoveredTo    uint32
	HasCoverage  bool
	Entries      []AllowanceEntry
}

// ProjectAllowances applies one ledger's approve events. It is idempotent by
// (network, ledger): the coverage advances by exactly one ledger, replays of
// old ledgers are accepted without moving coverage back, and a gap is an error
// so ingestion halts instead of quietly missing events. The wall clock is
// never read; the caller passes the ledger sequence.
func (s *Postgres) ProjectAllowances(ctx context.Context, network entity.Network, seq uint32, rows []Allowance) error {
	if err := checkNetwork(network); err != nil {
		return err
	}
	if seq == 0 {
		return fmt.Errorf("%w: allowance projection at ledger 0", ingest.ErrInconsistent)
	}
	clean := make([]Allowance, len(rows))
	for i, a := range rows {
		owner, err := entity.NormalizeKey(entity.Account, a.Owner)
		if err != nil {
			return fmt.Errorf("store: allowance owner: %w", err)
		}
		spender, err := entity.NormalizeKey(entity.Account, a.Spender)
		if err != nil {
			return fmt.Errorf("store: allowance spender: %w", err)
		}
		token, err := entity.NormalizeKey(entity.Contract, a.Token)
		if err != nil {
			return fmt.Errorf("store: allowance token: %w", err)
		}
		// The DB check rejects a negative or fractional amount too; this keeps
		// the error specific to the offending event.
		amt, ok := new(big.Int).SetString(a.Amount, 10)
		if !ok || amt.Sign() < 0 {
			return fmt.Errorf("store: allowance amount %q is not a non-negative integer", a.Amount)
		}
		clean[i] = Allowance{Owner: owner, Token: token, Spender: spender,
			Amount: a.Amount, ExpirationLedger: a.ExpirationLedger}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit

	var from, to int64
	err = tx.QueryRow(ctx, `
		SELECT covered_from_ledger, covered_to_ledger FROM allowance_coverage
		WHERE network = $1 FOR UPDATE`, string(network)).Scan(&from, &to)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// First ledger this projection sees. Rows without coverage would mean
		// the coverage row was deleted; refuse instead of guessing a span.
		var orphaned bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM allowance WHERE network = $1)`, string(network)).Scan(&orphaned); err != nil {
			return err
		}
		if orphaned {
			return fmt.Errorf("%w: allowance rows without coverage for %s", ingest.ErrInconsistent, network)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO allowance_coverage (network, covered_from_ledger, covered_to_ledger)
			VALUES ($1, $2, $2)`, string(network), int64(seq)); err != nil {
			return err
		}
	case err != nil:
		return err
	case int64(seq) == to+1:
		if _, err := tx.Exec(ctx, `
			UPDATE allowance_coverage SET covered_to_ledger = $2, updated_at = now()
			WHERE network = $1`, string(network), int64(seq)); err != nil {
			return err
		}
	case int64(seq) > to+1:
		return fmt.Errorf("%w: allowance coverage ends at %d, got ledger %d", ingest.ErrGap, to, seq)
	}
	// seq <= to is a replay of an already covered ledger: coverage stays put
	// and the upsert's last_event_ledger guard keeps newer rows intact.

	// Approvals for one tuple can repeat within a ledger; the last event wins.
	// Deduplicating also keeps the upsert from touching a row twice.
	type tuple struct{ owner, token, spender string }
	order := make([]tuple, 0, len(clean))
	last := make(map[tuple]Allowance, len(clean))
	for _, a := range clean {
		k := tuple{a.Owner, a.Token, a.Spender}
		if _, seen := last[k]; !seen {
			order = append(order, k)
		}
		last[k] = a
	}
	for _, k := range order {
		a := last[k]
		if _, err := tx.Exec(ctx, `
			INSERT INTO allowance (network, owner, token, spender, amount, expiration_ledger, last_event_ledger)
			VALUES ($1, $2, $3, $4, $5::numeric, $6, $7)
			ON CONFLICT (network, owner, token, spender) DO UPDATE
			SET amount = EXCLUDED.amount,
			    expiration_ledger = EXCLUDED.expiration_ledger,
			    last_event_ledger = EXCLUDED.last_event_ledger,
			    updated_at = now()
			WHERE allowance.last_event_ledger <= EXCLUDED.last_event_ledger`,
			string(network), a.Owner, a.Token, a.Spender, a.Amount,
			int64(a.ExpirationLedger), int64(seq)); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Allowances returns one account's live allowances, sorted by (token,
// spender). Zero-amount rows (revocations) are excluded here. An account with
// no rows and no coverage is an empty page, not an error: absence of data is
// never reported as safety.
func (s *Postgres) Allowances(ctx context.Context, network entity.Network, owner string) (AllowancePage, error) {
	if err := checkNetwork(network); err != nil {
		return AllowancePage{}, err
	}
	norm, err := entity.NormalizeKey(entity.Account, owner)
	if err != nil {
		return AllowancePage{}, err
	}
	// One read-only snapshot so the three reads describe the same DB state.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return AllowancePage{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit

	page := AllowancePage{Entries: []AllowanceEntry{}}
	var last int64
	err = tx.QueryRow(ctx, `SELECT last_ledger FROM ingest_checkpoint WHERE network = $1`, string(network)).Scan(&last)
	if err == nil {
		if last <= 0 || last > math.MaxUint32 {
			return AllowancePage{}, fmt.Errorf("store: ingest checkpoint %d out of range", last)
		}
		page.LatestLedger, page.HasLatest = uint32(last), true
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return AllowancePage{}, err
	}

	var from, to int64
	err = tx.QueryRow(ctx, `
		SELECT covered_from_ledger, covered_to_ledger FROM allowance_coverage
		WHERE network = $1`, string(network)).Scan(&from, &to)
	if err == nil {
		if from <= 0 || to < from || to > math.MaxUint32 {
			return AllowancePage{}, fmt.Errorf("store: allowance coverage %d..%d out of range", from, to)
		}
		page.CoveredFrom, page.CoveredTo, page.HasCoverage = uint32(from), uint32(to), true
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return AllowancePage{}, err
	}

	rows, err := tx.Query(ctx, `
		SELECT token, spender, trim_scale(amount)::text, expiration_ledger, last_event_ledger
		FROM allowance
		WHERE network = $1 AND owner = $2 AND amount > 0
		ORDER BY token, spender`, string(network), norm)
	if err != nil {
		return AllowancePage{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var e AllowanceEntry
		var exp, lastEvent int64
		if err := rows.Scan(&e.Token, &e.Spender, &e.Amount, &exp, &lastEvent); err != nil {
			return AllowancePage{}, err
		}
		if exp < 0 || exp > math.MaxUint32 || lastEvent <= 0 || lastEvent > math.MaxUint32 {
			return AllowancePage{}, fmt.Errorf("store: allowance ledger values out of range")
		}
		e.ExpirationLedger, e.LastEventLedger = uint32(exp), uint32(lastEvent)
		page.Entries = append(page.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return AllowancePage{}, err
	}
	return page, tx.Commit(ctx)
}
