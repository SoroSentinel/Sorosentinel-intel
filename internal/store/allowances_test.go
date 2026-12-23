package store

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

// The allowance projection is idempotent per ledger, refuses gaps, keeps
// revocations in the table, and the read path never turns "no coverage" into
// "no allowances exist" (BUILD_PLAN #9).

func TestAllowancesFreshDatabaseHasNoCoverage(t *testing.T) {
	s, _ := migrated(t)
	ctx := context.Background()
	page, err := s.Allowances(ctx, entity.Public, xdrtest.Address(1))
	if err != nil {
		t.Fatal(err)
	}
	if page.HasLatest || page.HasCoverage {
		t.Fatalf("fresh page = %+v; nothing has been ingested", page)
	}
	if page.Entries == nil || len(page.Entries) != 0 {
		t.Fatalf("entries = %#v; must be empty, never nil", page.Entries)
	}
}

func TestAllowancesProjectionKeepsHistoryAndCoverage(t *testing.T) {
	s, _ := migrated(t)
	ctx := context.Background()
	owner, spenderA, spenderB := xdrtest.Address(1), xdrtest.Address(2), xdrtest.Address(3)
	tokenA, tokenB := xdrtest.Contract(4), xdrtest.Contract(5)

	rows := []Allowance{
		{Owner: owner, Token: tokenB, Spender: spenderA, Amount: "18446744073709551616", ExpirationLedger: 900},
		{Owner: owner, Token: tokenA, Spender: spenderB, Amount: "0", ExpirationLedger: 0},
		{Owner: owner, Token: tokenA, Spender: spenderA, Amount: "7", ExpirationLedger: 0},
	}
	if err := s.ProjectAllowances(ctx, entity.Public, 100, rows); err != nil {
		t.Fatal(err)
	}

	page, err := s.Allowances(ctx, entity.Public, owner)
	if err != nil {
		t.Fatal(err)
	}
	if page.CoveredFrom != 100 || page.CoveredTo != 100 || !page.HasCoverage {
		t.Fatalf("coverage = %+v; want 100..100", page)
	}
	if got := []string{page.Entries[0].Token, page.Entries[1].Token}; !slices.Equal(got, []string{tokenA, tokenB}) {
		t.Fatalf("order = %v; want (token, spender)", got)
	}
	if page.Entries[0].Amount != "7" || page.Entries[0].ExpirationLedger != 0 {
		t.Errorf("row = %+v", page.Entries[0])
	}
	// Full i128 precision survives NUMERIC, and the zero row is a revocation:
	// stored, but never listed as an allowance.
	if page.Entries[1].Amount != "18446744073709551616" {
		t.Errorf("amount = %q; precision lost", page.Entries[1].Amount)
	}
	if len(page.Entries) != 2 {
		t.Fatalf("entries = %+v; the zero-amount row must not be listed", page.Entries)
	}

	// A replay of a covered ledger changes nothing and keeps coverage put.
	if err := s.ProjectAllowances(ctx, entity.Public, 100, rows); err != nil {
		t.Fatalf("replay: %v", err)
	}
	// The next ledger revokes tokenA/spenderA and advances coverage.
	if err := s.ProjectAllowances(ctx, entity.Public, 101, []Allowance{
		{Owner: owner, Token: tokenA, Spender: spenderA, Amount: "0", ExpirationLedger: 0},
	}); err != nil {
		t.Fatal(err)
	}
	// An older ledger is accepted but cannot move coverage back.
	if err := s.ProjectAllowances(ctx, entity.Public, 99, nil); err != nil {
		t.Fatalf("old ledger: %v", err)
	}
	page, err = s.Allowances(ctx, entity.Public, owner)
	if err != nil {
		t.Fatal(err)
	}
	if page.CoveredTo != 101 {
		t.Errorf("coverage = %d; want 101", page.CoveredTo)
	}
	if len(page.Entries) != 1 || page.Entries[0].Token != tokenB {
		t.Errorf("entries = %+v; only the tokenB allowance remains", page.Entries)
	}
}

func TestAllowancesProjectionGapAndBadInput(t *testing.T) {
	s, _ := migrated(t)
	ctx := context.Background()
	owner, spender, token := xdrtest.Address(1), xdrtest.Address(2), xdrtest.Contract(3)
	if err := s.ProjectAllowances(ctx, entity.Public, 100, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ProjectAllowances(ctx, entity.Public, 102, nil); !errors.Is(err, ingest.ErrGap) {
		t.Fatalf("gap: err = %v, want ErrGap", err)
	}
	if err := s.ProjectAllowances(ctx, entity.Public, 0, nil); !errors.Is(err, ingest.ErrInconsistent) {
		t.Fatalf("ledger 0: err = %v", err)
	}
	for name, row := range map[string]Allowance{
		"negative amount":   {Owner: owner, Token: token, Spender: spender, Amount: "-1"},
		"fractional amount": {Owner: owner, Token: token, Spender: spender, Amount: "1.5"},
		"muxed owner":       {Owner: "M" + owner[1:], Token: token, Spender: spender, Amount: "1"},
	} {
		if err := s.ProjectAllowances(ctx, entity.Public, 101, []Allowance{row}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// SEP-41 clears an allowance two ways: an approve with amount 0, or a
// live_until_ledger that has passed. The projection keeps the revoking row so
// that coverage and history survive, and the read path must never list it as an
// allowance; the expiry stays on the row so the endpoint can judge it against
// the covered ledger. Amounts stay exact decimal strings throughout.
func TestAllowanceProjectionRevokeAndExpiry(t *testing.T) {
	s, pool := migrated(t)
	ctx := context.Background()
	owner, spender, token := xdrtest.Address(1), xdrtest.Address(2), xdrtest.Contract(3)
	const maxI128 = "170141183460469231731687303715884105727"
	approve := func(amount string, expiration uint32) Allowance {
		return Allowance{Owner: owner, Token: token, Spender: spender, Amount: amount, ExpirationLedger: expiration}
	}
	project := func(seq uint32, rows ...Allowance) {
		t.Helper()
		if err := s.ProjectAllowances(ctx, entity.Public, seq, rows); err != nil {
			t.Fatalf("ledger %d: %v", seq, err)
		}
	}
	listed := func() []AllowanceEntry {
		t.Helper()
		page, err := s.Allowances(ctx, entity.Public, owner)
		if err != nil {
			t.Fatal(err)
		}
		return page.Entries
	}
	row := func() (amount string, expiration, lastEvent int64) {
		t.Helper()
		err := pool.QueryRow(ctx, `SELECT amount::text, expiration_ledger, last_event_ledger FROM allowance
			WHERE network = 'public' AND owner = $1 AND token = $2 AND spender = $3`, owner, token, spender).
			Scan(&amount, &expiration, &lastEvent)
		if err != nil {
			t.Fatal(err)
		}
		return
	}

	// An allowance at the largest i128 keeps every digit.
	project(100, approve(maxI128, 500))
	if got := listed(); len(got) != 1 || got[0].Amount != maxI128 || got[0].ExpirationLedger != 500 || got[0].LastEventLedger != 100 {
		t.Fatalf("live allowance = %+v", got)
	}

	// Approve 0 revokes it, even when the event still names an expiration.
	project(101, approve("0", 500))
	if got := listed(); len(got) != 0 {
		t.Fatalf("revoked allowance still listed: %+v", got)
	}
	if amount, expiration, last := row(); amount != "0" || expiration != 500 || last != 101 {
		t.Errorf("revoking row = %s/%d/%d; want the zero row kept at ledger 101", amount, expiration, last)
	}

	// A late replay of the original approve must not bring it back.
	project(100, approve(maxI128, 500))
	if got := listed(); len(got) != 0 {
		t.Fatalf("replayed old approve resurrected the allowance: %+v", got)
	}

	// Within one ledger the last event decides, in either order.
	project(102, approve("7", 600), approve("0", 0))
	if got := listed(); len(got) != 0 {
		t.Fatalf("approve then revoke in one ledger: %+v", got)
	}
	project(103, approve("0", 0), approve("9", 700))
	if got := listed(); len(got) != 1 || got[0].Amount != "9" || got[0].ExpirationLedger != 700 {
		t.Fatalf("revoke then approve in one ledger: %+v", got)
	}

	// Expiry: the projection stores the live_until_ledger exactly (0 = none,
	// the largest u32 included) and keeps the row after the ledger passes it.
	// The caller compares it with CoveredTo, so both must move together.
	for i, exp := range []uint32{0, 105, 1<<32 - 1} {
		project(104+uint32(i), approve("5", exp))
		if got := listed(); len(got) != 1 || got[0].Amount != "5" || got[0].ExpirationLedger != exp {
			t.Fatalf("expiration %d: %+v", exp, got)
		}
	}
	project(107, approve("5", 105))
	project(108)
	page, err := s.Allowances(ctx, entity.Public, owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ExpirationLedger != 105 || page.CoveredTo != 108 || !page.HasCoverage {
		t.Fatalf("expired row = %+v, covered to %d: the row must keep its expiry and the coverage must pass it", page.Entries, page.CoveredTo)
	}

	// No floating point or exponent forms: the projection refuses them and
	// leaves the last good row and the coverage alone.
	for _, bad := range []string{"1e3", "1.0", "0.5", "NaN", "Infinity", "", "0x10", "1_000"} {
		if err := s.ProjectAllowances(ctx, entity.Public, 109, []Allowance{approve(bad, 0)}); err == nil {
			t.Errorf("amount %q accepted", bad)
		}
	}
	if got := listed(); len(got) != 1 || got[0].Amount != "5" || got[0].LastEventLedger != 107 {
		t.Errorf("rejected amounts changed the projection: %+v", got)
	}
	if page, _ := s.Allowances(ctx, entity.Public, owner); page.CoveredTo != 108 {
		t.Errorf("coverage = %d after rejected input, want 108", page.CoveredTo)
	}
}

// i128::MAX has 39 digits and the column is unbounded NUMERIC, so the value must
// come back digit for digit.
func TestAllowanceInt128MaxIsStoredExactly(t *testing.T) {
	s, _ := migrated(t)
	ctx := context.Background()
	const max = "170141183460469231731687303715884105727"
	owner, spender, token := xdrtest.Address(1), xdrtest.Address(2), xdrtest.Contract(3)
	if err := s.ProjectAllowances(ctx, entity.Public, 100, []Allowance{
		{Owner: owner, Token: token, Spender: spender, Amount: max, ExpirationLedger: 900},
	}); err != nil {
		t.Fatal(err)
	}
	page, err := s.Allowances(ctx, entity.Public, owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Amount != max {
		t.Fatalf("entries = %+v; want one with amount %s", page.Entries, max)
	}
}
