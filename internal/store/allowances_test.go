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
