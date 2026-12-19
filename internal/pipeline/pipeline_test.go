package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/assetlookalike"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/homedomain"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

var (
	refIssuer  = xdrtest.Address(1) // the reference set's known USDC issuer
	lookIssuer = xdrtest.Address(2) // issues a look-alike USDC
	otherIssu  = xdrtest.Address(4)
	t0         = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	tomlURL    = "https://example.org/.well-known/stellar.toml"
)

type harness struct {
	p    *Pipeline
	st   *memStore
	dom  *fakeDomains
	fet  *fakeFetcher
	clk  *clock
	wait []time.Duration
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ref, err := assetlookalike.NewReference(map[string][]string{"USDC": {refIssuer}, "XLM": {}})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		st:  newMemStore(),
		dom: &fakeDomains{domains: map[string]string{lookIssuer: "", otherIssu: ""}},
		fet: &fakeFetcher{bodies: map[string]string{}},
		clk: &clock{t: t0},
	}
	h.p, err = New(context.Background(), Config{
		Network: entity.Testnet, Reference: ref, Ruleset: verdict.V1, Now: h.clk.Now, FetchInterval: time.Second,
	}, h.st, h.dom, h.fet)
	if err != nil {
		t.Fatal(err)
	}
	h.p.wait = func(_ context.Context, d time.Duration) error {
		h.wait = append(h.wait, d)
		h.clk.t = h.clk.t.Add(d)
		return nil
	}
	return h
}

func facts(seq uint32, assets []xdrcompat.Asset, domains ...xdrcompat.HomeDomain) ingest.LedgerFacts {
	return ingest.LedgerFacts{
		Network: entity.Testnet, Sequence: seq, CloseTime: t0.Add(-10 * time.Second).Unix(),
		Facts: xdrcompat.Facts{Assets: assets, HomeDomains: domains},
	}
}

func usdc(issuer string) []xdrcompat.Asset {
	return []xdrcompat.Asset{{Code: "USDC", Issuer: issuer}}
}

func tomlListing(code, issuer string) string {
	return "[[CURRENCIES]]\ncode = \"" + code + "\"\nissuer = \"" + issuer + "\"\n"
}

func TestLookalikeIsFlaggedAndReplayIsIdempotent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f := facts(100, usdc(lookIssuer))
	if err := h.p.Ledger(ctx, f); err != nil {
		t.Fatal(err)
	}
	v := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
	if v == nil || v.Level != signal.Suspicious || v.RuleID != verdict.RuleAutomated || v.Category != assetlookalike.Category {
		t.Fatalf("verdict = %+v", v)
	}
	if !v.AsOf.Equal(t0) {
		t.Errorf("as_of = %v, want the worker clock %v", v.AsOf, t0)
	}
	if n := h.st.rowsFor(assetlookalike.Code); n != 1 {
		t.Fatalf("look-alike rows = %d", n)
	}
	if len(h.fet.urls) != 0 {
		t.Errorf("fetched %v for an issuer without home_domain", h.fet.urls)
	}

	// Replaying the ledger (crash before the checkpoint) and a later
	// trustline to the same asset add nothing.
	h.clk.t = t0.Add(time.Minute)
	for _, again := range []ingest.LedgerFacts{f, facts(101, usdc(lookIssuer))} {
		if err := h.p.Ledger(ctx, again); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.st.rowsFor(assetlookalike.Code); n != 1 || len(h.st.events) != 1 {
		t.Errorf("after replay: rows = %d, events = %d; want 1, 1", n, len(h.st.events))
	}
}

func TestReferenceIssuerAndUnrelatedAssetsProduceNothing(t *testing.T) {
	h := newHarness(t)
	err := h.p.Ledger(context.Background(), facts(100, []xdrcompat.Asset{
		{Code: "USDC", Issuer: refIssuer},
		{Code: "ABC", Issuer: lookIssuer},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.st.entities) != 0 || len(h.st.rows) != 0 || h.dom.calls != 0 || len(h.fet.urls) != 0 {
		t.Errorf("entities=%d rows=%d lookups=%d fetches=%d; want all 0",
			len(h.st.entities), len(h.st.rows), h.dom.calls, len(h.fet.urls))
	}
	flagged, _ := h.st.ListFlagged(context.Background(), entity.Testnet)
	if len(flagged) != 0 {
		t.Errorf("flagged = %v", flagged)
	}
}

func TestHomeDomainMismatchIsCheckedOnce(t *testing.T) {
	h := newHarness(t)
	h.dom.domains[lookIssuer] = "example.org"
	h.fet.bodies[tomlURL] = tomlListing("EURC", lookIssuer)
	ctx := context.Background()
	if err := h.p.Ledger(ctx, facts(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if n := h.st.rowsFor(homedomain.Code); n != 1 {
		t.Fatalf("home-domain rows = %d", n)
	}
	if len(h.fet.urls) != 1 || h.fet.urls[0] != tomlURL {
		t.Fatalf("fetches = %v", h.fet.urls)
	}
	if err := h.p.Ledger(ctx, facts(101, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if len(h.fet.urls) != 1 || h.st.rowsFor(homedomain.Code) != 1 {
		t.Errorf("second trustline re-fetched (%d) or re-stored (%d)", len(h.fet.urls), h.st.rowsFor(homedomain.Code))
	}
}

func TestHomeDomainListingAddsNoEvidence(t *testing.T) {
	h := newHarness(t)
	h.dom.domains[lookIssuer] = "example.org"
	h.fet.bodies[tomlURL] = tomlListing("USDC", lookIssuer)
	if err := h.p.Ledger(context.Background(), facts(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if n := h.st.rowsFor(homedomain.Code); n != 0 {
		t.Errorf("home-domain rows = %d for a listed asset", n)
	}
	// Listing itself in its own stellar.toml does not clear the look-alike.
	if v := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer); v == nil || v.Level != signal.Suspicious {
		t.Errorf("verdict = %+v", v)
	}
}

func TestHomeDomainChangeRechecksKnownAssets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.p.Ledger(ctx, facts(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	lookups := h.dom.calls
	h.fet.bodies[tomlURL] = "not toml ["
	err := h.p.Ledger(ctx, facts(101, nil, xdrcompat.HomeDomain{Account: lookIssuer, Domain: "example.org"}))
	if err != nil {
		t.Fatal(err)
	}
	if h.dom.calls != lookups {
		t.Errorf("looked up a home_domain the ledger already carried")
	}
	if len(h.fet.urls) != 1 || h.st.rowsFor(homedomain.Code) != 1 {
		t.Errorf("fetches = %v, home-domain rows = %d", h.fet.urls, h.st.rowsFor(homedomain.Code))
	}
	// An unrelated account's change touches nothing.
	if err := h.p.Ledger(ctx, facts(102, nil, xdrcompat.HomeDomain{Account: otherIssu, Domain: "example.org"})); err != nil {
		t.Fatal(err)
	}
	if len(h.fet.urls) != 1 {
		t.Errorf("fetched for an account without assets: %v", h.fet.urls)
	}
}

func TestFetchFailureIsRecordedAsEvidence(t *testing.T) {
	h := newHarness(t)
	h.dom.domains[lookIssuer] = "example.org"
	h.fet.err = errors.New("connection refused")
	if err := h.p.Ledger(context.Background(), facts(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if n := h.st.rowsFor(homedomain.Code); n != 1 {
		t.Errorf("home-domain rows = %d; an unreachable domain is evidence, not a clean result", n)
	}
}

func TestShutdownDuringFetchRecordsNothing(t *testing.T) {
	h := newHarness(t)
	h.dom.domains[lookIssuer] = "example.org"
	ctx, cancel := context.WithCancel(context.Background())
	h.fet.onGet = cancel
	h.fet.err = context.Canceled
	err := h.p.Ledger(ctx, facts(100, usdc(lookIssuer)))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if n := h.st.rowsFor(homedomain.Code); n != 0 {
		t.Errorf("shutdown was stored as a fetch failure (%d rows)", n)
	}
}

func TestDomainLookupErrorFailsTheLedger(t *testing.T) {
	h := newHarness(t)
	h.dom.err = errors.New("rpc down")
	if err := h.p.Ledger(context.Background(), facts(100, usdc(lookIssuer))); err == nil {
		t.Fatal("lookup error was swallowed")
	}
	if len(h.fet.urls) != 0 {
		t.Errorf("fetched after a failed lookup")
	}
}

func TestFetchesAreRateLimited(t *testing.T) {
	h := newHarness(t)
	h.dom.domains[lookIssuer] = "example.org"
	h.dom.domains[otherIssu] = "example.org"
	err := h.p.Ledger(context.Background(), facts(100, []xdrcompat.Asset{
		{Code: "USDC", Issuer: lookIssuer}, {Code: "XLM", Issuer: otherIssu},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.fet.urls) != 2 || len(h.wait) != 1 || h.wait[0] != time.Second {
		t.Errorf("fetches = %d, waits = %v; want 2 fetches and one 1s wait", len(h.fet.urls), h.wait)
	}
}

func TestClockBehindLedgerUsesEvidenceTime(t *testing.T) {
	h := newHarness(t)
	f := facts(100, usdc(lookIssuer))
	h.clk.t = time.Unix(f.CloseTime, 0).Add(-time.Hour)
	if err := h.p.Ledger(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	v := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
	if v == nil || v.Level != signal.Suspicious || !v.AsOf.Equal(time.Unix(f.CloseTime, 0)) {
		t.Errorf("verdict = %+v; as_of must not precede the evidence", v)
	}
}

func TestLedgerRejectsBadInput(t *testing.T) {
	h := newHarness(t)
	f := facts(100, usdc(lookIssuer))
	f.Network = entity.Public
	if err := h.p.Ledger(context.Background(), f); err == nil {
		t.Error("accepted facts for another network")
	}
	f = facts(100, []xdrcompat.Asset{{Code: "US DC", Issuer: lookIssuer}})
	if err := h.p.Ledger(context.Background(), f); err == nil {
		t.Error("accepted an invalid asset code")
	}
	f = facts(100, nil)
	f.CloseTime = 0
	if err := h.p.Ledger(context.Background(), f); err == nil {
		t.Error("accepted a ledger without close time")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	ref, _ := assetlookalike.NewReference(map[string][]string{"XLM": {}})
	ok := Config{Network: entity.Testnet, Reference: ref, Ruleset: verdict.V1, Now: time.Now}
	bad := []func(c *Config){
		func(c *Config) { c.Network = "futurenet" },
		func(c *Config) { c.Reference = nil },
		func(c *Config) { c.Now = nil },
		func(c *Config) { c.Ruleset = verdict.Ruleset{} },
		func(c *Config) {
			c.Ruleset = verdict.Ruleset{Version: "2026.10.9", Detectors: map[string]verdict.DetectorRule{
				homedomain.Code: verdict.V1.Detectors[homedomain.Code]}}
		},
	}
	for i, mod := range bad {
		c := ok
		mod(&c)
		if _, err := New(context.Background(), c, newMemStore(), &fakeDomains{}, &fakeFetcher{}); err == nil {
			t.Errorf("case %d: accepted", i)
		}
	}
	if _, err := New(context.Background(), ok, newMemStore(), &fakeDomains{}, &fakeFetcher{}); err != nil {
		t.Errorf("valid config: %v", err)
	}
}

func TestAllowanceProjectionNewestEventWins(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner, spender, token := xdrtest.Address(7), xdrtest.Address(8), xdrtest.Contract(9)
	f := facts(100, nil)
	f.Facts.Approvals = []xdrcompat.Approval{
		{Token: token, Owner: owner, Spender: spender, Amount: "10", ExpirationLedger: 500},
		{Token: token, Owner: owner, Spender: spender, Amount: "20", ExpirationLedger: 600},
	}
	if err := h.p.Ledger(ctx, f); err != nil {
		t.Fatal(err)
	}
	k := string(entity.Testnet) + "|" + owner + "|" + token + "|" + spender
	got, ok := h.st.allowances[k]
	if !ok || got.Amount != "20" || got.ExpirationLedger != 600 || got.lastEvent != 100 {
		t.Fatalf("projected %+v (ok=%v); the last event must win", got, ok)
	}
	// A revocation is amount 0: the row stays, and nothing is resurrected.
	f = facts(101, nil)
	f.Facts.Approvals = []xdrcompat.Approval{{Token: token, Owner: owner, Spender: spender, Amount: "0", ExpirationLedger: 0}}
	if err := h.p.Ledger(ctx, f); err != nil {
		t.Fatal(err)
	}
	if got := h.st.allowances[k]; got.Amount != "0" || got.lastEvent != 101 {
		t.Errorf("after revoke: %+v", got)
	}
	if c := h.st.coverage[entity.Testnet]; c.from != 100 || c.to != 101 {
		t.Errorf("coverage = %+v; want 100..101", c)
	}
}

func TestAllowanceProjectionGapFailsTheLedger(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.p.Ledger(ctx, facts(100, nil)); err != nil {
		t.Fatal(err)
	}
	if err := h.p.Ledger(ctx, facts(102, nil)); !errors.Is(err, ingest.ErrGap) {
		t.Fatalf("err = %v; want a coverage gap", err)
	}
}

func TestPipelinePartialDetectorFailureIsolation(t *testing.T) {
	var logBuf bytes.Buffer
	h := newHarness(t)
	h.p.cfg.Log = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx := context.Background()

	// Seed an existing active suspicious verdict for USDC:lookIssuer in ledger 100.
	if err := h.p.Ledger(ctx, facts(100, usdc(lookIssuer))); err != nil {
		t.Fatalf("seed ledger 100: %v", err)
	}
	prior := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
	if prior == nil || prior.Status != verdict.Active || prior.Level != signal.Suspicious {
		t.Fatalf("prior verdict = %+v; want active suspicious", prior)
	}

	// Simulate a homedomain fetcher timeout for example.org while parent ctx stays live,
	// alongside an independent look-alike asset (XLM:otherIssu) in the same ledger batch.
	h.fet.errs = map[string]error{tomlURL: context.DeadlineExceeded}
	batch := facts(101,
		[]xdrcompat.Asset{{Code: "XLM", Issuer: otherIssu}},
		xdrcompat.HomeDomain{Account: lookIssuer, Domain: "example.org"},
	)
	if err := h.p.Ledger(ctx, batch); err != nil {
		t.Fatalf("ledger 101 failed on fetcher timeout: %v", err)
	}

	// 1. Prior active verdict for USDC:lookIssuer stays intact (never wiped or downgraded to benign/consistent).
	after := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
	if after == nil || after.Status != verdict.Active || after.Level != signal.Suspicious {
		t.Fatalf("verdict after timeout = %+v; want active suspicious", after)
	}
	if pub, err := after.PublicSignal(); err != nil || pub != signal.Caution {
		t.Fatalf("public signal after timeout = %q, %v; want %q", pub, err, signal.Caution)
	}

	// 2. Other independent detector (D-ASSET-LOOKALIKE) in the same batch still recorded evidence and verdict.
	otherVerdict := h.st.verdictOf(entity.Testnet, "XLM:"+otherIssu)
	if otherVerdict == nil || otherVerdict.Status != verdict.Active || otherVerdict.Level != signal.Suspicious {
		t.Fatalf("independent asset verdict = %+v; want active suspicious", otherVerdict)
	}
	if n := h.st.rowsFor(assetlookalike.Code); n != 2 {
		t.Errorf("look-alike evidence rows = %d; want 2 (seed + batch)", n)
	}
	if n := h.st.rowsFor(homedomain.Code); n != 1 {
		t.Errorf("home-domain evidence rows = %d; want 1 (timeout recorded, not clean)", n)
	}

	// 3. Structured error log was emitted for the fetcher timeout.
	var foundErrLog bool
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid structured log line %q: %v", line, err)
		}
		if rec["level"] == "ERROR" && rec["detector"] == homedomain.Code && rec["domain"] == "example.org" {
			if errStr, _ := rec["err"].(string); strings.Contains(errStr, context.DeadlineExceeded.Error()) {
				foundErrLog = true
			}
		}
	}
	if !foundErrLog {
		t.Fatalf("expected structured ERROR log for homedomain timeout, got:\n%s", logBuf.String())
	}
}

// TestPipelineLazyEntityCreation checks ARCHITECTURE §4.1 lazy creation: a
// ledger with no detector signal (reference and unrelated trustlines, a
// home_domain change on an issuer with no evidence) writes no entity rows,
// and a ledger that triggers a detector writes the entity together with its
// evidence and verdict.
func TestPipelineLazyEntityCreation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	clean := facts(100, []xdrcompat.Asset{
		{Code: "USDC", Issuer: refIssuer},
		{Code: "ABC", Issuer: otherIssu},
	}, xdrcompat.HomeDomain{Account: otherIssu, Domain: "example.org"})
	if err := h.p.Ledger(ctx, clean); err != nil {
		t.Fatal(err)
	}
	if len(h.st.entities) != 0 || len(h.st.rows) != 0 || len(h.st.verdicts) != 0 || len(h.st.events) != 0 {
		t.Fatalf("clean ledger: entities=%d rows=%d verdicts=%d events=%d; want all 0",
			len(h.st.entities), len(h.st.rows), len(h.st.verdicts), len(h.st.events))
	}

	if err := h.p.Ledger(ctx, facts(101, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if len(h.st.entities) != 1 {
		t.Fatalf("flagged ledger: entities = %d, want 1", len(h.st.entities))
	}
	id := h.st.entities[string(entity.Testnet)+"|"+string(entity.Asset)+"|USDC:"+lookIssuer]
	if id == 0 {
		t.Fatalf("entity for USDC:%s missing: %v", lookIssuer, h.st.entities)
	}
	if n := len(h.st.evidenceFor(id)); n != 1 {
		t.Errorf("evidence rows for the entity = %d, want 1", n)
	}
	v := h.st.verdicts[id]
	if v == nil || v.Level != signal.Suspicious || len(v.EvidenceIDs) != 1 {
		t.Errorf("verdict = %+v, want suspicious on the stored evidence", v)
	}
	if len(h.st.events) != 1 {
		t.Errorf("verdict events = %d, want 1", len(h.st.events))
	}
}

func TestPipelineIdempotency(t *testing.T) {
	ctx := context.Background()

	t.Run("repeated_event_then_conflicting_event", func(t *testing.T) {
		h := newHarness(t)
		f1 := facts(100, usdc(lookIssuer))

		// 1. First processing of ledger 100 flags USDC:lookIssuer and writes 1 verdict_events row.
		if err := h.p.Ledger(ctx, f1); err != nil {
			t.Fatalf("initial ledger 100: %v", err)
		}
		first := *h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
		first.EvidenceIDs = slices.Clone(first.EvidenceIDs)
		if first.Status != verdict.Active || first.Level != signal.Suspicious || first.Category != assetlookalike.Category {
			t.Fatalf("first verdict = %+v", first)
		}
		if !first.AsOf.Equal(t0) {
			t.Fatalf("first as_of = %v; want %v", first.AsOf, t0)
		}
		if len(h.st.entities) != 1 || len(h.st.rows) != 1 || len(h.st.events) != 1 {
			t.Fatalf("after first run: entities=%d rows=%d events=%d; want 1, 1, 1",
				len(h.st.entities), len(h.st.rows), len(h.st.events))
		}

		// 2. Re-feeding the exact same ledger event at a later clock time must produce
		// identical entity state, keep as_of unchanged, and still have 1 verdict_events row.
		h.clk.t = t0.Add(5 * time.Minute)
		if err := h.p.Ledger(ctx, f1); err != nil {
			t.Fatalf("replay ledger 100: %v", err)
		}
		second := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
		if second == nil ||
			second.Status != first.Status ||
			second.Level != first.Level ||
			second.RuleID != first.RuleID ||
			second.Category != first.Category ||
			second.RulesetVersion != first.RulesetVersion ||
			!slices.Equal(second.EvidenceIDs, first.EvidenceIDs) {
			t.Fatalf("entity verdict mutated on replay:\ngot  = %+v\nwant = %+v", second, first)
		}
		if !second.AsOf.Equal(t0) {
			t.Fatalf("replay mutated as_of from %v to %v", t0, second.AsOf)
		}
		if len(h.st.entities) != 1 || len(h.st.rows) != 1 || len(h.st.events) != 1 {
			t.Fatalf("after replay: entities=%d rows=%d events=%d; want 1, 1, 1",
				len(h.st.entities), len(h.st.rows), len(h.st.events))
		}

		// 3. Processing a new conflicting event (issuer sets a home_domain whose
		// stellar.toml contradicts the asset) appends a second verdict_events row.
		tConflict := t0.Add(10 * time.Minute)
		h.clk.t = tConflict
		h.fet.bodies[tomlURL] = tomlListing("EURC", lookIssuer)
		f2 := facts(101, nil, xdrcompat.HomeDomain{Account: lookIssuer, Domain: "example.org"})
		if err := h.p.Ledger(ctx, f2); err != nil {
			t.Fatalf("conflicting ledger 101: %v", err)
		}
		if len(h.st.events) != 2 {
			t.Fatalf("verdict_events after conflicting event = %d; want 2", len(h.st.events))
		}
		after := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer)
		if after == nil || after.Category != homedomain.Category || !after.AsOf.Equal(tConflict) || len(after.EvidenceIDs) != 2 {
			t.Fatalf("verdict after conflicting event = %+v", after)
		}
		ev2 := h.st.events[1]
		if ev2.From == nil || ev2.From.Category != assetlookalike.Category || ev2.To.Category != homedomain.Category {
			t.Fatalf("second verdict_events row = %+v", ev2)
		}

		// 4. Re-feeding the second ledger event is also idempotent.
		h.clk.t = t0.Add(15 * time.Minute)
		if err := h.p.Ledger(ctx, f2); err != nil {
			t.Fatalf("replay ledger 101: %v", err)
		}
		if len(h.st.events) != 2 {
			t.Fatalf("verdict_events after second replay = %d; want 2", len(h.st.events))
		}
		if got := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer); !got.AsOf.Equal(tConflict) {
			t.Fatalf("second replay mutated as_of from %v to %v", tConflict, got.AsOf)
		}
	})

	t.Run("restart_replay_with_homedomain_is_idempotent", func(t *testing.T) {
		h := newHarness(t)
		h.dom.domains[lookIssuer] = "example.org"
		h.fet.bodies[tomlURL] = tomlListing("EURC", lookIssuer)
		f := facts(100, usdc(lookIssuer))

		if err := h.p.Ledger(ctx, f); err != nil {
			t.Fatalf("initial ledger 100: %v", err)
		}
		if len(h.st.rows) != 2 || len(h.st.events) != 1 {
			t.Fatalf("after initial run: rows=%d events=%d; want 2, 1", len(h.st.rows), len(h.st.events))
		}

		// Construct a fresh Pipeline on the same store (simulating crash before checkpoint)
		// and re-feed the same ledger event at a later clock time.
		h.clk.t = t0.Add(5 * time.Minute)
		restarted, err := New(ctx, h.p.cfg, h.st, h.dom, h.fet)
		if err != nil {
			t.Fatalf("restart pipeline: %v", err)
		}
		restarted.wait = h.p.wait
		if err := restarted.Ledger(ctx, f); err != nil {
			t.Fatalf("restarted replay ledger 100: %v", err)
		}
		if len(h.st.rows) != 2 || len(h.st.events) != 1 {
			t.Fatalf("after restart replay: rows=%d events=%d; want 2, 1", len(h.st.rows), len(h.st.events))
		}
		if v := h.st.verdictOf(entity.Testnet, "USDC:"+lookIssuer); !v.AsOf.Equal(t0) {
			t.Fatalf("restart replay mutated as_of from %v to %v", t0, v.AsOf)
		}
	})
}
