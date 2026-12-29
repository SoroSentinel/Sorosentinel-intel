package pipeline

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/assetlookalike"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/homedomain"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

// These tests stand for an issuer who uses public ledger data to hold the
// worker up: assets, trustlines and home_domain changes cost next to nothing.

const ledgerTime = 5 * time.Second

// issuerN is the nth of any number of distinct issuer accounts.
func issuerN(n int) string {
	var key [32]byte
	key[0] = 0xF0
	binary.BigEndian.PutUint64(key[24:], uint64(n))
	return strkey.MustEncode(strkey.VersionByteAccountID, key[:])
}

// lookalikes returns n codes that all read as USDC with two characters added.
func lookalikes(n int, issuer string) []xdrcompat.Asset {
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var out []xdrcompat.Asset
	for i := range n {
		out = append(out, xdrcompat.Asset{Code: "USDC" + string(alnum[i/62]) + string(alnum[i%62]), Issuer: issuer})
	}
	return out
}

// ledgerAt is ledger seq of a network that closes one every ledgerTime. (Ledger
// numbers must not skip; tests that need a pause move the clock instead.)
func ledgerAt(seq uint32, assets []xdrcompat.Asset, domains ...xdrcompat.HomeDomain) ingest.LedgerFacts {
	f := facts(seq, assets, domains...)
	f.CloseTime = t0.Add(time.Duration(seq) * ledgerTime).Unix()
	return f
}

// slowServers makes every fetch take the fetcher's whole timeout.
func (h *harness) slowServers() {
	h.fet.err = context.DeadlineExceeded
	h.fet.onGet = func() { h.clk.t = h.clk.t.Add(10 * time.Second) }
}

func TestAssetsOfOneIssuerShareOneFetch(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.dom.domains[lookIssuer] = "example.org"
	h.fet.bodies[tomlURL] = tomlListing("EURC", lookIssuer)
	if err := h.p.Ledger(ctx, ledgerAt(100, lookalikes(300, lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if h.dom.calls != 1 || len(h.fet.urls) != 1 || h.st.rowsFor(homedomain.Code) != 300 {
		t.Errorf("new assets: %d home_domain lookups, %d fetches, %d rows; want 1, 1, 300",
			h.dom.calls, len(h.fet.urls), h.st.rowsFor(homedomain.Code))
	}

	h = newHarness(t)
	if err := h.p.Ledger(ctx, ledgerAt(100, lookalikes(300, lookIssuer))); err != nil {
		t.Fatal(err)
	}
	if err := h.p.Ledger(ctx, ledgerAt(101, nil, xdrcompat.HomeDomain{Account: lookIssuer, Domain: "example.org"})); err != nil {
		t.Fatal(err)
	}
	if len(h.fet.urls) != 1 || h.st.rowsFor(homedomain.Code) != 300 {
		t.Errorf("changed home_domain: %d fetches, %d rows; want 1, 300", len(h.fet.urls), h.st.rowsFor(homedomain.Code))
	}
}

// Anyone can create many issuers, each with a home_domain whose server answers
// as slowly as the fetcher allows. Ingestion must still follow the network.
func TestSlowDomainsCannotHoldUpIngestion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.slowServers()
	next := 0
	const ledgers, perLedger = 1000, 3
	began := h.clk.t
	for seq := uint32(100); seq < 100+ledgers; seq++ {
		var assets []xdrcompat.Asset
		for range perLedger {
			iss := issuerN(next)
			h.dom.domains[iss] = fmt.Sprintf("d%d.example.org", next)
			assets = append(assets, xdrcompat.Asset{Code: "USDC", Issuer: iss})
			next++
		}
		if err := h.p.Ledger(ctx, ledgerAt(seq, assets)); err != nil {
			t.Fatal(err)
		}
	}
	took, closed := h.clk.t.Sub(began), ledgers*ledgerTime
	if limit := closed/2 + 2*time.Minute; took > limit {
		t.Errorf("%d ledgers close in %v but took %v; want at most %v", ledgers, closed, took, limit)
	}
	if len(h.fet.urls) == 0 {
		t.Error("no home_domain was checked at all")
	}
	// Whatever was not checked is still flagged, by its look-alike evidence.
	for n := range next {
		if v := h.st.verdictOf(entity.Testnet, "USDC:"+issuerN(n)); v == nil || v.Level != signal.Suspicious {
			t.Fatalf("asset %d: verdict %+v", n, v)
		}
	}
}

func TestPostponedCheckRunsAtTheNextTrustline(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	victim := issuerN(1_000)
	h.dom.domains[victim] = "victim.example.org"
	if err := h.p.Ledger(ctx, ledgerAt(100, usdc(victim))); err != nil {
		t.Fatal(err)
	}
	if len(h.fet.urls) != 1 {
		t.Fatalf("fetches = %v", h.fet.urls)
	}
	// In one ledger many issuers with slow servers appear and the first asset's
	// issuer changes its home_domain, so its check comes when no time is left.
	h.slowServers()
	var assets []xdrcompat.Asset
	for n := range 50 {
		h.dom.domains[issuerN(n)] = fmt.Sprintf("d%d.example.org", n)
		assets = append(assets, xdrcompat.Asset{Code: "USDC", Issuer: issuerN(n)})
	}
	h.clk.t = h.clk.t.Add(48 * time.Hour)
	if err := h.p.Ledger(ctx, ledgerAt(101, assets, xdrcompat.HomeDomain{Account: victim, Domain: "moved.example.org"})); err != nil {
		t.Fatal(err)
	}
	const moved = "https://moved.example.org/.well-known/stellar.toml"
	fetched := func() (n int) {
		for _, u := range h.fet.urls {
			if u == moved {
				n++
			}
		}
		return n
	}
	if fetched() != 0 {
		t.Fatal("the check was not postponed; this test needs a busier ledger")
	}
	h.dom.domains[victim] = "moved.example.org"
	h.fet.onGet = nil
	quiet := ledgerAt(102, usdc(victim))
	quiet.CloseTime += int64((5 * time.Minute).Seconds())
	if err := h.p.Ledger(ctx, quiet); err != nil {
		t.Fatal(err)
	}
	if fetched() != 1 {
		t.Errorf("the changed home_domain was fetched %d times, want once at the asset's next trustline", fetched())
	}
}

func TestFlippingHomeDomainRecordsOneRowADay(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	seq := uint32(101)
	flip := func(n int) {
		t.Helper()
		for range n {
			h.clk.t = h.clk.t.Add(ledgerTime)
			d := fmt.Sprintf("d%d.example.org", seq)
			if err := h.p.Ledger(ctx, ledgerAt(seq, nil, xdrcompat.HomeDomain{Account: lookIssuer, Domain: d})); err != nil {
				t.Fatal(err)
			}
			seq++
		}
	}
	if err := h.p.Ledger(ctx, ledgerAt(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	flip(1)
	decided := h.st.decided
	flip(199)
	if n := h.st.rowsFor(homedomain.Code); n != 1 {
		t.Errorf("200 changes in a row recorded %d rows, want 1", n)
	}
	if n := h.st.decided - decided; n != 0 {
		t.Errorf("%d verdicts recomputed although nothing was recorded", n)
	}
	h.clk.t = h.clk.t.Add(24 * time.Hour)
	flip(10)
	if n := h.st.rowsFor(homedomain.Code); n != 2 {
		t.Errorf("after a day there are %d rows, want 2", n)
	}

	// A human's decision starts a new day: what the issuer does next must count.
	key := "USDC:" + lookIssuer
	id, err := h.st.UpsertEntity(ctx, entity.Testnet, entity.Asset, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	desk, err := h.st.EnsureSource(ctx, "analyst-desk", evidence.Curated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.AppendEvidence(ctx, evidence.New{EntityID: id, SourceID: desk, Detector: evidence.DetectorCurated,
		Class: evidence.ClassHuman, Category: "analyst", Payload: []byte(`{"note": "reviewed"}`), ObservedAt: h.clk.t.Add(time.Second),
		ConfirmedLevel: signal.Benign, ConfirmedBy: "analyst-1"}); err != nil {
		t.Fatal(err)
	}
	flip(5)
	if n := h.st.rowsFor(homedomain.Code); n != 3 {
		t.Errorf("after a review there are %d rows, want 3", n)
	}
	if v := h.st.verdictOf(entity.Testnet, key); v == nil || v.RuleID != verdict.RuleHumanSuperseded || v.Level != signal.Suspicious {
		t.Errorf("verdict = %+v; a change after the review must bring it back for one", v)
	}
}

// A restart forgets which assets were checked. It must not record the same
// thing again for each of them.
func TestRestartDoesNotRepeatARecentCheck(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.dom.domains[lookIssuer] = "example.org"
	for seq := uint32(100); seq < 105; seq++ {
		if err := h.p.Ledger(ctx, ledgerAt(seq, usdc(lookIssuer))); err != nil {
			t.Fatal(err)
		}
		ref, err := assetlookalike.NewReference(map[string][]string{"USDC": {refIssuer}, "XLM": {}})
		if err != nil {
			t.Fatal(err)
		}
		if h.p, err = New(ctx, Config{Network: entity.Testnet, Reference: ref, Ruleset: verdict.V1, Now: h.clk.Now}, h.st, h.dom, h.fet); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.fet.urls) != 1 || h.st.rowsFor(homedomain.Code) != 1 {
		t.Errorf("5 starts made %d fetches and %d rows, want 1 and 1", len(h.fet.urls), h.st.rowsFor(homedomain.Code))
	}
}
