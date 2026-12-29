package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

// fill inserts n copies of a row in one statement, one second apart from start.
func (f fixture) fill(t *testing.T, detector string, class evidence.Class, category string, start time.Time, n int) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO evidence
		(entity_id, source_id, detector, evidence_class, category, payload, observed_at, ledger_seq)
		SELECT $1, $2, $3, $4, $5, '{"fact": 1}', $6::timestamptz + make_interval(secs => g), g FROM generate_series(1, $7::int) g`,
		f.asset, f.heuristic, detector, string(class), category, start, n); err != nil {
		t.Fatal(err)
	}
}

// An issuer can make the worker record evidence as often as it changes its
// home_domain. However much there is, a verdict must still be reached.
func TestAnyAmountOfEvidenceGetsAVerdict(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.lookalike(t, f.asset, at(0), nil)
	f.fill(t, evidence.DetectorHomeDomain, evidence.ClassDomain, "home_domain_mismatch", at(1), evidence.MaxPerVerdict+50)

	v, changed, err := f.s.Recompute(ctx, f.asset, at(100), verdict.V1)
	if err != nil || !changed {
		t.Fatalf("recompute: changed=%v err=%v", changed, err)
	}
	if v.Level != signal.Suspicious || v.Category != "home_domain_mismatch" || v.RuleID != verdict.RuleAutomated {
		t.Errorf("verdict %+v", v)
	}
	if n := len(v.EvidenceIDs); n > evidence.MaxPerVerdict {
		t.Errorf("verdict cites %d rows, more than one decision may consider", n)
	}
	d, err := f.s.Replay(ctx, f.asset)
	if err != nil || d.Level != v.Level || d.RuleID != v.RuleID || d.Category != v.Category {
		t.Errorf("replay = %+v, %v; stored %+v", d, err, v)
	}
}

// Flooding one detector with rows must not push out what another one found, or
// what a human decided.
func TestNewEvidenceCannotPushOutOldFindings(t *testing.T) {
	ctx := context.Background()
	t.Run("a finding", func(t *testing.T) {
		f := setup(t)
		f.lookalike(t, f.asset, at(0), nil)
		f.fill(t, evidence.DetectorFlagsRisk, evidence.ClassOnchainPattern, "issuer_flags", at(1), evidence.MaxPerVerdict+50)
		if v, _, err := f.s.Recompute(ctx, f.asset, at(100), verdict.V1); err != nil || v.Level != signal.Suspicious {
			t.Errorf("level %q err %v, want the look-alike to stand", v.Level, err)
		}
	})
	t.Run("a human confirmation", func(t *testing.T) {
		f := setup(t)
		confirm := func(level signal.Internal, by string, when time.Time) {
			if _, err := f.s.AppendEvidence(ctx, evidence.New{EntityID: f.asset, SourceID: f.curated, Detector: evidence.DetectorCurated,
				Class: evidence.ClassHuman, Category: "analyst", Payload: json.RawMessage(`{"note": "x"}`), ObservedAt: when,
				ConfirmedLevel: level, ConfirmedBy: by}); err != nil {
				t.Fatal(err)
			}
		}
		confirm(signal.Malicious, "analyst-1", at(0))
		for i := 0; i < evidence.MaxPerDetector+5; i++ {
			confirm("", "", at(1).Add(time.Duration(i)*time.Second)) // notes: same detector, no level
		}
		if v, _, err := f.s.Recompute(ctx, f.asset, at(100), verdict.V1); err != nil || v.Level != signal.Malicious {
			t.Errorf("level %q err %v, want the confirmation to stand", v.Level, err)
		}
	})
	t.Run("an active row by expired ones", func(t *testing.T) {
		f := setup(t)
		f.lookalike(t, f.asset, at(0), nil)
		if _, err := f.pool.Exec(ctx, `INSERT INTO evidence (entity_id, source_id, detector, evidence_class, category, payload, observed_at, expires_at)
			SELECT entity_id, source_id, detector, evidence_class, category, payload, $1::timestamptz + make_interval(secs => g), $1::timestamptz + interval '3 hours'
			FROM evidence, generate_series(1, $2::int) g`, at(1), evidence.MaxPerDetector+5); err != nil {
			t.Fatal(err)
		}
		if v, _, err := f.s.Recompute(ctx, f.asset, at(100), verdict.V1); err != nil || v.Level != signal.Suspicious {
			t.Errorf("level %q err %v, want the active row to decide", v.Level, err)
		}
	})
}

// The rows a decision is made from are a selection. It must decide exactly as
// all rows would, for any mix of detectors, expiries, notes and confirmations.
func TestSelectedEvidenceDecidesLikeAllEvidence(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	source := map[evidence.SourceKind]int16{evidence.Heuristic: f.heuristic, evidence.Curated: f.curated}
	for _, k := range []evidence.SourceKind{evidence.Scan, evidence.Community} {
		id, err := f.s.EnsureSource(ctx, "test-"+string(k), k)
		if err != nil {
			t.Fatal(err)
		}
		source[k] = id
	}
	var detectors []string
	for d := range verdict.V1.Detectors {
		detectors = append(detectors, d)
	}
	levels := []signal.Internal{"", signal.Benign, signal.Unknown, signal.Suspicious, signal.Malicious}
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewPCG(seed, 1))
	decided := map[string]int{}
	for i := range 60 {
		id, err := f.s.UpsertEntity(ctx, entity.Testnet, entity.Asset, fmt.Sprintf("T%d:%s", i, issuer), nil)
		if err != nil {
			t.Fatal(err)
		}
		pool := []string{detectors[rnd.IntN(len(detectors))], detectors[rnd.IntN(len(detectors))], evidence.DetectorCurated}
		for range 1 + rnd.IntN(25) {
			d := pool[rnd.IntN(len(pool))]
			r := verdict.V1.Detectors[d]
			n := evidence.New{EntityID: id, SourceID: source[r.Source], Detector: d, Class: r.Class,
				Category: []string{"cat_a", "cat_b", "cat_c"}[rnd.IntN(3)], Payload: json.RawMessage(`{"x": 1}`),
				ObservedAt: at(rnd.IntN(8))} // few distinct times, so ties happen
			if rnd.IntN(3) == 0 {
				e := n.ObservedAt.Add(time.Duration(1+rnd.IntN(5)) * time.Hour)
				n.ExpiresAt = &e
			}
			if l := levels[rnd.IntN(len(levels))]; d == evidence.DetectorCurated && l != "" {
				n.ConfirmedLevel, n.ConfirmedBy = l, "analyst-1"
			}
			if _, err := f.s.AppendEvidence(ctx, n); err != nil {
				t.Fatal(err)
			}
		}
		all, err := f.s.Evidence(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for h := range 10 {
			want, err := verdict.Decide(all, at(h), verdict.V1)
			if err != nil {
				t.Fatal(err)
			}
			decided[want.RuleID]++
			for _, per := range []int{1, 2, 7} {
				some, err := decisiveEvidence(ctx, f.pool, id, at(h), per)
				if err != nil {
					t.Fatal(err)
				}
				got, err := verdict.Decide(some, at(h), verdict.V1)
				if err != nil {
					t.Fatal(err)
				}
				if got.Level != want.Level || got.RuleID != want.RuleID || got.Category != want.Category || got.NeedsReview != want.NeedsReview {
					t.Fatalf("entity %d at +%dh with %d rows per detector: %s %s %q, all rows say %s %s %q", i, h, per,
						got.Level, got.RuleID, got.Category, want.Level, want.RuleID, want.Category)
				}
			}
		}
	}
	for _, rule := range []string{verdict.RuleNoActiveEvidence, verdict.RuleHumanConfirmed, verdict.RuleHumanSuperseded, verdict.RuleAutomated, verdict.RuleInformationalAll} {
		if decided[rule] == 0 {
			t.Errorf("no case reached %s; the comparison proves nothing about it (%v)", rule, decided)
		}
	}
}

// The selection keeps confirmations apart from notes, so a ruleset with n
// detectors can select from n+1 groups.
func TestSelectionFitsOneDecision(t *testing.T) {
	for _, version := range verdict.SupportedRulesetVersions() {
		rs, err := verdict.Lookup(version)
		if err != nil {
			t.Fatal(err)
		}
		if n := (len(rs.Detectors) + 1) * evidence.MaxPerDetector; n > evidence.MaxPerVerdict {
			t.Errorf("ruleset %s could select %d rows, above MaxPerVerdict %d", version, n, evidence.MaxPerVerdict)
		}
	}
}
