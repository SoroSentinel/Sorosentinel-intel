package verdict

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func at(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }

func ptr(t time.Time) *time.Time { return &t }

func lookalike(id int64, observed time.Time, expires *time.Time) evidence.Evidence {
	return evidence.Evidence{ID: id, EntityID: 1, SourceKind: evidence.Heuristic, Detector: evidence.DetectorAssetLookalike,
		Class: evidence.ClassOnchainPattern, Category: "impersonation_asset", ObservedAt: observed, ExpiresAt: expires}
}

func homeDomain(id int64, observed time.Time) evidence.Evidence {
	return evidence.Evidence{ID: id, EntityID: 1, SourceKind: evidence.Heuristic, Detector: evidence.DetectorHomeDomain,
		Class: evidence.ClassDomain, Category: "home_domain_mismatch", ObservedAt: observed}
}

func flagsRisk(id int64, observed time.Time) evidence.Evidence {
	return evidence.Evidence{ID: id, EntityID: 1, SourceKind: evidence.Heuristic, Detector: evidence.DetectorFlagsRisk,
		Class: evidence.ClassOnchainPattern, Category: "issuer_flags", ObservedAt: observed}
}

func confirm(id int64, observed time.Time, lvl signal.Internal) evidence.Evidence {
	return evidence.Evidence{ID: id, EntityID: 1, SourceKind: evidence.Curated, Detector: evidence.DetectorCurated,
		Class: evidence.ClassHuman, Category: "impersonation_asset", ObservedAt: observed, ConfirmedLevel: lvl, ConfirmedBy: "analyst-1"}
}

func mustDecide(t *testing.T, ev []evidence.Evidence, asOf time.Time) Decision {
	t.Helper()
	d, err := Decide(ev, asOf, V1)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	return d
}

func TestV1Valid(t *testing.T) {
	if err := V1.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSingleAutomatedDetectorIsSuspicious(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(0), nil)}, at(1))
	if d.Level != signal.Suspicious || d.RuleID != RuleAutomated || d.Category != "impersonation_asset" {
		t.Fatalf("got %+v", d)
	}
}

func TestAutomatedCapsAtSuspicious(t *testing.T) {
	// Two independent automated classes and a community report still stay at suspicious.
	report := evidence.Evidence{ID: 3, EntityID: 1, SourceKind: evidence.Community, Detector: evidence.DetectorCommunityReport,
		Class: evidence.ClassCommunity, Category: "impersonation_asset", ObservedAt: at(2)}
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(0), nil), homeDomain(2, at(1)), report}, at(3))
	if d.Level != signal.Suspicious {
		t.Fatalf("automated evidence reached %s", d.Level)
	}
}

func TestRulesetRejectsAutomatedMalicious(t *testing.T) {
	rs := Ruleset{Version: "2026.10.99", Detectors: map[string]DetectorRule{
		evidence.DetectorAssetLookalike: {Class: evidence.ClassOnchainPattern, Source: evidence.Heuristic, MaxAlone: signal.Malicious},
	}}
	if _, err := Decide([]evidence.Evidence{lookalike(1, at(0), nil)}, at(1), rs); err == nil {
		t.Fatal("ruleset letting automated evidence reach malicious was accepted")
	}
}

func TestExpiry(t *testing.T) {
	ev := []evidence.Evidence{lookalike(1, at(0), ptr(at(10)))}
	if d := mustDecide(t, ev, at(9)); d.Level != signal.Suspicious {
		t.Fatalf("before expiry: %+v", d)
	}
	// Expiring exactly at as_of no longer counts.
	for _, asOf := range []time.Time{at(10), at(11)} {
		d := mustDecide(t, ev, asOf)
		if d.Level != signal.Unknown || d.RuleID != RuleNoActiveEvidence {
			t.Fatalf("at %v: %+v", asOf, d)
		}
		if !slices.Equal(d.EvidenceIDs, []int64{1}) {
			t.Fatalf("expired evidence must still be recorded as considered: %v", d.EvidenceIDs)
		}
	}
}

func TestFutureEvidenceIgnored(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(5), nil)}, at(1))
	if d.Level != signal.Unknown {
		t.Fatalf("evidence observed after as_of counted: %+v", d)
	}
}

func TestInformationalNeverRaisesAlone(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{flagsRisk(1, at(0))}, at(1))
	if d.Level != signal.Unknown || d.RuleID != RuleInformationalAll {
		t.Fatalf("got %+v", d)
	}
}

func TestMaliciousNeedsHumanConfirmation(t *testing.T) {
	ev := []evidence.Evidence{lookalike(1, at(0), nil), homeDomain(2, at(1))}
	if d := mustDecide(t, ev, at(2)); d.Level == signal.Malicious {
		t.Fatal("malicious without a human confirmation")
	}
	ev = append(ev, confirm(3, at(2), signal.Malicious))
	d := mustDecide(t, ev, at(3))
	if d.Level != signal.Malicious || d.RuleID != RuleHumanConfirmed {
		t.Fatalf("got %+v", d)
	}
}

func TestConfirmationMustComeFromCuratedSource(t *testing.T) {
	c := confirm(1, at(0), signal.Malicious)
	c.SourceKind = evidence.Heuristic
	if _, err := Decide([]evidence.Evidence{c}, at(1), V1); err == nil {
		t.Fatal("confirmation from a heuristic source was accepted")
	}
	c = lookalike(1, at(0), nil)
	c.ConfirmedLevel, c.ConfirmedBy = signal.Malicious, "analyst-1"
	if _, err := Decide([]evidence.Evidence{c}, at(1), V1); err == nil {
		t.Fatal("confirmation on an automated detector was accepted")
	}
}

func TestLatestConfirmationWins(t *testing.T) {
	ev := []evidence.Evidence{confirm(2, at(1), signal.Malicious), confirm(1, at(0), signal.Suspicious)}
	if d := mustDecide(t, ev, at(2)); d.Level != signal.Malicious {
		t.Fatalf("got %+v", d)
	}
	// Same timestamp: higher id is later.
	ev = []evidence.Evidence{confirm(5, at(1), signal.Benign), confirm(4, at(1), signal.Malicious)}
	if d := mustDecide(t, ev, at(2)); d.Level != signal.Benign {
		t.Fatalf("got %+v", d)
	}
}

func TestExpiredConfirmationIgnored(t *testing.T) {
	c := confirm(2, at(1), signal.Malicious)
	c.ExpiresAt = ptr(at(5))
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(0), nil), c}, at(6))
	if d.Level != signal.Suspicious || d.RuleID != RuleAutomated {
		t.Fatalf("got %+v", d)
	}
}

func TestHumanBenignBeatsOlderAutomated(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(0), nil), confirm(2, at(1), signal.Benign)}, at(2))
	if d.Level != signal.Benign || d.RuleID != RuleHumanConfirmed || d.NeedsReview {
		t.Fatalf("got %+v", d)
	}
}

func TestNewerAutomatedSupersedesHumanBenign(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{confirm(1, at(0), signal.Benign), lookalike(2, at(1), nil)}, at(2))
	if d.Level != signal.Suspicious || d.RuleID != RuleHumanSuperseded || !d.NeedsReview {
		t.Fatalf("got %+v", d)
	}
	// Newer informational evidence does not supersede.
	d = mustDecide(t, []evidence.Evidence{confirm(1, at(0), signal.Benign), flagsRisk(2, at(1))}, at(2))
	if d.Level != signal.Benign {
		t.Fatalf("got %+v", d)
	}
}

func TestNewerAutomatedNeverLowersHumanMalicious(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{confirm(1, at(0), signal.Malicious), lookalike(2, at(1), nil)}, at(2))
	if d.Level != signal.Malicious {
		t.Fatalf("got %+v", d)
	}
}

func TestHostileInputFailsLoud(t *testing.T) {
	unknown := lookalike(1, at(0), nil)
	unknown.Detector = "D-NOT-IN-TABLE"
	wrongClass := lookalike(1, at(0), nil)
	wrongClass.Class = evidence.ClassHuman
	mixed := []evidence.Evidence{lookalike(1, at(0), nil), lookalike(2, at(0), nil)}
	mixed[1].EntityID = 2
	badLevel := confirm(1, at(0), "safe")
	cases := map[string][]evidence.Evidence{
		"unknown detector": {unknown},
		"wrong class":      {wrongClass},
		"mixed entities":   mixed,
		"duplicate id":     {lookalike(1, at(0), nil), lookalike(1, at(1), nil)},
		"bad level":        {badLevel},
		"expires first":    {lookalike(1, at(5), ptr(at(1)))},
	}
	for name, ev := range cases {
		if _, err := Decide(ev, at(10), V1); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Decide(nil, at(1), V1); !errors.Is(err, ErrNoEvidence) {
		t.Errorf("no evidence: %v", err)
	}
	if _, err := Decide([]evidence.Evidence{lookalike(1, at(0), nil)}, time.Time{}, V1); err == nil {
		t.Error("zero as_of accepted")
	}
}

func TestOrderIndependent(t *testing.T) {
	ev := []evidence.Evidence{confirm(3, at(2), signal.Benign), lookalike(1, at(0), nil), homeDomain(2, at(3))}
	a := mustDecide(t, ev, at(4))
	slices.Reverse(ev)
	b := mustDecide(t, ev, at(4))
	if a.Level != b.Level || a.RuleID != b.RuleID || a.Category != b.Category || !slices.Equal(a.EvidenceIDs, b.EvidenceIDs) {
		t.Fatalf("order changed the result: %+v vs %+v", a, b)
	}
}

// Replay: stored (evidence, as_of, ruleset_version) and state transitions
// reproduce stored verdicts byte-for-byte without wall-clock dependence.
type replayTransition struct {
	Action   string              `json:"action"`
	Actor    string              `json:"actor"`
	Reason   string              `json:"reason,omitempty"`
	AsOf     *time.Time          `json:"as_of,omitempty"`
	Evidence []evidence.Evidence `json:"evidence,omitempty"`
}

type replayWant struct {
	Level        signal.Internal `json:"level"`
	RuleID       string          `json:"rule_id"`
	Category     string          `json:"category"`
	EvidenceIDs  []int64         `json:"evidence_ids"`
	NeedsReview  bool            `json:"needs_review,omitempty"`
	Status       Status          `json:"status,omitempty"`
	Disputed     bool            `json:"disputed,omitempty"`
	PublicSignal signal.Public   `json:"public_signal,omitempty"`
	AsOf         *time.Time      `json:"as_of,omitempty"`
}

type replayCase struct {
	Name           string              `json:"name"`
	RulesetVersion string              `json:"ruleset_version"`
	AsOf           time.Time           `json:"as_of"`
	Evidence       []evidence.Evidence `json:"evidence"`
	Transitions    []replayTransition  `json:"transitions,omitempty"`
	Want           replayWant          `json:"want"`
}

func runReplayCase(t *testing.T, c replayCase) ([]byte, Decision) {
	t.Helper()
	rs, err := Lookup(c.RulesetVersion)
	if err != nil {
		t.Fatalf("%s: %v", c.Name, err)
	}
	ev := slices.Clone(c.Evidence)
	d, err := Decide(ev, c.AsOf, rs)
	if err != nil {
		t.Fatalf("%s: Decide: %v", c.Name, err)
	}
	v, _, _, err := Apply(nil, ev[0].EntityID, d, EngineActor)
	if err != nil {
		t.Fatalf("%s: initial Apply: %v", c.Name, err)
	}
	for i, tr := range c.Transitions {
		switch tr.Action {
		case "dispute":
			v, _, err = SetDisputed(v, true, tr.Actor, tr.Reason)
		case "clear_dispute":
			v, _, err = SetDisputed(v, false, tr.Actor, tr.Reason)
		case "revoke":
			v, _, err = SetStatus(v, Revoked, tr.Actor, tr.Reason)
		case "reinstate":
			v, _, err = SetStatus(v, Active, tr.Actor, tr.Reason)
		case "recompute":
			if tr.AsOf == nil {
				t.Fatalf("%s: transition %d (recompute) missing as_of", c.Name, i)
			}
			ev = append(ev, tr.Evidence...)
			d, err = Decide(ev, *tr.AsOf, rs)
			if err != nil {
				t.Fatalf("%s: transition %d Decide: %v", c.Name, i, err)
			}
			actor := tr.Actor
			if actor == "" {
				actor = EngineActor
			}
			v, _, _, err = Apply(&v, v.EntityID, d, actor)
		default:
			t.Fatalf("%s: transition %d unknown action %q", c.Name, i, tr.Action)
		}
		if err != nil {
			t.Fatalf("%s: transition %d (%s): %v", c.Name, i, tr.Action, err)
		}
	}

	got := replayWant{
		Level:       v.Level,
		RuleID:      v.RuleID,
		Category:    v.Category,
		EvidenceIDs: v.EvidenceIDs,
	}
	if len(c.Transitions) > 0 || c.Want.Status != "" || c.Want.PublicSignal != "" || c.Want.Disputed {
		pub, err := v.PublicSignal()
		if err != nil {
			t.Fatalf("%s: PublicSignal: %v", c.Name, err)
		}
		got.Status = v.Status
		got.Disputed = v.Disputed
		got.PublicSignal = pub
	}
	if c.Want.NeedsReview || (len(c.Transitions) > 0 && d.NeedsReview) {
		got.NeedsReview = d.NeedsReview
	}
	if c.Want.AsOf != nil {
		asOf := v.AsOf.UTC()
		got.AsOf = &asOf
	}
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s: marshal got: %v", c.Name, err)
	}
	return gotJSON, d
}

func TestReplayStoredVerdicts(t *testing.T) {
	raw, err := os.ReadFile("testdata/replay_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []replayCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 12 {
		t.Fatalf("expected at least 12 replay cases, got %d", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			want := c.Want
			if want.AsOf != nil {
				u := want.AsOf.UTC()
				want.AsOf = &u
			}
			wantJSON, err := json.Marshal(want)
			if err != nil {
				t.Fatalf("marshal want: %v", err)
			}
			gotJSON, d := runReplayCase(t, c)
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Fatalf("replay mismatch:\n got: %s\nwant: %s", gotJSON, wantJSON)
			}
			if len(c.Transitions) == 0 && !d.AsOf.Equal(c.AsOf) {
				t.Fatalf("as_of = %v; want %v", d.AsOf, c.AsOf)
			}
			// Re-running must produce byte-for-byte identical output.
			gotJSON2, _ := runReplayCase(t, c)
			if !bytes.Equal(gotJSON, gotJSON2) {
				t.Fatalf("non-deterministic replay:\nrun1: %s\nrun2: %s", gotJSON, gotJSON2)
			}
		})
	}
}

func TestAutomatedEvidenceCapsAtSuspicious(t *testing.T) {
	// Combine every automated detector across independent classes without
	// analyst confirmation: level must cap at suspicious, never malicious.
	automated := []evidence.Evidence{
		lookalike(1, at(0), nil),
		homeDomain(2, at(1)),
		flagsRisk(3, at(2)),
		{
			ID: 4, EntityID: 1, SourceKind: evidence.Heuristic,
			Detector: evidence.DetectorTrustlineSpam, Class: evidence.ClassOnchainPattern,
			Category: "trustline_spam", ObservedAt: at(3),
		},
		{
			ID: 5, EntityID: 1, SourceKind: evidence.Heuristic,
			Detector: evidence.DetectorAccountTakeover, Class: evidence.ClassOnchainPattern,
			Category: "account_takeover", ObservedAt: at(4),
		},
		{
			ID: 6, EntityID: 1, SourceKind: evidence.Scan,
			Detector: evidence.DetectorContractScan, Class: evidence.ClassScan,
			Category: "contract_scan", ObservedAt: at(5),
		},
		{
			ID: 7, EntityID: 1, SourceKind: evidence.Community,
			Detector: evidence.DetectorCommunityReport, Class: evidence.ClassCommunity,
			Category: "impersonation_asset", ObservedAt: at(6),
		},
	}

	d := mustDecide(t, automated, at(7))
	if d.Level != signal.Suspicious || d.RuleID != RuleAutomated || d.NeedsReview {
		t.Fatalf("combined automated evidence got %+v; want suspicious/%s", d, RuleAutomated)
	}

	// A curated note without an explicit confirmation still caps at suspicious.
	curatedNote := evidence.Evidence{
		ID: 8, EntityID: 1, SourceKind: evidence.Curated,
		Detector: evidence.DetectorCurated, Class: evidence.ClassHuman,
		Category: "impersonation_asset", ObservedAt: at(7),
	}
	dNote := mustDecide(t, append(slices.Clone(automated), curatedNote), at(8))
	if dNote.Level != signal.Suspicious || dNote.RuleID != RuleAutomated {
		t.Fatalf("automated + unconfirmed curated note got %+v; want suspicious/%s", dNote, RuleAutomated)
	}

	// Adding human confirmation alongside >=1 automated evidence item allows malicious.
	withHuman := append(slices.Clone(automated), confirm(9, at(8), signal.Malicious))
	dMal := mustDecide(t, withHuman, at(9))
	if dMal.Level != signal.Malicious || dMal.RuleID != RuleHumanConfirmed || dMal.NeedsReview {
		t.Fatalf("automated + human confirmation got %+v; want malicious/%s", dMal, RuleHumanConfirmed)
	}

	// Single automated evidence item + human confirmation also allows malicious.
	singleWithHuman := []evidence.Evidence{
		lookalike(10, at(0), nil),
		confirm(11, at(1), signal.Malicious),
	}
	dSingle := mustDecide(t, singleWithHuman, at(2))
	if dSingle.Level != signal.Malicious || dSingle.RuleID != RuleHumanConfirmed {
		t.Fatalf("single evidence + human confirmation got %+v; want malicious/%s", dSingle, RuleHumanConfirmed)
	}

	// Ruleset validation rejects any non-curated source configured above suspicious.
	for _, tc := range []struct {
		name   string
		source evidence.SourceKind
		class  evidence.Class
		det    string
	}{
		{"heuristic", evidence.Heuristic, evidence.ClassOnchainPattern, evidence.DetectorAssetLookalike},
		{"scan", evidence.Scan, evidence.ClassScan, evidence.DetectorContractScan},
		{"community", evidence.Community, evidence.ClassCommunity, evidence.DetectorCommunityReport},
	} {
		rs := Ruleset{
			Version: "2026.10.99",
			Detectors: map[string]DetectorRule{
				tc.det: {Class: tc.class, Source: tc.source, MaxAlone: signal.Malicious},
			},
		}
		if err := rs.Validate(); err == nil {
			t.Errorf("ruleset with %s MaxAlone=malicious was accepted", tc.name)
		}
	}
}

func TestNoVerdictWithoutEvidence(t *testing.T) {
	// Empty evidence slices (nil and non-nil empty) are rejected by Decide.
	for name, ev := range map[string][]evidence.Evidence{
		"nil":   nil,
		"empty": {},
	} {
		d, err := Decide(ev, at(1), V1)
		if !errors.Is(err, ErrNoEvidence) {
			t.Errorf("Decide(%s): err = %v; want ErrNoEvidence", name, err)
		}
		if d.Level != "" || len(d.EvidenceIDs) != 0 {
			t.Errorf("Decide(%s) returned non-zero decision: %+v", name, d)
		}
	}

	// Persisting or transitioning to any verdict level with 0 evidence is rejected.
	levels := []signal.Internal{signal.Unknown, signal.Benign, signal.Suspicious, signal.Malicious}
	actors := []string{EngineActor, "analyst-1"}
	for _, target := range levels {
		for _, actor := range actors {
			for _, emptyIDs := range [][]int64{nil, {}} {
				ruleID := RuleAutomated
				if target == signal.Malicious || target == signal.Benign {
					ruleID = RuleHumanConfirmed
				} else if target == signal.Unknown {
					ruleID = RuleNoActiveEvidence
				}
				d := Decision{
					Level:          target,
					RuleID:         ruleID,
					AsOf:           at(1),
					RulesetVersion: V1.Version,
					EvidenceIDs:    emptyIDs,
				}
				if _, _, _, err := Apply(nil, 1, d, actor); !errors.Is(err, ErrNoEvidence) {
					t.Errorf("Apply(nil -> %s, actor=%s, len=%d): err = %v; want ErrNoEvidence",
						target, actor, len(emptyIDs), err)
				}
				// Transitions from every starting level to every target level with 0 evidence fail.
				for _, start := range levels {
					prev := Verdict{
						ID:             10,
						EntityID:       1,
						Level:          start,
						Status:         Active,
						RuleID:         RuleAutomated,
						RulesetVersion: V1.Version,
						AsOf:           at(0),
						EvidenceIDs:    []int64{1},
					}
					if _, _, _, err := Apply(&prev, 1, d, actor); !errors.Is(err, ErrNoEvidence) {
						t.Errorf("Apply(%s -> %s, actor=%s, len=%d): err = %v; want ErrNoEvidence",
							start, target, actor, len(emptyIDs), err)
					}
				}
			}
		}

		// Reinstating/activating a verdict with 0 evidence is rejected.
		for _, emptyIDs := range [][]int64{nil, {}} {
			revoked := Verdict{
				ID:             11,
				EntityID:       1,
				Level:          target,
				Status:         Revoked,
				RuleID:         RuleHumanConfirmed,
				RulesetVersion: V1.Version,
				AsOf:           at(1),
				EvidenceIDs:    emptyIDs,
			}
			if _, _, err := SetStatus(revoked, Active, "analyst-1", "attempt activate without evidence"); !errors.Is(err, ErrNoEvidence) {
				t.Errorf("SetStatus(Revoked -> Active, level=%s, len=%d): err = %v; want ErrNoEvidence",
					target, len(emptyIDs), err)
			}
		}
	}

	// Stored evidence that has no active rows at as_of resolves to unknown (never suspicious/malicious).
	expiring := lookalike(1, at(0), ptr(at(2)))
	dExpired := mustDecide(t, []evidence.Evidence{expiring}, at(2))
	if dExpired.Level != signal.Unknown || dExpired.RuleID != RuleNoActiveEvidence {
		t.Fatalf("all-expired evidence got %+v; want unknown/%s", dExpired, RuleNoActiveEvidence)
	}

	// Valid level transitions when backed by stored evidence:
	// unknown (expired) -> suspicious -> malicious -> benign -> unknown (all expired).
	v, _, changed, err := Apply(nil, 1, dExpired, EngineActor)
	if err != nil || !changed || v.Level != signal.Unknown {
		t.Fatalf("initial unknown verdict: v=%+v changed=%v err=%v", v, changed, err)
	}
	ev := []evidence.Evidence{expiring, lookalike(2, at(3), ptr(at(10)))}
	v, _, changed, err = Apply(&v, 1, mustDecide(t, ev, at(4)), EngineActor)
	if err != nil || !changed || v.Level != signal.Suspicious {
		t.Fatalf("unknown -> suspicious: v=%+v changed=%v err=%v", v, changed, err)
	}
	cMal := confirm(3, at(5), signal.Malicious)
	cMal.ExpiresAt = ptr(at(10))
	ev = append(ev, cMal)
	v, _, changed, err = Apply(&v, 1, mustDecide(t, ev, at(6)), "analyst-1")
	if err != nil || !changed || v.Level != signal.Malicious {
		t.Fatalf("suspicious -> malicious: v=%+v changed=%v err=%v", v, changed, err)
	}
	cBen := confirm(4, at(7), signal.Benign)
	cBen.ExpiresAt = ptr(at(10))
	ev = append(ev, cBen)
	v, _, changed, err = Apply(&v, 1, mustDecide(t, ev, at(8)), "analyst-1")
	if err != nil || !changed || v.Level != signal.Benign {
		t.Fatalf("malicious -> benign: v=%+v changed=%v err=%v", v, changed, err)
	}
	v, _, changed, err = Apply(&v, 1, mustDecide(t, ev, at(10)), EngineActor)
	if err != nil || !changed || v.Level != signal.Unknown || v.RuleID != RuleNoActiveEvidence {
		t.Fatalf("benign -> unknown on expiry: v=%+v changed=%v err=%v", v, changed, err)
	}
}

func TestEvidenceExpiryBoundaries(t *testing.T) {
	exp := at(10)
	ev := []evidence.Evidence{lookalike(1, at(0), ptr(exp))}

	// Check as_of < expires_at, as_of == expires_at, and as_of > expires_at
	// including 1-nanosecond boundaries and non-UTC timezone representations.
	cet := time.FixedZone("CET", 2*3600)
	cases := []struct {
		name     string
		asOf     time.Time
		wantLvl  signal.Internal
		wantRule string
		wantCat  string
	}{
		{"well before expiry", exp.Add(-time.Hour), signal.Suspicious, RuleAutomated, "impersonation_asset"},
		{"1ns before expiry", exp.Add(-time.Nanosecond), signal.Suspicious, RuleAutomated, "impersonation_asset"},
		{"1ns before expiry non-UTC", exp.Add(-time.Nanosecond).In(cet), signal.Suspicious, RuleAutomated, "impersonation_asset"},
		{"exactly at expiry", exp, signal.Unknown, RuleNoActiveEvidence, ""},
		{"exactly at expiry non-UTC", exp.In(cet), signal.Unknown, RuleNoActiveEvidence, ""},
		{"1ns after expiry", exp.Add(time.Nanosecond), signal.Unknown, RuleNoActiveEvidence, ""},
		{"well after expiry", exp.Add(time.Hour), signal.Unknown, RuleNoActiveEvidence, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := mustDecide(t, ev, tc.asOf)
			if d.Level != tc.wantLvl || d.RuleID != tc.wantRule || d.Category != tc.wantCat {
				t.Fatalf("Decide(as_of=%v) = %+v; want level=%s rule=%s cat=%q",
					tc.asOf, d, tc.wantLvl, tc.wantRule, tc.wantCat)
			}
			if !slices.Equal(d.EvidenceIDs, []int64{1}) {
				t.Fatalf("EvidenceIDs = %v; want [1]", d.EvidenceIDs)
			}
		})
	}

	// Expired human confirmation is excluded at as_of == expires_at and > expires_at,
	// falling back to active automated evidence.
	humanExp := confirm(2, at(1), signal.Malicious)
	humanExp.ExpiresAt = ptr(exp)
	mixed := []evidence.Evidence{lookalike(1, at(0), nil), humanExp}

	if d := mustDecide(t, mixed, exp.Add(-time.Nanosecond)); d.Level != signal.Malicious || d.RuleID != RuleHumanConfirmed {
		t.Fatalf("as_of < expires_at (mixed): got %+v; want malicious/%s", d, RuleHumanConfirmed)
	}
	for _, asOf := range []time.Time{exp, exp.Add(time.Nanosecond)} {
		if d := mustDecide(t, mixed, asOf); d.Level != signal.Suspicious || d.RuleID != RuleAutomated {
			t.Fatalf("as_of=%v (mixed): got %+v; want suspicious/%s", asOf, d, RuleAutomated)
		}
	}

	// Wall-clock independence: calling with the same as_of at different wall-clock
	// times produces byte-for-byte identical output (even for past or far-future as_of).
	for _, fixedAsOf := range []time.Time{
		exp.Add(-time.Second),
		exp,
		time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		d1 := mustDecide(t, mixed, fixedAsOf)
		time.Sleep(10 * time.Millisecond)
		d2 := mustDecide(t, mixed, fixedAsOf)
		b1, err := json.Marshal(d1)
		if err != nil {
			t.Fatalf("marshal d1: %v", err)
		}
		b2, err := json.Marshal(d2)
		if err != nil {
			t.Fatalf("marshal d2: %v", err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("wall-clock affected Decide(as_of=%v):\nfirst:  %s\nsecond: %s", fixedAsOf, b1, b2)
		}
	}
}

func TestConsistentDoesNotOverrideConfirmedMalicious(t *testing.T) {
	// Entity starts with look-alike + home-domain mismatch and an active
	// human-confirmed malicious verdict.
	mismatch := homeDomain(2, at(0))
	mismatch.ExpiresAt = ptr(at(3))
	baseEv := []evidence.Evidence{
		lookalike(1, at(0), nil),
		mismatch,
		confirm(3, at(1), signal.Malicious),
	}
	d0 := mustDecide(t, baseEv, at(2))
	v, _, changed, err := Apply(nil, 1, d0, EngineActor)
	if err != nil || !changed || v.Status != Active || v.Level != signal.Malicious {
		t.Fatalf("initial verdict = %+v changed=%v err=%v", v, changed, err)
	}

	// Later, the attacker publishes a matching stellar.toml: the old mismatch
	// expires and even an automated benign/consistent domain observation cannot
	// clear or lower the human-confirmed malicious verdict.
	rsWithConsistentDomain := Ruleset{
		Version:   "2026.10.2",
		Detectors: make(map[string]DetectorRule, len(V1.Detectors)+1),
	}
	for k, rule := range V1.Detectors {
		rsWithConsistentDomain.Detectors[k] = rule
	}
	rsWithConsistentDomain.Detectors["D-HOMEDOMAIN-CONSISTENT"] = DetectorRule{
		Class:    evidence.ClassDomain,
		Source:   evidence.Heuristic,
		MaxAlone: signal.Benign,
	}

	consistentObs := evidence.Evidence{
		ID:         4,
		EntityID:   1,
		SourceKind: evidence.Heuristic,
		Detector:   "D-HOMEDOMAIN-CONSISTENT",
		Class:      evidence.ClassDomain,
		Category:   "home_domain_consistent",
		ObservedAt: at(4),
	}
	evAfter := append(slices.Clone(baseEv), consistentObs)
	d1, err := Decide(evAfter, at(5), rsWithConsistentDomain)
	if err != nil {
		t.Fatalf("Decide with consistent observation: %v", err)
	}
	if d1.Level != signal.Malicious || d1.RuleID != RuleHumanConfirmed || d1.NeedsReview {
		t.Fatalf("consistent observation altered confirmed malicious decision: %+v", d1)
	}
	vAfter, _, _, err := Apply(&v, 1, d1, EngineActor)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if vAfter.Status != Active || vAfter.Level != signal.Malicious {
		t.Fatalf("verdict after consistent observation = %+v; want active malicious", vAfter)
	}

	// Spoofing a human-confirmation level on a heuristic domain row fails loud.
	spoofed := homeDomain(5, at(4))
	spoofed.ConfirmedLevel = signal.Benign
	spoofed.ConfirmedBy = "attacker"
	if _, err := Decide(append(slices.Clone(baseEv), spoofed), at(5), V1); err == nil {
		t.Fatal("heuristic domain row carrying ConfirmedLevel=benign was accepted")
	}

	// Only explicit human revocation changes the active verdict.
	if _, _, err := SetStatus(vAfter, Revoked, EngineActor, "auto"); err == nil {
		t.Fatal("engine was allowed to revoke confirmed malicious verdict")
	}
	revoked, ev, err := SetStatus(vAfter, Revoked, "analyst-1", "explicit review revocation")
	if err != nil {
		t.Fatalf("human SetStatus(Revoked): %v", err)
	}
	if revoked.Status != Revoked || ev.From.Status != Active || ev.To.Status != Revoked || ev.Actor != "analyst-1" {
		t.Fatalf("revoked = %+v, ev = %+v", revoked, ev)
	}
	pub, err := revoked.PublicSignal()
	if err != nil || pub != signal.NoSignals {
		t.Fatalf("revoked PublicSignal = %q, %v; want %q", pub, err, signal.NoSignals)
	}
}

func TestDiffRulesets(t *testing.T) {
	cloneDetectors := func(src map[string]DetectorRule) map[string]DetectorRule {
		dst := make(map[string]DetectorRule, len(src))
		for k, v := range src {
			dst[k] = v
		}
		return dst
	}
	forEntity := func(ev evidence.Evidence, entityID int64) evidence.Evidence {
		ev.EntityID = entityID
		return ev
	}
	trustlineSpam := func(id, entityID int64, observed time.Time) evidence.Evidence {
		return evidence.Evidence{
			ID: id, EntityID: entityID, SourceKind: evidence.Heuristic,
			Detector: evidence.DetectorTrustlineSpam, Class: evidence.ClassOnchainPattern,
			Category: "trustline_spam", ObservedAt: observed,
		}
	}

	// Candidate ruleset vB:
	// - promotes D-FLAGS-RISK from informational (unknown) to suspicious
	// - demotes D-TRUSTLINE-SPAM from suspicious to informational (unknown)
	vB := Ruleset{
		Version:   "2026.11.1",
		Detectors: cloneDetectors(V1.Detectors),
	}
	vB.Detectors[evidence.DetectorFlagsRisk] = DetectorRule{
		Class: evidence.ClassOnchainPattern, Source: evidence.Heuristic, MaxAlone: signal.Suspicious,
	}
	vB.Detectors[evidence.DetectorTrustlineSpam] = DetectorRule{
		Class: evidence.ClassOnchainPattern, Source: evidence.Heuristic, MaxAlone: signal.Unknown, Informational: true,
	}

	// Deliberately unordered EntityIDs to verify deterministic sorted output.
	cases := []ReplayCase{
		// Entity 40: benign human confirmation + newer flagsRisk -> benign in V1, suspicious in vB (changed).
		{
			EntityID: 40,
			AsOf:     at(5),
			Evidence: []evidence.Evidence{
				forEntity(confirm(1, at(1), signal.Benign), 40),
				forEntity(flagsRisk(2, at(2)), 40),
			},
		},
		// Entity 10: flagsRisk only -> unknown in V1, suspicious in vB (added).
		{
			EntityID: 10,
			AsOf:     at(5),
			Evidence: []evidence.Evidence{forEntity(flagsRisk(3, at(1)), 10)},
		},
		// Entity 30: lookalike only -> suspicious in both (unchanged).
		{
			EntityID: 30,
			AsOf:     at(5),
			Evidence: []evidence.Evidence{forEntity(lookalike(4, at(1), nil), 30)},
		},
		// Entity 20: trustlineSpam only -> suspicious in V1, unknown in vB (removed).
		{
			EntityID: 20,
			AsOf:     at(5),
			Evidence: []evidence.Evidence{trustlineSpam(5, 20, at(1))},
		},
	}

	// Zero-diff scenario: comparing V1 against V1.
	zero, err := DiffRulesets(cases, V1, V1)
	if err != nil {
		t.Fatalf("DiffRulesets(V1, V1): %v", err)
	}
	if zero.VersionA != V1.Version || zero.VersionB != V1.Version ||
		zero.Evaluated != 4 || zero.Added != 0 || zero.Removed != 0 || zero.Changed != 0 || zero.Unchanged != 4 ||
		len(zero.Diffs) != 0 {
		t.Fatalf("zero diff = %+v", zero)
	}

	// Changed-diff scenario: V1 -> vB.
	got, err := DiffRulesets(cases, V1, vB)
	if err != nil {
		t.Fatalf("DiffRulesets(V1, vB): %v", err)
	}
	if got.VersionA != V1.Version || got.VersionB != vB.Version ||
		got.Evaluated != 4 || got.Added != 1 || got.Removed != 1 || got.Changed != 1 || got.Unchanged != 1 {
		t.Fatalf("counts = %+v; want eval=4 added=1 removed=1 changed=1 unchanged=1", got)
	}
	wantDiffs := []EntityDiff{
		{EntityID: 10, Kind: DiffAdded, FromLevel: signal.Unknown, ToLevel: signal.Suspicious, FromRule: RuleInformationalAll, ToRule: RuleAutomated},
		{EntityID: 20, Kind: DiffRemoved, FromLevel: signal.Suspicious, ToLevel: signal.Unknown, FromRule: RuleAutomated, ToRule: RuleInformationalAll},
		{EntityID: 40, Kind: DiffChanged, FromLevel: signal.Benign, ToLevel: signal.Suspicious, FromRule: RuleHumanConfirmed, ToRule: RuleHumanSuperseded},
	}
	if !slices.Equal(got.Diffs, wantDiffs) {
		t.Fatalf("diffs = %+v\nwant  = %+v", got.Diffs, wantDiffs)
	}

	// Determinism: reversing input order yields identical sorted output.
	rev := slices.Clone(cases)
	slices.Reverse(rev)
	gotRev, err := DiffRulesets(rev, V1, vB)
	if err != nil {
		t.Fatalf("DiffRulesets reversed: %v", err)
	}
	if !slices.Equal(got.Diffs, gotRev.Diffs) || got.Added != gotRev.Added || got.Removed != gotRev.Removed || got.Changed != gotRev.Changed {
		t.Fatalf("input order affected diff: %+v vs %+v", got, gotRev)
	}

	// Hostile / invalid inputs fail loud.
	if _, err := DiffRulesets(cases, Ruleset{}, vB); err == nil {
		t.Error("invalid vA accepted")
	}
	if _, err := DiffRulesets(cases, V1, Ruleset{}); err == nil {
		t.Error("invalid vB accepted")
	}
	dup := []ReplayCase{cases[1], cases[1]}
	if _, err := DiffRulesets(dup, V1, vB); err == nil {
		t.Error("duplicate entity case accepted")
	}
	mismatch := ReplayCase{EntityID: 99, AsOf: at(5), Evidence: []evidence.Evidence{forEntity(lookalike(1, at(1), nil), 10)}}
	if _, err := DiffRulesets([]ReplayCase{mismatch}, V1, vB); err == nil {
		t.Error("entity id mismatch accepted")
	}
}

// TestNoWallClockInVerdictLogic enforces AGENTS.md §3.7 statically: no
// non-test file in internal/verdict may call time.Now, under any import
// name. Rule and verdict logic take as_of as a parameter instead.
func TestNoWallClockInVerdictLogic(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		timeNames := map[string]bool{}
		for _, imp := range f.Imports {
			if imp.Path.Value != `"time"` {
				continue
			}
			local := "time"
			if imp.Name != nil {
				local = imp.Name.Name
			}
			if local == "." {
				t.Errorf("%s: dot-imports \"time\"; import it by name so the wall-clock check can see time.Now", name)
				continue
			}
			timeNames[local] = true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Now" {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && timeNames[id.Name] {
				t.Errorf("%s: %s.Now is used in verdict logic; read no wall clock here, take as_of as a parameter (AGENTS.md §3.7: same evidence, as_of and ruleset must give the same verdict)",
					fset.Position(sel.Pos()), id.Name)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no non-test .go files found in internal/verdict")
	}
}

func TestVerdictPermutationInvariance(t *testing.T) {
	// Generate all n! permutations of a slice without mutating the source.
	var permute func(items []evidence.Evidence, yield func([]evidence.Evidence))
	permute = func(items []evidence.Evidence, yield func([]evidence.Evidence)) {
		buf := slices.Clone(items)
		var gen func(k int)
		gen = func(k int) {
			if k == 1 {
				yield(slices.Clone(buf))
				return
			}
			gen(k - 1)
			for i := 0; i < k-1; i++ {
				if k%2 == 0 {
					buf[i], buf[k-1] = buf[k-1], buf[i]
				} else {
					buf[0], buf[k-1] = buf[k-1], buf[0]
				}
				gen(k - 1)
			}
		}
		gen(len(buf))
	}

	communityReport := evidence.Evidence{
		ID: 6, EntityID: 1, SourceKind: evidence.Community,
		Detector: evidence.DetectorCommunityReport, Class: evidence.ClassCommunity,
		Category: "impersonation_asset", ObservedAt: at(2),
	}

	scenarios := []struct {
		name     string
		asOf     time.Time
		evidence []evidence.Evidence
	}{
		{
			name: "mixed_benign_superseded_same_timestamp_expired_informational",
			asOf: at(4),
			evidence: []evidence.Evidence{
				confirm(1, at(1), signal.Benign),
				lookalike(2, at(2), nil),
				homeDomain(3, at(2)), // same timestamp as ID 2; tie-broken by ID
				flagsRisk(4, at(3)),
				lookalike(5, at(0), ptr(at(2))), // expired at asOf
			},
		},
		{
			name: "mixed_malicious_and_benign_confirmations_with_automated",
			asOf: at(5),
			evidence: []evidence.Evidence{
				lookalike(1, at(0), nil),
				confirm(2, at(1), signal.Benign),
				confirm(3, at(2), signal.Malicious),
				homeDomain(4, at(3)),
				flagsRisk(5, at(4)),
			},
		},
		{
			name: "mixed_automated_community_informational_and_future",
			asOf: at(3),
			evidence: []evidence.Evidence{
				lookalike(1, at(1), nil),
				homeDomain(2, at(2)),
				flagsRisk(3, at(2)),
				communityReport,
				confirm(7, at(5), signal.Malicious), // observed after asOf
			},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			want := mustDecide(t, sc.evidence, sc.asOf)
			if !slices.IsSorted(want.EvidenceIDs) {
				t.Fatalf("baseline EvidenceIDs not sorted: %v", want.EvidenceIDs)
			}
			count := 0
			permute(sc.evidence, func(perm []evidence.Evidence) {
				count++
				got := mustDecide(t, perm, sc.asOf)
				if got.Level != want.Level ||
					got.RuleID != want.RuleID ||
					got.Category != want.Category ||
					got.NeedsReview != want.NeedsReview ||
					got.RulesetVersion != want.RulesetVersion ||
					!got.AsOf.Equal(want.AsOf) ||
					!slices.Equal(got.EvidenceIDs, want.EvidenceIDs) {
					t.Fatalf("permutation #%d diverged:\ngot  = %+v\nwant = %+v", count, got, want)
				}
			})
			// 5! = 120 permutations per scenario.
			if count != 120 {
				t.Fatalf("tested %d permutations; want 120", count)
			}
		})
	}
}

func TestVerdictRulesetVersionDispatch(t *testing.T) {
	// Registry map lists supported versions and every registered ruleset is valid.
	versions := SupportedRulesetVersions()
	if !slices.Contains(versions, V1.Version) {
		t.Fatalf("SupportedRulesetVersions() = %v; missing %q", versions, V1.Version)
	}
	if len(versions) != len(rulesets) {
		t.Fatalf("SupportedRulesetVersions() len = %d; registry len = %d", len(versions), len(rulesets))
	}
	for ver, rs := range rulesets {
		if rs.Version != ver {
			t.Errorf("registry key %q != ruleset version %q", ver, rs.Version)
		}
		if err := rs.Validate(); err != nil {
			t.Errorf("registered ruleset %q invalid: %v", ver, err)
		}
	}

	// Current supported version dispatches cleanly and reproduces Decide(V1).
	ev := []evidence.Evidence{lookalike(1, at(0), nil), homeDomain(2, at(1))}
	rs, err := Lookup(V1.Version)
	if err != nil {
		t.Fatalf("Lookup(%q): %v", V1.Version, err)
	}
	if rs.Version != V1.Version || len(rs.Detectors) != len(V1.Detectors) {
		t.Fatalf("Lookup(%q) returned %+v", V1.Version, rs)
	}
	want := mustDecide(t, ev, at(2))
	got, err := Replay(ev, at(2), V1.Version)
	if err != nil {
		t.Fatalf("Replay(%q): %v", V1.Version, err)
	}
	if got.Level != want.Level || got.RuleID != want.RuleID || got.Category != want.Category ||
		got.RulesetVersion != V1.Version || !slices.Equal(got.EvidenceIDs, want.EvidenceIDs) {
		t.Fatalf("Replay(%q) = %+v; want %+v", V1.Version, got, want)
	}

	// Mutating the returned copy must not corrupt the registry.
	delete(rs.Detectors, evidence.DetectorAssetLookalike)
	fresh, err := Lookup(V1.Version)
	if err != nil {
		t.Fatalf("second Lookup(%q): %v", V1.Version, err)
	}
	if _, ok := fresh.Detectors[evidence.DetectorAssetLookalike]; !ok {
		t.Fatal("mutating Lookup result corrupted registry")
	}

	// Unknown, older, future, and malformed versions fail explicitly with
	// ErrUnsupportedRulesetVersion instead of silently applying V1.
	unknownVersions := []string{
		"",
		"2025.01.1",
		"2026.09.1",
		"2026.10.0",
		"2026.10.2",
		"2099.12.1",
		"v1",
		V1.Version + " ",
	}
	for _, ver := range unknownVersions {
		if _, err := Lookup(ver); !errors.Is(err, ErrUnsupportedRulesetVersion) {
			t.Errorf("Lookup(%q) err = %v; want ErrUnsupportedRulesetVersion", ver, err)
		}
		if _, err := Replay(ev, at(2), ver); !errors.Is(err, ErrUnsupportedRulesetVersion) {
			t.Errorf("Replay(%q) err = %v; want ErrUnsupportedRulesetVersion", ver, err)
		}
	}
}
