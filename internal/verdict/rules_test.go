package verdict

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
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

// Replay: stored (evidence, as_of, ruleset_version) reproduce stored verdicts.
type replayCase struct {
	Name           string              `json:"name"`
	RulesetVersion string              `json:"ruleset_version"`
	AsOf           time.Time           `json:"as_of"`
	Evidence       []evidence.Evidence `json:"evidence"`
	Want           struct {
		Level       signal.Internal `json:"level"`
		RuleID      string          `json:"rule_id"`
		Category    string          `json:"category"`
		EvidenceIDs []int64         `json:"evidence_ids"`
	} `json:"want"`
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
	if len(cases) == 0 {
		t.Fatal("no replay cases")
	}
	for _, c := range cases {
		rs, err := Lookup(c.RulesetVersion)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		d, err := Decide(c.Evidence, c.AsOf, rs)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if d.Level != c.Want.Level || d.RuleID != c.Want.RuleID || d.Category != c.Want.Category ||
			!slices.Equal(d.EvidenceIDs, c.Want.EvidenceIDs) || !d.AsOf.Equal(c.AsOf) {
			t.Errorf("%s: replay got %+v, stored %+v", c.Name, d, c.Want)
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
