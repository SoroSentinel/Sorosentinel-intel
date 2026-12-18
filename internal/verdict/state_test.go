package verdict

import (
	"slices"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

func TestApplyCreatesActiveVerdict(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{lookalike(1, at(0), nil)}, at(1))
	v, ev, changed, err := Apply(nil, 1, d, EngineActor)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if v.Status != Active || v.Disputed || v.Level != signal.Suspicious || ev.From != nil || ev.To.Level != signal.Suspicious {
		t.Fatalf("got %+v / %+v", v, ev)
	}
}

func TestApplyUnchangedWritesNothing(t *testing.T) {
	ev := []evidence.Evidence{lookalike(1, at(0), nil)}
	v, _, _, _ := Apply(nil, 1, mustDecide(t, ev, at(1)), EngineActor)
	next, _, changed, err := Apply(&v, 1, mustDecide(t, ev, at(5)), EngineActor)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if !next.AsOf.Equal(at(1)) {
		t.Fatal("unchanged recompute must keep the stored as_of so it still replays")
	}
}

func TestDisputedFlagSurvivesRecompute(t *testing.T) {
	ev := []evidence.Evidence{lookalike(1, at(0), nil)}
	v, _, _, _ := Apply(nil, 1, mustDecide(t, ev, at(1)), EngineActor)
	if _, _, err := SetDisputed(v, true, EngineActor, ""); err == nil {
		t.Fatal("engine set a dispute")
	}
	v, e, err := SetDisputed(v, true, "analyst-1", "ticket 42")
	if err != nil || !v.Disputed || e.From.Disputed || !e.To.Disputed {
		t.Fatalf("SetDisputed: %+v %+v %v", v, e, err)
	}
	if v.Level != signal.Suspicious {
		t.Fatal("dispute changed the level")
	}
	// New evidence changes the decision; the dispute flag stays.
	ev = append(ev, homeDomain(2, at(2)))
	next, _, changed, err := Apply(&v, 1, mustDecide(t, ev, at(3)), EngineActor)
	if err != nil || !changed || !next.Disputed {
		t.Fatalf("disputed lost on recompute: %+v changed=%v err=%v", next, changed, err)
	}
}

func TestRevokedSticksUntilAnalystReinstates(t *testing.T) {
	ev := []evidence.Evidence{lookalike(1, at(0), nil)}
	v, _, _, _ := Apply(nil, 1, mustDecide(t, ev, at(1)), EngineActor)
	v, _, err := SetStatus(v, Revoked, "analyst-1", "overturned")
	if err != nil || v.Status != Revoked {
		t.Fatal(err)
	}
	ev = append(ev, homeDomain(2, at(2)))
	next, _, _, _ := Apply(&v, 1, mustDecide(t, ev, at(3)), EngineActor)
	if next.Status != Revoked {
		t.Fatal("recompute reinstated a revoked verdict")
	}
	if _, _, err := SetStatus(next, "expired", "analyst-1", ""); err == nil {
		t.Fatal("unknown status accepted")
	}
	next, _, _ = SetStatus(next, Active, "analyst-1", "reinstated")
	if next.Status != Active {
		t.Fatal("reinstate failed")
	}
}

func TestNeedsReviewRecordedOnEvent(t *testing.T) {
	d := mustDecide(t, []evidence.Evidence{confirm(1, at(0), signal.Benign), lookalike(2, at(1), nil)}, at(2))
	_, e, _, _ := Apply(nil, 1, d, EngineActor)
	if e.Reason != "needs_review" {
		t.Fatalf("reason %q", e.Reason)
	}
}

func TestSuppressedEvidencePreventsReflagLoop(t *testing.T) {
	const (
		fpSuppressed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		fpDistinct   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	first := lookalike(1, at(0), nil)
	first.Fingerprint = fpSuppressed

	// Initial detector pass raises the verdict to suspicious (public: caution).
	d1 := mustDecide(t, []evidence.Evidence{first}, at(1))
	v, _, changed, err := Apply(nil, 1, d1, EngineActor)
	if err != nil || !changed || v.Level != signal.Suspicious {
		t.Fatalf("initial apply: v=%+v changed=%v err=%v", v, changed, err)
	}

	// Only analysts with a non-empty reason and non-empty fingerprints may suppress.
	if _, _, err := SuppressFingerprints(v, []string{fpSuppressed}, EngineActor, "auto"); err == nil {
		t.Fatal("engine was allowed to suppress fingerprint")
	}
	if _, _, err := SuppressFingerprints(v, []string{fpSuppressed}, "analyst-1", ""); err == nil {
		t.Fatal("empty suppression reason was accepted")
	}
	if _, _, err := SuppressFingerprints(v, nil, "analyst-1", "overturned"); err == nil {
		t.Fatal("empty fingerprint list was accepted")
	}
	if _, _, err := SuppressFingerprints(v, []string{""}, "analyst-1", "overturned"); err == nil {
		t.Fatal("empty fingerprint string was accepted")
	}

	// Analyst overturns the dispute and suppresses the evidence fingerprint.
	v, _, err = SetDisputed(v, true, "analyst-1", "dispute opened")
	if err != nil {
		t.Fatalf("SetDisputed(true): %v", err)
	}
	const suppressReason = "dispute overturned: verified issuer"
	v, auditEv, err := SuppressFingerprints(v, []string{fpSuppressed}, "analyst-1", suppressReason)
	if err != nil {
		t.Fatalf("SuppressFingerprints: %v", err)
	}
	if auditEv.Actor != "analyst-1" || auditEv.Reason != suppressReason {
		t.Fatalf("audit event actor/reason = (%q, %q), want (%q, %q)", auditEv.Actor, auditEv.Reason, "analyst-1", suppressReason)
	}
	if len(auditEv.From.SuppressedFingerprints) != 0 || !slices.Equal(auditEv.To.SuppressedFingerprints, []string{fpSuppressed}) {
		t.Fatalf("audit event fingerprints from=%v to=%v", auditEv.From.SuppressedFingerprints, auditEv.To.SuppressedFingerprints)
	}
	v, _, err = SetDisputed(v, false, "analyst-1", "dispute resolved")
	if err != nil {
		t.Fatalf("SetDisputed(false): %v", err)
	}

	// Next detector pass re-emits the same observation (new row ID and timestamp,
	// same suppressed fingerprint). Recomputation must ignore it and not re-flag.
	reemitted := lookalike(2, at(2), nil)
	reemitted.Fingerprint = fpSuppressed
	ev := []evidence.Evidence{first, reemitted}

	d2, err := DecideWithSuppressed(ev, at(3), V1, v.SuppressedFingerprints)
	if err != nil {
		t.Fatalf("DecideWithSuppressed (suppressed only): %v", err)
	}
	if d2.Level != signal.Unknown || d2.RuleID != RuleNoActiveEvidence {
		t.Fatalf("suppressed evidence re-triggered verdict: %+v", d2)
	}
	if !slices.Equal(d2.EvidenceIDs, []int64{1, 2}) {
		t.Fatalf("considered evidence IDs = %v, want [1 2]", d2.EvidenceIDs)
	}
	v, _, changed, err = Apply(&v, 1, d2, EngineActor)
	if err != nil || !changed || v.Level != signal.Unknown {
		t.Fatalf("apply after suppression: v=%+v changed=%v err=%v", v, changed, err)
	}
	if !slices.Equal(v.SuppressedFingerprints, []string{fpSuppressed}) {
		t.Fatalf("Apply lost suppressed fingerprints: %v", v.SuppressedFingerprints)
	}

	// Even with a human benign confirmation, a newer re-emitted row with the
	// suppressed fingerprint must not trigger NeedsReview or supersede benign.
	benignConfirm := confirm(3, at(3), signal.Benign)
	reemittedLater := lookalike(4, at(4), nil)
	reemittedLater.Fingerprint = fpSuppressed
	evWithHuman := append(slices.Clone(ev), benignConfirm, reemittedLater)

	d3, err := DecideWithSuppressed(evWithHuman, at(5), V1, v.SuppressedFingerprints)
	if err != nil {
		t.Fatalf("DecideWithSuppressed (human benign + suppressed): %v", err)
	}
	if d3.Level != signal.Benign || d3.RuleID != RuleHumanConfirmed || d3.NeedsReview {
		t.Fatalf("suppressed evidence superseded human benign: %+v", d3)
	}

	// A new distinct evidence fingerprint must still evaluate normally and flag.
	distinct := homeDomain(5, at(6))
	distinct.Fingerprint = fpDistinct
	evWithDistinct := append(slices.Clone(ev), distinct)

	d4, err := DecideWithSuppressed(evWithDistinct, at(7), V1, v.SuppressedFingerprints)
	if err != nil {
		t.Fatalf("DecideWithSuppressed (distinct): %v", err)
	}
	if d4.Level != signal.Suspicious || d4.RuleID != RuleAutomated || d4.Category != "home_domain_mismatch" {
		t.Fatalf("distinct evidence did not evaluate normally: %+v", d4)
	}
	v, _, changed, err = Apply(&v, 1, d4, EngineActor)
	if err != nil || !changed || v.Level != signal.Suspicious {
		t.Fatalf("apply distinct evidence: v=%+v changed=%v err=%v", v, changed, err)
	}
	if !slices.Equal(v.SuppressedFingerprints, []string{fpSuppressed}) {
		t.Fatalf("suppressed fingerprints lost after distinct evidence: %v", v.SuppressedFingerprints)
	}

	// Distinct evidence newer than human benign also supersedes and flags NeedsReview.
	evHumanThenDistinct := append(slices.Clone(evWithHuman), distinct)
	d5, err := DecideWithSuppressed(evHumanThenDistinct, at(7), V1, v.SuppressedFingerprints)
	if err != nil {
		t.Fatalf("DecideWithSuppressed (human benign + distinct): %v", err)
	}
	if d5.Level != signal.Suspicious || d5.RuleID != RuleHumanSuperseded || !d5.NeedsReview {
		t.Fatalf("distinct evidence failed to supersede human benign: %+v", d5)
	}
}

func TestRevokedVerdictPreservesAuditHistory(t *testing.T) {
	var history []Event

	// 1. Automated evidence creates an active suspicious verdict.
	ev := []evidence.Evidence{lookalike(1, at(0), nil)}
	v, e1, changed, err := Apply(nil, 1, mustDecide(t, ev, at(1)), EngineActor)
	if err != nil || !changed {
		t.Fatalf("initial Apply: changed=%v err=%v", changed, err)
	}
	history = append(history, e1)
	if pub, err := v.PublicSignal(); err != nil || pub != signal.Caution {
		t.Fatalf("active suspicious PublicSignal = %q, %v; want %q", pub, err, signal.Caution)
	}

	// 2. Human confirmation escalates to active malicious.
	ev = append(ev, confirm(2, at(2), signal.Malicious))
	v, e2, changed, err := Apply(&v, 1, mustDecide(t, ev, at(3)), "analyst-1")
	if err != nil || !changed {
		t.Fatalf("escalation Apply: changed=%v err=%v", changed, err)
	}
	history = append(history, e2)
	if pub, err := v.PublicSignal(); err != nil || pub != signal.HighCaution {
		t.Fatalf("active malicious PublicSignal = %q, %v; want %q", pub, err, signal.HighCaution)
	}

	// 3. Analyst revokes the active verdict; prior events stay intact and a
	// revocation event is appended.
	v, e3, err := SetStatus(v, Revoked, "analyst-2", "overturned on dispute review")
	if err != nil {
		t.Fatalf("SetStatus(Revoked): %v", err)
	}
	history = append(history, e3)

	if len(history) != 3 {
		t.Fatalf("event history len = %d; want 3", len(history))
	}
	// Prior creation event intact.
	if history[0].From != nil || history[0].To.Status != Active || history[0].To.Level != signal.Suspicious || history[0].Actor != EngineActor {
		t.Fatalf("history[0] corrupted: %+v", history[0])
	}
	// Prior escalation event intact.
	if history[1].From == nil || history[1].From.Level != signal.Suspicious || history[1].To.Status != Active || history[1].To.Level != signal.Malicious {
		t.Fatalf("history[1] corrupted: %+v", history[1])
	}
	// Appended revocation event records Active -> Revoked while preserving level.
	if history[2].From == nil || history[2].From.Status != Active || history[2].From.Level != signal.Malicious ||
		history[2].To.Status != Revoked || history[2].To.Level != signal.Malicious ||
		history[2].Actor != "analyst-2" || history[2].Reason != "overturned on dispute review" {
		t.Fatalf("history[2] revocation event = %+v", history[2])
	}

	// Public signal resolves to no_signals after revocation.
	if pub, err := v.PublicSignal(); err != nil || pub != signal.NoSignals {
		t.Fatalf("revoked PublicSignal = %q, %v; want %q", pub, err, signal.NoSignals)
	}

	// Subsequent recompute keeps revoked status and no_signals public signal.
	ev = append(ev, homeDomain(3, at(4)))
	next, e4, changed, err := Apply(&v, 1, mustDecide(t, ev, at(5)), EngineActor)
	if err != nil || !changed {
		t.Fatalf("post-revoke Apply: changed=%v err=%v", changed, err)
	}
	history = append(history, e4)
	if next.Status != Revoked {
		t.Fatalf("recompute changed status to %q; want revoked", next.Status)
	}
	if pub, err := next.PublicSignal(); err != nil || pub != signal.NoSignals {
		t.Fatalf("post-revoke PublicSignal = %q, %v; want %q", pub, err, signal.NoSignals)
	}
	if len(history) != 4 || history[2].To.Status != Revoked {
		t.Fatalf("audit history after recompute = %d events", len(history))
	}

	// Unknown status fails loud.
	bad := v
	bad.Status = Status("archived")
	if _, err := bad.PublicSignal(); err == nil {
		t.Fatal("PublicSignal accepted unknown status")
	}
}
