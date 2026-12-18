package verdict

import (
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
