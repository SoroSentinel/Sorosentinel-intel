package verdict

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

// Status is the v1 verdict status (ARCHITECTURE_ESSENTIALS §12 HQ3).
type Status string

const (
	Active  Status = "active"
	Revoked Status = "revoked"
)

func (s Status) valid() bool {
	return s == Active || s == Revoked
}

// ErrIllegalTransition is returned when a requested verdict status or dispute
// state change is not permitted by the v1 state machine.
var ErrIllegalTransition = errors.New("verdict: illegal state transition")

// Actor recorded for engine decisions; analysts use their own id.
const EngineActor = "engine"

// Verdict is the one current verdict per entity.
type Verdict struct {
	ID                     int64 // 0 until stored
	EntityID               int64
	Level                  signal.Internal
	Status                 Status
	Disputed               bool
	Category               string
	RuleID                 string
	DecidedBy              string
	RulesetVersion         string
	AsOf                   time.Time
	EvidenceIDs            []int64
	SuppressedFingerprints []string
}

// Event is one append-only verdict_events row. From is nil on creation.
type Event struct {
	EntityID int64
	From     *Verdict
	To       Verdict
	Actor    string
	Reason   string // internal; never serialized publicly
}

// Apply turns a decision into the next verdict. The disputed flag and a
// revoked status carry over: a recompute never clears a dispute or reinstates
// a revoked verdict; only an analyst does (SetDisputed, SetStatus).
// changed is false when nothing but as_of would differ, so no event is written
// and the stored as_of keeps replaying to the stored result.
func Apply(prev *Verdict, entityID int64, d Decision, actor string) (next Verdict, ev Event, changed bool, err error) {
	if entityID <= 0 || actor == "" || d.RuleID == "" || d.AsOf.IsZero() {
		return Verdict{}, Event{}, false, errors.New("verdict: incomplete decision")
	}
	if len(d.EvidenceIDs) == 0 {
		return Verdict{}, Event{}, false, ErrNoEvidence
	}
	if _, err := signal.ToPublic(d.Level); err != nil {
		return Verdict{}, Event{}, false, err
	}
	if prev != nil && prev.EntityID != entityID {
		return Verdict{}, Event{}, false, errors.New("verdict: entity mismatch")
	}
	next = Verdict{
		EntityID:       entityID,
		Level:          d.Level,
		Status:         Active,
		Category:       d.Category,
		RuleID:         d.RuleID,
		DecidedBy:      actor,
		RulesetVersion: d.RulesetVersion,
		AsOf:           d.AsOf,
		EvidenceIDs:    slices.Clone(d.EvidenceIDs),
	}
	if prev != nil {
		next.ID = prev.ID
		next.Status = prev.Status
		next.Disputed = prev.Disputed
		next.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
		if sameDecision(*prev, next) {
			return *prev, Event{}, false, nil
		}
	}
	var from *Verdict
	if prev != nil {
		cp := *prev
		cp.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
		cp.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
		from = &cp
	}
	reason := ""
	if d.NeedsReview {
		reason = "needs_review"
	}
	to := next
	to.EvidenceIDs = slices.Clone(next.EvidenceIDs)
	return next, Event{EntityID: entityID, From: from, To: to, Actor: actor, Reason: reason}, true, nil
}

// PublicSignal maps v to its public signal name. A revoked verdict resolves
// to no_signals while keeping its stored internal level for audit history.
func (v Verdict) PublicSignal() (signal.Public, error) {
	switch v.Status {
	case Revoked:
		return signal.NoSignals, nil
	case Active:
		return signal.ToPublic(v.Level)
	default:
		return "", errors.New("verdict: unknown status")
	}
}

// SetDisputed records that a verdict is (or no longer is) under dispute. The
// level is unchanged; resolving a dispute is a separate analyst decision.
func SetDisputed(prev Verdict, disputed bool, actor, reason string) (Verdict, Event, error) {
	if strings.TrimSpace(actor) == "" || actor == EngineActor {
		return Verdict{}, Event{}, errors.New("verdict: disputes are set by an analyst")
	}
	if !prev.Status.valid() {
		return Verdict{}, Event{}, fmt.Errorf("%w: unknown current status %q", ErrIllegalTransition, prev.Status)
	}
	if prev.AsOf.IsZero() {
		return Verdict{}, Event{}, fmt.Errorf("%w: missing verdict timestamp", ErrIllegalTransition)
	}
	if strings.TrimSpace(reason) == "" {
		return Verdict{}, Event{}, fmt.Errorf("%w: reason is required", ErrIllegalTransition)
	}
	if prev.Disputed == disputed {
		return Verdict{}, Event{}, fmt.Errorf("%w: disputed is already %t", ErrIllegalTransition, disputed)
	}
	if prev.Status == Revoked && disputed {
		return Verdict{}, Event{}, fmt.Errorf("%w: cannot dispute a revoked verdict", ErrIllegalTransition)
	}
	from := prev
	from.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	from.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
	next := prev
	next.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	next.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
	next.Disputed = disputed
	to := next
	to.EvidenceIDs = slices.Clone(next.EvidenceIDs)
	to.SuppressedFingerprints = slices.Clone(next.SuppressedFingerprints)
	return next, Event{EntityID: prev.EntityID, From: &from, To: to, Actor: actor, Reason: reason}, nil
}

// SetStatus revokes or reinstates a verdict. Revoked verdicts leave the snapshot.
func SetStatus(prev Verdict, status Status, actor, reason string) (Verdict, Event, error) {
	if strings.TrimSpace(actor) == "" || actor == EngineActor {
		return Verdict{}, Event{}, errors.New("verdict: status is set by an analyst")
	}
	if !prev.Status.valid() || !status.valid() {
		return Verdict{}, Event{}, fmt.Errorf("%w: unknown status", ErrIllegalTransition)
	}
	if prev.AsOf.IsZero() {
		return Verdict{}, Event{}, fmt.Errorf("%w: missing verdict timestamp", ErrIllegalTransition)
	}
	if strings.TrimSpace(reason) == "" {
		return Verdict{}, Event{}, fmt.Errorf("%w: reason is required", ErrIllegalTransition)
	}
	if prev.Status == status {
		return Verdict{}, Event{}, fmt.Errorf("%w: already %s", ErrIllegalTransition, status)
	}
	if status == Active && len(prev.EvidenceIDs) == 0 {
		return Verdict{}, Event{}, ErrNoEvidence
	}
	from := prev
	from.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	from.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
	next := prev
	next.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	next.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
	next.Status = status
	to := next
	to.EvidenceIDs = slices.Clone(next.EvidenceIDs)
	to.SuppressedFingerprints = slices.Clone(next.SuppressedFingerprints)
	return next, Event{EntityID: prev.EntityID, From: &from, To: to, Actor: actor, Reason: reason}, nil
}

// SuppressFingerprints records one or more evidence fingerprints suppressed by
// an analyst (for example when overturning a dispute so subsequent detector
// passes cannot re-flag the same observation). Fingerprints are deduplicated
// and sorted; reason and analyst actor are recorded in the returned audit event.
func SuppressFingerprints(prev Verdict, fingerprints []string, actor, reason string) (Verdict, Event, error) {
	if actor == "" || actor == EngineActor {
		return Verdict{}, Event{}, errors.New("verdict: suppressions are set by an analyst")
	}
	if reason == "" {
		return Verdict{}, Event{}, errors.New("verdict: suppression reason is required")
	}
	if len(fingerprints) == 0 {
		return Verdict{}, Event{}, errors.New("verdict: at least one fingerprint is required")
	}
	merged := make([]string, 0, len(prev.SuppressedFingerprints)+len(fingerprints))
	merged = append(merged, prev.SuppressedFingerprints...)
	for _, fp := range fingerprints {
		if fp == "" {
			return Verdict{}, Event{}, errors.New("verdict: fingerprint cannot be empty")
		}
		merged = append(merged, fp)
	}
	slices.Sort(merged)
	merged = slices.Compact(merged)

	prev.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	prev.SuppressedFingerprints = slices.Clone(prev.SuppressedFingerprints)
	next := prev
	next.EvidenceIDs = slices.Clone(prev.EvidenceIDs)
	next.SuppressedFingerprints = merged
	return next, Event{EntityID: prev.EntityID, From: &prev, To: next, Actor: actor, Reason: reason}, nil
}

func sameDecision(a, b Verdict) bool {
	return a.Level == b.Level && a.Status == b.Status && a.Disputed == b.Disputed &&
		a.Category == b.Category && a.RuleID == b.RuleID && a.RulesetVersion == b.RulesetVersion &&
		slices.Equal(a.EvidenceIDs, b.EvidenceIDs) &&
		slices.Equal(a.SuppressedFingerprints, b.SuppressedFingerprints)
}
