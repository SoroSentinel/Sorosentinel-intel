// Package detectors holds the evidence type that every Intel detector emits.
// Detectors are pure: they take `as_of` and all fetched bytes as input and never
// read the clock or the network. They only emit evidence; the verdict engine
// decides levels, and no automated detector may support more than `suspicious`
// (AGENTS.md §3.3). Evidence is mapped to the storage types elsewhere.
package detectors

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

// Evidence classes group independence (ARCHITECTURE §7.1).
const (
	ClassOnchainPattern = "onchain-pattern"
	ClassDomain         = "domain"
	ClassScan           = "scan"
)

// MaxAutomatedLevel is the highest level automated evidence can support.
const MaxAutomatedLevel = signal.Suspicious

// Fact is one structured, verifiable observation. Values are plain strings
// taken from validated input; they are internal and reach users only through
// typed template slots.
type Fact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ArtifactRef points at a raw artifact that must be stored write-once so the
// facts can be proven later (PRD §5.1 L9).
type ArtifactRef struct {
	Kind      string    `json:"kind"`
	URL       string    `json:"url,omitempty"`
	SHA256    string    `json:"sha256"`
	FetchedAt time.Time `json:"fetched_at"`
}

// Evidence is what a detector emits for one entity.
type Evidence struct {
	Detector   string          `json:"detector"`
	Class      string          `json:"evidence_class"`
	Category   string          `json:"category"`
	Entity     string          `json:"entity"` // canonical key (schemas/canonical-key.md)
	MaxLevel   signal.Internal `json:"max_level"`
	Facts      []Fact          `json:"facts"`
	ObservedAt time.Time       `json:"observed_at"`
	Artifacts  []ArtifactRef   `json:"artifacts,omitempty"`
}

// Validate rejects evidence that is incomplete or claims more than an
// automated source may.
func (e Evidence) Validate() error {
	switch {
	case e.Detector == "", e.Class == "", e.Category == "", e.Entity == "":
		return fmt.Errorf("detectors: evidence is missing detector, class, category or entity")
	case e.ObservedAt.IsZero():
		return fmt.Errorf("detectors: evidence has no observed_at")
	case e.MaxLevel != signal.Unknown && e.MaxLevel != signal.Suspicious:
		return fmt.Errorf("detectors: automated evidence cannot support level %q", e.MaxLevel)
	case len(e.Facts) == 0:
		return fmt.Errorf("detectors: evidence has no facts")
	}
	for _, a := range e.Artifacts {
		if a.Kind == "" || len(a.SHA256) != 64 || a.FetchedAt.IsZero() {
			return fmt.Errorf("detectors: artifact ref needs kind, sha256 and fetched_at")
		}
	}
	return nil
}

// Fact returns the value of the named fact.
func (e Evidence) Fact(name string) (string, bool) {
	for _, f := range e.Facts {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}

// Fingerprint returns a deterministic SHA-256 hex digest of the evidence's
// material fields (detector, class, category, entity, max_level, canonicalized
// facts, and artifact identities). Timestamps (ObservedAt and ArtifactRef.FetchedAt)
// are excluded so re-running a detector on identical inputs produces the same
// fingerprint for deduplication and suppression.
func (e Evidence) Fingerprint() string {
	type canonicalArtifact struct {
		Kind   string `json:"kind"`
		URL    string `json:"url,omitempty"`
		SHA256 string `json:"sha256"`
	}
	type canonicalEvidence struct {
		Detector  string              `json:"detector"`
		Class     string              `json:"evidence_class"`
		Category  string              `json:"category"`
		Entity    string              `json:"entity"`
		MaxLevel  signal.Internal     `json:"max_level"`
		Facts     []Fact              `json:"facts"`
		Artifacts []canonicalArtifact `json:"artifacts,omitempty"`
	}

	facts := make([]Fact, len(e.Facts))
	copy(facts, e.Facts)
	slices.SortFunc(facts, func(a, b Fact) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})

	var artifacts []canonicalArtifact
	if len(e.Artifacts) > 0 {
		artifacts = make([]canonicalArtifact, len(e.Artifacts))
		for i, a := range e.Artifacts {
			artifacts[i] = canonicalArtifact{
				Kind:   a.Kind,
				URL:    a.URL,
				SHA256: a.SHA256,
			}
		}
		slices.SortFunc(artifacts, func(a, b canonicalArtifact) int {
			if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
				return c
			}
			if c := cmp.Compare(a.URL, b.URL); c != 0 {
				return c
			}
			return cmp.Compare(a.SHA256, b.SHA256)
		})
	}

	b, err := json.Marshal(canonicalEvidence{
		Detector:  e.Detector,
		Class:     e.Class,
		Category:  e.Category,
		Entity:    e.Entity,
		MaxLevel:  e.MaxLevel,
		Facts:     facts,
		Artifacts: artifacts,
	})
	if err != nil {
		// canonicalEvidence contains only strings and slices of structs of strings.
		panic(fmt.Sprintf("detectors: marshal canonical evidence: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const (
	// DetectorFlagsRisk records factual issuer authorization account flags
	// (informational only; never raises a verdict level on its own).
	DetectorFlagsRisk   = "D-FLAGS-RISK"
	CategoryIssuerFlags = "issuer_flags"
)

// IssuerFlagObservation holds factual Stellar account authorization bitflags
// extracted from an issuer's account flags bitmask.
type IssuerFlagObservation struct {
	Bitmask             uint32
	AuthRequired        bool
	AuthRevocable       bool
	AuthImmutable       bool
	AuthClawbackEnabled bool
	Flags               []string
}

// ObserveIssuerFlags extracts Stellar account authorization bitflags
// (AUTH_REQUIRED, AUTH_REVOCABLE, AUTH_IMMUTABLE, AUTH_CLAWBACK_ENABLED) and
// returns structured, factual observation metadata as informational Evidence
// (MaxLevel = signal.Unknown so it never raises a verdict above informational
// without human review).
func ObserveIssuerFlags(network entity.Network, issuer string, flags uint32, asOf time.Time) (Evidence, IssuerFlagObservation, error) {
	if asOf.IsZero() {
		return Evidence{}, IssuerFlagObservation{}, fmt.Errorf("detectors: as_of is required")
	}
	normIssuer, err := entity.NormalizeAccountInput(issuer)
	if err != nil {
		return Evidence{}, IssuerFlagObservation{}, fmt.Errorf("detectors: invalid issuer: %w", err)
	}
	key, err := entity.Canonical(network, entity.Account, normIssuer)
	if err != nil {
		return Evidence{}, IssuerFlagObservation{}, fmt.Errorf("detectors: invalid entity: %w", err)
	}

	extracted := xdrcompat.ExtractAccountFlags(flags)
	names := extracted.Names()
	flagsSummary := "none"
	if len(names) > 0 {
		flagsSummary = strings.Join(names, ",")
	}

	obs := IssuerFlagObservation{
		Bitmask:             extracted.Raw,
		AuthRequired:        extracted.AuthRequired,
		AuthRevocable:       extracted.AuthRevocable,
		AuthImmutable:       extracted.AuthImmutable,
		AuthClawbackEnabled: extracted.AuthClawbackEnabled,
		Flags:               names,
	}
	ev := Evidence{
		Detector: DetectorFlagsRisk,
		Class:    ClassOnchainPattern,
		Category: CategoryIssuerFlags,
		Entity:   key,
		MaxLevel: signal.Unknown,
		Facts: []Fact{
			{Name: "issuer", Value: normIssuer},
			{Name: "flags_bitmask", Value: strconv.FormatUint(uint64(extracted.Raw), 10)},
			{Name: "flags", Value: flagsSummary},
			{Name: "auth_required", Value: strconv.FormatBool(extracted.AuthRequired)},
			{Name: "auth_revocable", Value: strconv.FormatBool(extracted.AuthRevocable)},
			{Name: "auth_immutable", Value: strconv.FormatBool(extracted.AuthImmutable)},
			{Name: "auth_clawback_enabled", Value: strconv.FormatBool(extracted.AuthClawbackEnabled)},
		},
		ObservedAt: asOf.UTC(),
	}
	if err := ev.Validate(); err != nil {
		return Evidence{}, IssuerFlagObservation{}, err
	}
	return ev, obs, nil
}
