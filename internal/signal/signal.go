// Package signal maps internal verdict levels to public signal names.
// This is the single mapping function; internal names never serialize publicly.
package signal

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ErrMissingAttribution is returned when a public signal omits required L4
// attribution fields (as_of, method/source, methodology_url, review_url).
var ErrMissingAttribution = errors.New("signal: missing required attribution")

// Internal levels. Never leave the system.
type Internal string

const (
	Benign     Internal = "benign"
	Unknown    Internal = "unknown"
	Suspicious Internal = "suspicious"
	Malicious  Internal = "malicious"
)

// Public signal names. Consistent means "matches the entity's own published
// data"; it never implies trustworthiness.
type Public string

const (
	Consistent  Public = "consistent"
	NoSignals   Public = "no_signals"
	Caution     Public = "caution"
	HighCaution Public = "high_caution"
)

// ToPublic maps an internal level. Unrecognized input is an error, never a
// default to a reassuring level.
func ToPublic(l Internal) (Public, error) {
	switch l {
	case Benign:
		return Consistent, nil
	case Unknown:
		return NoSignals, nil
	case Suspicious:
		return Caution, nil
	case Malicious:
		return HighCaution, nil
	default:
		return "", fmt.Errorf("signal: unrecognized internal level %q", string(l))
	}
}

// Valid reports whether p is a known public signal name.
func (p Public) Valid() bool {
	switch p {
	case Consistent, NoSignals, Caution, HighCaution:
		return true
	}
	return false
}

// Attribution carries mandatory L4 provenance fields attached to every public
// signal (AGENTS.md §5).
type Attribution struct {
	AsOf           time.Time
	Method         string
	Source         string
	MethodologyURL string
	ReviewURL      string
}

// PublicSignal is an attributed public signal ready for external serialization.
// It never exposes internal level names or the word "safe".
type PublicSignal struct {
	Signal         Public `json:"signal"`
	AsOf           string `json:"as_of"`
	Method         string `json:"method"`
	Source         string `json:"source"`
	MethodologyURL string `json:"methodology_url"`
	ReviewURL      string `json:"review_url"`
}

func isValidAttributionURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != ""
}

// NewPublicSignal maps an internal verdict level to a public signal and
// enforces that as_of (RFC3339 UTC), method/source attribution,
// methodology_url, and review_url are all populated.
func NewPublicSignal(level Internal, attr Attribution) (PublicSignal, error) {
	pub, err := ToPublic(level)
	if err != nil {
		return PublicSignal{}, err
	}
	if attr.AsOf.IsZero() {
		return PublicSignal{}, fmt.Errorf("%w: as_of is required", ErrMissingAttribution)
	}
	method := strings.TrimSpace(attr.Method)
	source := strings.TrimSpace(attr.Source)
	if method == "" && source == "" {
		return PublicSignal{}, fmt.Errorf("%w: method or source attribution is required", ErrMissingAttribution)
	}
	if !isValidAttributionURL(attr.MethodologyURL) {
		return PublicSignal{}, fmt.Errorf("%w: valid https methodology_url is required", ErrMissingAttribution)
	}
	if !isValidAttributionURL(attr.ReviewURL) {
		return PublicSignal{}, fmt.Errorf("%w: valid https review_url is required", ErrMissingAttribution)
	}
	return PublicSignal{
		Signal:         pub,
		AsOf:           attr.AsOf.UTC().Format(time.RFC3339),
		Method:         method,
		Source:         source,
		MethodologyURL: strings.TrimSpace(attr.MethodologyURL),
		ReviewURL:      strings.TrimSpace(attr.ReviewURL),
	}, nil
}
