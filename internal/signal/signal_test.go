package signal

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestPublicSignalNeverLeaksInternalLevels marshals the public signal for
// every internal level, alone and inside a response-shaped struct, and
// checks that no internal level name appears in the JSON. An unrecognized
// internal level fails closed: an error and no public value, never a
// default to consistent.
func TestPublicSignalNeverLeaksInternalLevels(t *testing.T) {
	internal := []Internal{Benign, Unknown, Suspicious, Malicious}
	for _, in := range internal {
		p, err := ToPublic(in)
		if err != nil {
			t.Fatalf("ToPublic(%s): %v", in, err)
		}
		alone, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := json.Marshal(struct {
			Signal  Public   `json:"signal"`
			Signals []Public `json:"signals"`
		}{p, []Public{p}})
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range [][]byte{alone, wrapped} {
			lower := strings.ToLower(string(out))
			for _, name := range internal {
				if strings.Contains(lower, string(name)) {
					t.Errorf("public JSON for %s = %s contains internal level %q", in, out, name)
				}
			}
		}
	}

	for _, in := range []Internal{"", "safe", "Benign", "MALICIOUS", "suspicious ", "consistent", "\u202ebenign"} {
		p, err := ToPublic(in)
		if err == nil {
			t.Errorf("ToPublic(%q) = %q, want an error", in, p)
		}
		if p != "" {
			t.Errorf("ToPublic(%q) returned %q on error, want no public value", in, p)
		}
	}
}

func TestToPublic(t *testing.T) {
	cases := map[Internal]Public{
		Benign:     Consistent,
		Unknown:    NoSignals,
		Suspicious: Caution,
		Malicious:  HighCaution,
	}
	for in, want := range cases {
		got, err := ToPublic(in)
		if err != nil || got != want {
			t.Errorf("ToPublic(%s) = %s, %v; want %s", in, got, err, want)
		}
		if !got.Valid() {
			t.Errorf("%s not Valid", got)
		}
	}
}

func TestToPublicRejectsUnknownInput(t *testing.T) {
	for _, in := range []Internal{"", "safe", "BENIGN", "verified"} {
		if got, err := ToPublic(in); err == nil {
			t.Errorf("ToPublic(%q) = %q, want error", in, got)
		}
	}
}

func TestPublicNeverUsesInternalNames(t *testing.T) {
	for _, p := range []Public{"benign", "unknown", "suspicious", "malicious", "safe"} {
		if p.Valid() {
			t.Errorf("%q must not be a valid public signal", p)
		}
	}
}

// TestSignalAttributionRequired covers issue #178: every public signal must
// carry non-empty as_of in RFC3339 UTC, method/source attribution,
// methodology_url, and review_url (L4).
func TestSignalAttributionRequired(t *testing.T) {
	loc := time.FixedZone("UTC+2", 2*3600)
	asOf := time.Date(2026, 11, 15, 14, 30, 0, 0, loc)
	validAttr := Attribution{
		AsOf:           asOf,
		Method:         "D-HOME-DOMAIN",
		Source:         "stellar.toml",
		MethodologyURL: "https://sorosentinel.invalid/methodology",
		ReviewURL:      "https://sorosentinel.invalid/review",
	}

	got, err := NewPublicSignal(Suspicious, validAttr)
	if err != nil {
		t.Fatalf("NewPublicSignal valid attribution failed: %v", err)
	}
	if got.Signal != Caution {
		t.Errorf("Signal = %q, want %q", got.Signal, Caution)
	}
	if got.AsOf != "2026-11-15T12:30:00Z" || !strings.HasSuffix(got.AsOf, "Z") {
		t.Errorf("AsOf = %q, want RFC3339 UTC 2026-11-15T12:30:00Z", got.AsOf)
	}
	if _, err := time.Parse(time.RFC3339, got.AsOf); err != nil {
		t.Errorf("AsOf %q is not valid RFC3339: %v", got.AsOf, err)
	}
	if got.MethodologyURL != validAttr.MethodologyURL || got.ReviewURL != validAttr.ReviewURL {
		t.Errorf("URLs = (%q, %q), want (%q, %q)", got.MethodologyURL, got.ReviewURL, validAttr.MethodologyURL, validAttr.ReviewURL)
	}

	invalidCases := []struct {
		name string
		mut  func(*Attribution)
	}{
		{"missing_as_of", func(a *Attribution) { a.AsOf = time.Time{} }},
		{"missing_method_and_source", func(a *Attribution) { a.Method, a.Source = "", "" }},
		{"missing_methodology_url", func(a *Attribution) { a.MethodologyURL = "" }},
		{"http_methodology_url", func(a *Attribution) { a.MethodologyURL = "http://sorosentinel.invalid/methodology" }},
		{"missing_review_url", func(a *Attribution) { a.ReviewURL = "" }},
		{"http_review_url", func(a *Attribution) { a.ReviewURL = "http://sorosentinel.invalid/review" }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			attr := validAttr
			tc.mut(&attr)
			if _, err := NewPublicSignal(Unknown, attr); !errors.Is(err, ErrMissingAttribution) {
				t.Fatalf("case %s: want ErrMissingAttribution, got %v", tc.name, err)
			}
		})
	}
}
