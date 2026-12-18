package signal

import (
	"encoding/json"
	"strings"
	"testing"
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
