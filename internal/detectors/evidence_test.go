package detectors

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

func valid() Evidence {
	return Evidence{
		Detector: "D-X", Class: ClassDomain, Category: "c", Entity: "testnet|domain|a.example",
		MaxLevel: MaxAutomatedLevel, Facts: []Fact{{Name: "n", Value: "v"}},
		ObservedAt: time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC),
	}
}

func TestValidate(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Evidence){
		"malicious cap":  func(e *Evidence) { e.MaxLevel = signal.Malicious },
		"benign":         func(e *Evidence) { e.MaxLevel = signal.Benign },
		"empty level":    func(e *Evidence) { e.MaxLevel = "" },
		"no detector":    func(e *Evidence) { e.Detector = "" },
		"no observed_at": func(e *Evidence) { e.ObservedAt = time.Time{} },
		"no facts":       func(e *Evidence) { e.Facts = nil },
		"bad artifact":   func(e *Evidence) { e.Artifacts = []ArtifactRef{{Kind: "k", SHA256: "abc"}} },
	} {
		e := valid()
		mut(&e)
		if e.Validate() == nil {
			t.Errorf("%s: want error", name)
		}
	}
	e := valid()
	e.Artifacts = []ArtifactRef{{Kind: "k", SHA256: strings.Repeat("a", 64), FetchedAt: e.ObservedAt}}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceFingerprintDeterminism(t *testing.T) {
	t1 := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(48 * time.Hour)
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)

	base := Evidence{
		Detector: "D-ASSET-LOOKALIKE",
		Class:    ClassOnchainPattern,
		Category: "asset_code_lookalike",
		Entity:   "public|asset|U5DC:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
		MaxLevel: MaxAutomatedLevel,
		Facts: []Fact{
			{Name: "code", Value: "U5DC"},
			{Name: "issuer", Value: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"},
			{Name: "domain", Value: "example.org"},
			{Name: "wasm_sha256", Value: hashA},
		},
		ObservedAt: t1,
		Artifacts: []ArtifactRef{
			{Kind: "stellar_toml", URL: "https://example.org/.well-known/stellar.toml", SHA256: hashA, FetchedAt: t1},
		},
	}

	first := base.Fingerprint()
	if len(first) != 64 {
		t.Fatalf("fingerprint length = %d, want 64 hex chars", len(first))
	}

	t.Run("identical inputs produce identical fingerprints across runs", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			again := base
			again.ObservedAt = t2
			again.Artifacts = []ArtifactRef{
				{Kind: "stellar_toml", URL: "https://example.org/.well-known/stellar.toml", SHA256: hashA, FetchedAt: t2},
			}
			if got := again.Fingerprint(); got != first {
				t.Fatalf("run %d: got %s, want %s", i, got, first)
			}
		}
	})

	t.Run("map key ordering does not affect fingerprint", func(t *testing.T) {
		factMap := map[string]string{
			"code":        "U5DC",
			"issuer":      "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
			"domain":      "example.org",
			"wasm_sha256": hashA,
		}
		for i := 0; i < 30; i++ {
			facts := make([]Fact, 0, len(factMap))
			for k, v := range factMap {
				facts = append(facts, Fact{Name: k, Value: v})
			}
			ev := base
			ev.Facts = facts
			origOrder := append([]Fact(nil), ev.Facts...)
			if got := ev.Fingerprint(); got != first {
				t.Fatalf("iteration %d: map-ordered facts produced %s, want %s", i, got, first)
			}
			// Fingerprint must not mutate the caller's Facts slice.
			if !reflect.DeepEqual(ev.Facts, origOrder) {
				t.Fatalf("Fingerprint mutated caller Facts slice")
			}
		}

		// Reversed artifact order must also produce the same fingerprint.
		a1 := ArtifactRef{Kind: "stellar_toml", URL: "https://a.example/.well-known/stellar.toml", SHA256: hashA, FetchedAt: t1}
		a2 := ArtifactRef{Kind: "wasm_module", URL: "", SHA256: hashB, FetchedAt: t1}
		ev1 := base
		ev1.Artifacts = []ArtifactRef{a1, a2}
		ev2 := base
		ev2.Artifacts = []ArtifactRef{a2, a1}
		if ev1.Fingerprint() != ev2.Fingerprint() {
			t.Fatalf("artifact order affected fingerprint: %s != %s", ev1.Fingerprint(), ev2.Fingerprint())
		}
	})

	t.Run("changing any material field changes fingerprint", func(t *testing.T) {
		clone := func() Evidence {
			e := base
			e.Facts = append([]Fact(nil), base.Facts...)
			e.Artifacts = append([]ArtifactRef(nil), base.Artifacts...)
			return e
		}
		mutations := map[string]func(*Evidence){
			"issuer": func(e *Evidence) {
				e.Facts[1].Value = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
			},
			"code": func(e *Evidence) {
				e.Facts[0].Value = "USDX"
			},
			"domain": func(e *Evidence) {
				e.Facts[2].Value = "other.example"
			},
			"wasm_sha256 fact": func(e *Evidence) {
				e.Facts[3].Value = hashB
			},
			"artifact sha256": func(e *Evidence) {
				e.Artifacts[0].SHA256 = hashB
			},
			"entity": func(e *Evidence) {
				e.Entity = "testnet|asset|U5DC:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
			},
			"detector": func(e *Evidence) {
				e.Detector = "D-HOMEDOMAIN-MISMATCH"
			},
			"class": func(e *Evidence) {
				e.Class = ClassDomain
			},
			"category": func(e *Evidence) {
				e.Category = "home_domain_mismatch"
			},
			"max_level": func(e *Evidence) {
				e.MaxLevel = signal.Unknown
			},
			"extra fact": func(e *Evidence) {
				e.Facts = append(e.Facts, Fact{Name: "match", Value: "confusable"})
			},
		}

		seen := map[string]string{"base": first}
		for name, mut := range mutations {
			e := clone()
			mut(&e)
			fp := e.Fingerprint()
			if fp == first {
				t.Errorf("mutating %s did not change fingerprint", name)
			}
			if prev, dup := seen[fp]; dup {
				t.Errorf("mutating %s collided with %s", name, prev)
			}
			seen[fp] = name
		}
	})
}

func TestIssuerFlagExtraction(t *testing.T) {
	issuer := strkey.MustEncode(strkey.VersionByteAccountID, bytes.Repeat([]byte{7}, 32))
	asOf := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

	const (
		flagAuthRequired        uint32 = 0x1
		flagAuthRevocable       uint32 = 0x2
		flagAuthImmutable       uint32 = 0x4
		flagAuthClawbackEnabled uint32 = 0x8
	)

	// Cover every single and combined bitmask across all 4 Stellar account flags (0x0..0xF).
	for mask := uint32(0); mask < 16; mask++ {
		wantReq := mask&flagAuthRequired != 0
		wantRev := mask&flagAuthRevocable != 0
		wantImm := mask&flagAuthImmutable != 0
		wantClaw := mask&flagAuthClawbackEnabled != 0

		ev, obs, err := ObserveIssuerFlags(entity.Public, issuer, mask, asOf)
		if err != nil {
			t.Fatalf("mask 0x%x: unexpected error: %v", mask, err)
		}
		if err := ev.Validate(); err != nil {
			t.Fatalf("mask 0x%x: invalid evidence: %v", mask, err)
		}
		if ev.Detector != DetectorFlagsRisk || ev.Class != ClassOnchainPattern || ev.Category != CategoryIssuerFlags {
			t.Fatalf("mask 0x%x: bad evidence metadata: %+v", mask, ev)
		}
		if ev.Entity != "public|account|"+issuer {
			t.Fatalf("mask 0x%x: entity = %q", mask, ev.Entity)
		}
		// Must stay informational (signal.Unknown), never raising level above informational.
		if ev.MaxLevel != signal.Unknown {
			t.Fatalf("mask 0x%x: MaxLevel = %q, want %q", mask, ev.MaxLevel, signal.Unknown)
		}
		if obs.Bitmask != mask ||
			obs.AuthRequired != wantReq ||
			obs.AuthRevocable != wantRev ||
			obs.AuthImmutable != wantImm ||
			obs.AuthClawbackEnabled != wantClaw {
			t.Fatalf("mask 0x%x: observation = %+v", mask, obs)
		}

		var wantNames []string
		if wantReq {
			wantNames = append(wantNames, "AUTH_REQUIRED")
		}
		if wantRev {
			wantNames = append(wantNames, "AUTH_REVOCABLE")
		}
		if wantImm {
			wantNames = append(wantNames, "AUTH_IMMUTABLE")
		}
		if wantClaw {
			wantNames = append(wantNames, "AUTH_CLAWBACK_ENABLED")
		}
		if !reflect.DeepEqual(obs.Flags, wantNames) {
			t.Fatalf("mask 0x%x: Flags = %v, want %v", mask, obs.Flags, wantNames)
		}
		wantSummary := "none"
		if len(wantNames) > 0 {
			wantSummary = strings.Join(wantNames, ",")
		}
		for name, want := range map[string]string{
			"issuer":                issuer,
			"flags_bitmask":         strconv.FormatUint(uint64(mask), 10),
			"flags":                 wantSummary,
			"auth_required":         strconv.FormatBool(wantReq),
			"auth_revocable":        strconv.FormatBool(wantRev),
			"auth_immutable":        strconv.FormatBool(wantImm),
			"auth_clawback_enabled": strconv.FormatBool(wantClaw),
		} {
			if got, ok := ev.Fact(name); !ok || got != want {
				t.Fatalf("mask 0x%x: fact %s = (%q, %v), want %q", mask, name, got, ok, want)
			}
		}
	}

	t.Run("muxed issuer normalizes to G account", func(t *testing.T) {
		var m strkey.MuxedAccount
		if err := m.SetAccountID(issuer); err != nil {
			t.Fatal(err)
		}
		m.SetID(123)
		muxed, err := m.Address()
		if err != nil {
			t.Fatal(err)
		}
		ev, obs, err := ObserveIssuerFlags(entity.Testnet, muxed, flagAuthRevocable|flagAuthClawbackEnabled, asOf)
		if err != nil {
			t.Fatalf("ObserveIssuerFlags(muxed): %v", err)
		}
		if ev.Entity != "testnet|account|"+issuer || !obs.AuthRevocable || !obs.AuthClawbackEnabled {
			t.Fatalf("got ev=%+v obs=%+v", ev, obs)
		}
	})

	t.Run("hostile inputs fail loudly", func(t *testing.T) {
		if _, _, err := ObserveIssuerFlags(entity.Public, "", flagAuthClawbackEnabled, asOf); err == nil {
			t.Fatal("empty issuer accepted")
		}
		if _, _, err := ObserveIssuerFlags(entity.Public, "SABC", flagAuthClawbackEnabled, asOf); err == nil {
			t.Fatal("invalid issuer accepted")
		}
		if _, _, err := ObserveIssuerFlags("futurenet", issuer, flagAuthClawbackEnabled, asOf); err == nil {
			t.Fatal("unknown network accepted")
		}
		if _, _, err := ObserveIssuerFlags(entity.Public, issuer, flagAuthClawbackEnabled, time.Time{}); err == nil {
			t.Fatal("zero asOf accepted")
		}
	})
}
