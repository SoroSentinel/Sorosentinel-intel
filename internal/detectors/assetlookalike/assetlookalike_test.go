package assetlookalike

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// Synthetic deterministic placeholder accounts with valid Ed25519 StrKey checksums (not real issuers).
func acct(name string) string {
	sum := sha256.Sum256([]byte("sorosentinel-test-acct:" + name))
	return strkey.MustEncode(strkey.VersionByteAccountID, sum[:])
}

var asOf = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

func mustRef(t *testing.T, set map[string][]string) *Reference {
	t.Helper()
	r, err := NewReference(set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDetect(t *testing.T) {
	usdc, eur1, eur2, other := acct("USDCREF"), acct("EURONE"), acct("EURTWO"), acct("OTHER")
	ref := mustRef(t, map[string][]string{"USDC": {usdc}, "EURC": {eur2, eur1, eur1}})
	tests := []struct {
		name  string
		asset string
		want  []string // "reference_code/match"
	}{
		{"known asset", "USDC:" + usdc, nil},
		{"multi-issuer code, first issuer", "EURC:" + eur1, nil},
		{"multi-issuer code, second issuer", "EURC:" + eur2, nil},
		{"exact code, other issuer", "USDC:" + other, []string{"USDC/exact"}},
		{"case folding", "Usdc:" + other, []string{"USDC/confusable"}},
		{"affix", "USDCx:" + other, []string{"USDC/affix"}},
		{"related code from known issuer", "EURCx:" + eur1, nil},
		{"unrelated", "GOAT:" + other, nil},
		{"native", "native", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := ref.Detect(entity.Testnet, tc.asset, asOf)
			if err != nil {
				t.Fatal(err)
			}
			if got := summarize(ev); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDetectEvidenceShape(t *testing.T) {
	usdc, other := acct("USDCREF"), acct("OTHER")
	ref := mustRef(t, map[string][]string{"USDC": {usdc}})
	ev, err := ref.Detect(entity.Testnet, "U5DC:"+other, asOf.In(time.FixedZone("x", 3600)))
	if err != nil || len(ev) != 1 {
		t.Fatalf("got %v, %v", ev, err)
	}
	e := ev[0]
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	if e.Detector != Code || e.Class != detectors.ClassOnchainPattern || e.MaxLevel != detectors.MaxAutomatedLevel {
		t.Fatalf("bad header: %+v", e)
	}
	if e.Entity != "testnet|asset|U5DC:"+other || !e.ObservedAt.Equal(asOf) || e.ObservedAt.Location() != time.UTC {
		t.Fatalf("bad entity/observed_at: %q %v", e.Entity, e.ObservedAt)
	}
	for name, want := range map[string]string{
		"reference_code": "USDC", "match": MatchConfusable, "known_assets": "USDC:" + usdc, "known_issuer_count": "1",
	} {
		if got, _ := e.Fact(name); got != want {
			t.Errorf("fact %s = %q, want %q", name, got, want)
		}
	}
}

func TestDetectNativeOnlyCode(t *testing.T) {
	ref := mustRef(t, map[string][]string{"XLM": nil})
	ev, err := ref.Detect(entity.Public, "XLM:"+acct("OTHER"), asOf)
	if err != nil || len(ev) != 1 {
		t.Fatalf("got %v, %v", ev, err)
	}
	if _, ok := ev[0].Fact("known_assets"); ok {
		t.Fatal("known_assets must be absent for an empty issuer set")
	}
}

func TestDetectMultipleReferencesOrdered(t *testing.T) {
	ref := mustRef(t, map[string][]string{"USDT": {acct("T")}, "USD": {acct("D")}, "USDC": {acct("C")}})
	ev, err := ref.Detect(entity.Public, "USDT:"+acct("OTHER"), asOf)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"USD/affix", "USDT/exact"}
	if got := summarize(ev); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDetectRejectsHostileInput(t *testing.T) {
	ref := mustRef(t, map[string][]string{"USDC": {acct("USDCREF")}})
	other := acct("OTHER")
	for name, asset := range map[string]string{
		"issuer lowercase": "USDC:" + strings.ToLower(acct("USDCREF")),
		"cyrillic code":    "UЅDC:" + other,
		"bidi override":    "US‮DC:" + other,
		"zero width":       "USD​C:" + other,
		"NUL in code":      "USD\x00C:" + other,
		"code too long":    "ABCDEFGHIJKLM:" + other,
		"empty code":       ":" + other,
		"muxed issuer":     "USDC:M" + other[1:],
		"no issuer":        "USDC",
		"huge":             strings.Repeat("A", 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			ev, err := ref.Detect(entity.Public, asset, asOf)
			if !errors.Is(err, ErrInvalidInput) || ev != nil {
				t.Fatalf("got %v, %v; want ErrInvalidInput", ev, err)
			}
		})
	}
	if _, err := ref.Detect("mainnet", "USDC:"+other, asOf); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown network: %v", err)
	}
	if _, err := ref.Detect(entity.Public, "USDC:"+other, time.Time{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero as_of: %v", err)
	}
}

func TestNewReferenceRejectsBadInput(t *testing.T) {
	for name, set := range map[string]map[string][]string{
		"empty":           {},
		"bad code":        {"US DC": {acct("A")}},
		"bad native code": {"X-LM": nil},
		"bad issuer":      {"USDC": {"GABC"}},
		"lowercase iss":   {"USDC": {strings.ToLower(acct("A"))}},
	} {
		if _, err := NewReference(set); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestDeterministic(t *testing.T) {
	set := map[string][]string{"USDC": {acct("C")}, "USD": {acct("D")}, "USDT": {acct("T")}, "EURC": {acct("E")}}
	first, _ := mustRef(t, set).Detect(entity.Public, "U5DT:"+acct("OTHER"), asOf)
	for i := 0; i < 20; i++ {
		got, _ := mustRef(t, set).Detect(entity.Public, "U5DT:"+acct("OTHER"), asOf)
		if !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs", i)
		}
	}
}

func TestSkeleton(t *testing.T) {
	for in, want := range map[string][2]string{
		"usdc": {"USDC", "USDC"}, "U5DC": {"USDC", "USDC"}, "C0IN": {"COIN", "COIN"},
		"CO1N": {"COIN", "COIN"}, "COlN": {"COIN", "COLN"}, "COLN": {"COLN", "COLN"},
		"2AR": {"ZAR", "ZAR"}, "8TC": {"BTC", "BTC"}, "xlm": {"XIM", "XLM"},
	} {
		if got := skeletons(in); got != want {
			t.Errorf("skeletons(%q) = %q, want %q", in, got, want)
		}
	}
}

// Golden-corpus-style test over synthetic labeled fixtures. Every labeled
// look-alike must be flagged with the expected match, and every clean case
// (including legitimate multi-issuer codes) must produce no evidence.
func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/detectors/assetlookalike/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		AsOf      time.Time           `json:"as_of"`
		Network   entity.Network      `json:"network"`
		Reference map[string][]string `json:"reference"`
		Cases     []struct {
			Name   string `json:"name"`
			Asset  string `json:"asset"`
			Label  string `json:"label"`
			Expect []struct {
				ReferenceCode string `json:"reference_code"`
				Match         string `json:"match"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	ref := mustRef(t, c.Reference)
	var tp, fp, fn int
	for _, tc := range c.Cases {
		ev, err := ref.Detect(c.Network, tc.Asset, c.AsOf)
		switch tc.Label {
		case "invalid":
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%s: want ErrInvalidInput, got %v", tc.Name, err)
			}
			continue
		case "clean":
			if err != nil {
				t.Errorf("%s: %v", tc.Name, err)
			}
			if len(ev) > 0 {
				fp++
				t.Errorf("%s: false positive %v", tc.Name, summarize(ev))
			}
		case "lookalike":
			if err != nil {
				t.Errorf("%s: %v", tc.Name, err)
			}
			var want []string
			for _, x := range tc.Expect {
				want = append(want, x.ReferenceCode+"/"+x.Match)
			}
			if got := summarize(ev); reflect.DeepEqual(got, want) {
				tp++
			} else {
				fn++
				t.Errorf("%s: got %v, want %v", tc.Name, got, want)
			}
		default:
			t.Fatalf("%s: unknown label %q", tc.Name, tc.Label)
		}
		for _, e := range ev {
			if err := e.Validate(); err != nil {
				t.Errorf("%s: %v", tc.Name, err)
			}
		}
	}
	t.Logf("corpus: %d true positives, %d false positives, %d misses", tp, fp, fn)
}

func summarize(ev []detectors.Evidence) []string {
	var out []string
	for _, e := range ev {
		code, _ := e.Fact("reference_code")
		m, _ := e.Fact("match")
		out = append(out, code+"/"+m)
	}
	return out
}

func validStrKey(b byte) string {
	return strkey.MustEncode(strkey.VersionByteAccountID, bytes.Repeat([]byte{b}, 32))
}

func TestReferenceAssetsValidation(t *testing.T) {
	issuerA := validStrKey(1)
	issuerB := validStrKey(2)
	contractAddr := strkey.MustEncode(strkey.VersionByteContract, bytes.Repeat([]byte{3}, 32))
	// Shape-valid G-address with an invalid CRC16 checksum.
	badChecksum := ("GBADCHECKSUM" + strings.Repeat("A", 56))[:56]

	dir := t.TempDir()
	writeFile := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("committed testnet reference file loads", func(t *testing.T) {
		ref, err := LoadReference(filepath.Join("..", "..", "..", "config", "reference-assets.testnet.json"))
		if err != nil {
			t.Fatalf("LoadReference(testnet): %v", err)
		}
		ev, err := ref.Detect(entity.Testnet, "USDC:"+issuerA, asOf)
		if err != nil || len(ev) != 1 {
			t.Fatalf("expected testnet USDC lookalike detection, got ev=%v err=%v", ev, err)
		}
	})

	t.Run("valid multi-issuer config file", func(t *testing.T) {
		p := writeFile("valid.json", `{"USDC":["`+issuerA+`"],"EURC":["`+issuerA+`","`+issuerB+`"],"XLM":[]}`)
		ref, err := LoadReference(p)
		if err != nil {
			t.Fatalf("LoadReference(valid): %v", err)
		}
		if ev, err := ref.Detect(entity.Public, "EURC:"+issuerB, asOf); err != nil || len(ev) != 0 {
			t.Fatalf("known issuer should not fire: ev=%v err=%v", ev, err)
		}
		if ev, err := ref.Detect(entity.Public, "USDC:"+issuerB, asOf); err != nil || len(ev) != 1 {
			t.Fatalf("unknown issuer should fire: ev=%v err=%v", ev, err)
		}
	})

	invalidCases := []struct {
		name    string
		body    string
		wantSub string
	}{
		{
			name:    "empty file",
			body:    ``,
			wantSub: "empty",
		},
		{
			name:    "empty object",
			body:    `{}`,
			wantSub: "0 codes",
		},
		{
			name:    "non-object array",
			body:    `["USDC"]`,
			wantSub: "must be an object",
		},
		{
			name:    "empty asset code",
			body:    `{"":["` + issuerA + `"]}`,
			wantSub: "empty asset code",
		},
		{
			name:    "asset code longer than 12 chars",
			body:    `{"ABCDEFGHIJKLM":["` + issuerA + `"]}`,
			wantSub: "invalid asset code",
		},
		{
			name:    "asset code with space",
			body:    `{"US DC":["` + issuerA + `"]}`,
			wantSub: "invalid asset code",
		},
		{
			name:    "asset code with non-ASCII character",
			body:    `{"UЅDC":["` + issuerA + `"]}`,
			wantSub: "invalid asset code",
		},
		{
			name:    "malformed short G-address",
			body:    `{"USDC":["GABC"]}`,
			wantSub: "invalid StrKey issuer",
		},
		{
			name:    "bad StrKey CRC16 checksum",
			body:    `{"USDC":["` + badChecksum + `"]}`,
			wantSub: "invalid StrKey issuer",
		},
		{
			name:    "lowercase G-address",
			body:    `{"USDC":["` + strings.ToLower(issuerA) + `"]}`,
			wantSub: "invalid StrKey issuer",
		},
		{
			name:    "contract C-address instead of G-address",
			body:    `{"USDC":["` + contractAddr + `"]}`,
			wantSub: "invalid StrKey issuer",
		},
		{
			name:    "duplicate (code, issuer) entry",
			body:    `{"USDC":["` + issuerA + `","` + issuerA + `"]}`,
			wantSub: "duplicate (code, issuer)",
		},
		{
			name:    "duplicate JSON asset code key",
			body:    `{"USDC":["` + issuerA + `"],"USDC":["` + issuerB + `"]}`,
			wantSub: "duplicate asset code",
		},
		{
			name:    "non-array issuers value",
			body:    `{"USDC":"` + issuerA + `"}`,
			wantSub: "array of strings",
		},
		{
			name:    "trailing data",
			body:    `{"XLM":[]} {}`,
			wantSub: "trailing data",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(strings.ReplaceAll(tc.name, " ", "_")+".json", tc.body)
			ref, err := LoadReference(p)
			if ref != nil {
				t.Fatalf("expected nil reference, got %+v", ref)
			}
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("got err=%v, want ErrInvalidInput", err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}

	t.Run("missing file returns error", func(t *testing.T) {
		if _, err := LoadReference(filepath.Join(dir, "does-not-exist.json")); err == nil {
			t.Fatal("expected error for missing file")
		}
	})
}

func TestDetectorRejectsInvalidIssuers(t *testing.T) {
	knownIssuer := validStrKey(1)
	otherIssuer := validStrKey(2)
	ref := mustRef(t, map[string][]string{"USDC": {knownIssuer}})

	// Corrupt the final checksum character of an otherwise valid G-address.
	badChecksum := knownIssuer[:len(knownIssuer)-1] + "A"
	if badChecksum == knownIssuer {
		badChecksum = knownIssuer[:len(knownIssuer)-1] + "B"
	}
	seedAddr := strkey.MustEncode(strkey.VersionByteSeed, bytes.Repeat([]byte{3}, 32))
	contractAddr := strkey.MustEncode(strkey.VersionByteContract, bytes.Repeat([]byte{4}, 32))
	hashTxAddr := strkey.MustEncode(strkey.VersionByteHashTx, bytes.Repeat([]byte{5}, 32))

	invalidAssets := map[string]string{
		"empty issuer":         "USDC:",
		"empty asset":          "",
		"missing issuer":       "USDC",
		"invalid checksum":     "USDC:" + badChecksum,
		"seed prefix S":        "USDC:" + seedAddr,
		"contract prefix C":    "USDC:" + contractAddr,
		"pre-auth tx prefix T": "USDC:" + hashTxAddr,
		"malformed muxed M":    "USDC:M" + strings.Repeat("A", 55),
		"truncated G":          "USDC:GABC",
		"lowercase G":          "USDC:" + strings.ToLower(knownIssuer),
	}
	for name, asset := range invalidAssets {
		t.Run("detect rejects "+name, func(t *testing.T) {
			ev, err := ref.Detect(entity.Public, asset, asOf)
			if !errors.Is(err, ErrInvalidInput) || ev != nil {
				t.Fatalf("Detect(%q) = (%v, %v), want (nil, ErrInvalidInput)", asset, ev, err)
			}
		})
	}

	// Reference construction also rejects invalid checksums, wrong prefixes, and empty issuers.
	for name, iss := range map[string]string{
		"empty":            "",
		"invalid checksum": badChecksum,
		"seed S":           seedAddr,
		"contract C":       contractAddr,
		"hashTx T":         hashTxAddr,
	} {
		t.Run("reference rejects "+name, func(t *testing.T) {
			if _, err := NewReference(map[string][]string{"USDC": {iss}}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("NewReference(%q) err = %v, want ErrInvalidInput", iss, err)
			}
		})
	}

	mustMuxed := func(g string, id uint64) string {
		t.Helper()
		var m strkey.MuxedAccount
		if err := m.SetAccountID(g); err != nil {
			t.Fatal(err)
		}
		m.SetID(id)
		addr, err := m.Address()
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}

	t.Run("muxed known issuer normalizes to G before lookup", func(t *testing.T) {
		muxedKnown := mustMuxed(knownIssuer, 42)
		ev, err := ref.Detect(entity.Public, "USDC:"+muxedKnown, asOf)
		if err != nil {
			t.Fatalf("Detect(muxed known) err = %v", err)
		}
		if len(ev) != 0 {
			t.Fatalf("known muxed issuer should not trigger lookalike: %+v", ev)
		}
	})

	t.Run("muxed unknown issuer normalizes to G before lookup", func(t *testing.T) {
		muxedOther := mustMuxed(otherIssuer, 99)
		ev, err := ref.Detect(entity.Public, "USDC:"+muxedOther, asOf)
		if err != nil || len(ev) != 1 {
			t.Fatalf("Detect(muxed other) = (%v, %v), want 1 evidence item", ev, err)
		}
		wantEntity := "public|asset|USDC:" + otherIssuer
		if ev[0].Entity != wantEntity {
			t.Fatalf("entity = %q, want %q", ev[0].Entity, wantEntity)
		}
		if got, _ := ev[0].Fact("issuer"); got != otherIssuer {
			t.Fatalf("issuer fact = %q, want %q", got, otherIssuer)
		}
		if got, _ := ev[0].Fact("asset"); got != "USDC:"+otherIssuer {
			t.Fatalf("asset fact = %q, want %q", got, "USDC:"+otherIssuer)
		}
	})
}

func TestDetectorsConcurrentRaceFree(t *testing.T) {
	t.Parallel()

	const workers = 50
	const iters = 10

	usdc, eur1, eur2, other := acct("USDCREF"), acct("EURONE"), acct("EURTWO"), acct("OTHER")
	ref := mustRef(t, map[string][]string{
		"USDC": {usdc},
		"EURC": {eur1, eur2},
		"XLM":  nil,
	})

	assets := []string{
		"USDC:" + usdc,
		"EURC:" + eur2,
		"USDC:" + other,
		"U5DC:" + other,
		"USDCx:" + other,
		"XLM:" + other,
		"GOAT:" + other,
		"native",
	}

	want := make([][]detectors.Evidence, len(assets))
	for i, asset := range assets {
		ev, err := ref.Detect(entity.Testnet, asset, asOf)
		if err != nil {
			t.Fatalf("sequential Detect(%q): %v", asset, err)
		}
		want[i] = ev
	}

	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for it := 0; it < iters; it++ {
				for i, asset := range assets {
					got, err := ref.Detect(entity.Testnet, asset, asOf)
					if err != nil {
						errCh <- fmt.Errorf("goroutine %d Detect(%q): %v", id, asset, err)
						return
					}
					if !reflect.DeepEqual(got, want[i]) {
						errCh <- fmt.Errorf("goroutine %d Detect(%q): got %+v, want %+v", id, asset, got, want[i])
						return
					}
				}
			}
		}(g)
	}
	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}
