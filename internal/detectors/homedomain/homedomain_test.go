package homedomain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/monitoring"
)

const (
	testdata = "../../../testdata/detectors/homedomain"
	issuer   = "GHOMEDOMAINISSUERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	asset    = "USDC:" + issuer
	domain   = "issuer.example"
	tomlURL  = "https://issuer.example/.well-known/stellar.toml"
)

var (
	asOf      = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	fetchedAt = asOf.Add(-30 * time.Second)
)

func okInput(body []byte) Input {
	return Input{
		Network: entity.Testnet, Asset: asset, HomeDomain: domain, AsOf: asOf,
		Fetch: Fetch{URL: tomlURL, FinalURL: tomlURL, Status: 200, Body: body, FetchedAt: fetchedAt},
	}
}

func fact(t *testing.T, e detectors.Evidence, name string) string {
	t.Helper()
	v, ok := e.Fact(name)
	if !ok {
		t.Fatalf("fact %q missing in %+v", name, e.Facts)
	}
	return v
}

func one(t *testing.T, in Input) detectors.Evidence {
	t.Helper()
	r, err := Detect(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Evidence) != 1 || len(r.NotChecked) != 0 {
		t.Fatalf("want one evidence, got %+v", r)
	}
	if err := r.Evidence[0].Validate(); err != nil {
		t.Fatal(err)
	}
	return r.Evidence[0]
}

func TestListed(t *testing.T) {
	body := fmt.Appendf(nil, "[[CURRENCIES]]\ncode=\"USDC\"\nissuer=\"%s\"\n", issuer)
	r, err := Detect(okInput(body))
	if err != nil || len(r.Evidence) != 0 || len(r.NotChecked) != 0 {
		t.Fatalf("got %+v, %v", r, err)
	}
}

func TestNotListedEvidence(t *testing.T) {
	body := []byte("[[CURRENCIES]]\ncode=\"USDC\"\nissuer=\"" + strings.ToLower(issuer) + "\"\n")
	in := okInput(body)
	in.HomeDomain = "Issuer.EXAMPLE."
	e := one(t, in)
	if e.Detector != Code || e.Class != detectors.ClassDomain || e.MaxLevel != detectors.MaxAutomatedLevel {
		t.Fatalf("bad header %+v", e)
	}
	if e.Entity != "testnet|asset|"+asset || !e.ObservedAt.Equal(asOf) {
		t.Fatalf("bad entity/observed_at %q %v", e.Entity, e.ObservedAt)
	}
	for name, want := range map[string]string{
		"reason": ReasonNotListed, "home_domain": domain, "toml_url": tomlURL,
		"fetched_at": "2026-10-27T11:59:30Z", "issuer_case_differs": "true",
		"code_listed_other_issuer": "false", "currency_entries": "1", "invalid_entries": "0",
	} {
		if got := fact(t, e, name); got != want {
			t.Errorf("fact %s = %q, want %q", name, got, want)
		}
	}
	sum := fact(t, e, "toml_sha256")
	if len(e.Artifacts) != 1 || e.Artifacts[0].SHA256 != sum || e.Artifacts[0].Kind != ArtifactStellarTOML ||
		!e.Artifacts[0].FetchedAt.Equal(fetchedAt) || e.Artifacts[0].URL != tomlURL {
		t.Fatalf("bad artifact %+v", e.Artifacts)
	}
}

func TestFetchFailures(t *testing.T) {
	timeout := fmt.Errorf("get: %w", context.DeadlineExceeded)
	for name, tc := range map[string]struct {
		err    error
		status int
		want   string
	}{
		"blocked":   {fetcher.ErrBlocked, 0, "blocked"},
		"too large": {fetcher.ErrTooLarge, 0, "too_large"},
		"timeout":   {timeout, 0, "timeout"},
		"dns":       {errors.New("no such host"), 0, "unreachable"},
		"http 500":  {nil, 500, "http_status"},
		"redirect":  {nil, 301, "http_status"},
	} {
		t.Run(name, func(t *testing.T) {
			in := okInput(nil)
			in.Fetch.Err, in.Fetch.Status = tc.err, tc.status
			e := one(t, in)
			if fact(t, e, "reason") != ReasonFetchFailed || fact(t, e, "fetch_error") != tc.want {
				t.Fatalf("facts %+v", e.Facts)
			}
			if len(e.Artifacts) != 0 {
				t.Fatal("no artifact expected without a body")
			}
		})
	}
}

func TestInvalidHomeDomain(t *testing.T) {
	for _, d := range []string{"exämple.com", "localhost", "issuer.example/path", "a\u202e.com", strings.Repeat("a.", 200) + "com"} {
		in := okInput(nil)
		in.HomeDomain = d
		in.Fetch = Fetch{}
		e := one(t, in)
		if fact(t, e, "fetch_error") != "invalid_domain" {
			t.Fatalf("%q: %+v", d, e.Facts)
		}
		if _, ok := e.Fact("home_domain"); ok {
			t.Fatalf("%q: untrusted domain copied into facts", d)
		}
	}
}

// An IP-shaped home_domain passes the domain shape check; the fetcher
// refuses IP literals, and that refusal is evidence, not a clean result.
func TestIPHomeDomainBlockedByFetcher(t *testing.T) {
	in := okInput(nil)
	in.HomeDomain = "127.0.0.1"
	in.Fetch = Fetch{URL: "https://127.0.0.1/.well-known/stellar.toml", Err: fetcher.ErrBlocked, FetchedAt: fetchedAt}
	e := one(t, in)
	if fact(t, e, "reason") != ReasonFetchFailed || fact(t, e, "fetch_error") != "blocked" {
		t.Fatalf("facts %+v", e.Facts)
	}
}

func TestHugeTOML(t *testing.T) {
	body := []byte("[[CURRENCIES]]\ncode=\"USDC\"\nissuer=\"" + issuer + "\"\n# " + strings.Repeat("x", MaxTOMLBytes))
	e := one(t, okInput(body))
	if fact(t, e, "reason") != ReasonUnparsable || fact(t, e, "parse_error") != "too_large" {
		t.Fatalf("facts %+v", e.Facts)
	}
	if len(e.Artifacts) != 1 {
		t.Fatal("oversized body must still be hashed")
	}
}

func TestHostileStructures(t *testing.T) {
	deep := "x = " + strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
	deepTable := "x = " + strings.Repeat("{a=", 5000) + "1" + strings.Repeat("}", 5000)
	for name, body := range map[string]string{
		"deep arrays":        deep,
		"deep inline tables": deepTable,
		"unterminated array": "x = [1, 2",
		"bad escape":         `x = "\q"`,
		"short unicode":      `x = "\u12"`,
		"surrogate":          `x = "\uD800"`,
		"lone CR":            "x = 1\ry = 2",
		"bare word value":    "x = hello",
		"empty value":        "x = ",
		"header garbage":     "[[CURRENCIES]] x",
		"unclosed header":    "[[CURRENCIES]\ncode='USDC'",
		"dup table":          "[a]\n[a]",
		"multiline key":      `"""k""" = 1`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCurrencies([]byte(body)); err == nil {
				t.Fatal("want parse error")
			}
			e := one(t, okInput([]byte(body)))
			if fact(t, e, "reason") != ReasonUnparsable {
				t.Fatalf("facts %+v", e.Facts)
			}
		})
	}
}

func TestParserAcceptsValidTOML(t *testing.T) {
	for name, body := range map[string]string{
		"empty":           "",
		"comments only":   "# a\n\n   # b",
		"quoted keys":     `"a b".'c' = 1`,
		"dotted key":      "a.b.c = true",
		"arrays":          "a = [ [1,2], ['x', \"y\"], [], ]",
		"dates":           "a = 1979-05-27T07:32:00-08:00\nb = 1979-05-27\nc = 07:32:00",
		"numbers":         "a = -0x1F\nb = 1e-3\nc = inf\nd = -nan",
		"quotes at end":   "a = \"\"\"x\"\"\"\"\"\nb = '''y'''''",
		"empty inline":    "a = {}",
		"tabs":            "\ta\t=\t1\t# c",
		"sub array table": "[[CURRENCIES]]\ncode='A'\n[[CURRENCIES.x]]\n[[CURRENCIES]]\ncode='B'\n[[CURRENCIES.x]]",
	} {
		if _, err := parseCurrencies([]byte(body)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParserValues(t *testing.T) {
	got, err := parseCurrencies([]byte("[[CURRENCIES]]\ncode = \"\"\"\nUS\\\n   DC\"\"\"\nissuer = 'G\\x'\n[[CURRENCIES]]\ncode_template = \"\\u0041??\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].code != "USDC" || got[0].issuer != `G\x` || got[1].codeTemplate != "A??" {
		t.Fatalf("got %+v", got)
	}
}

func TestInvalidInput(t *testing.T) {
	cases := map[string]func(*Input){
		"zero as_of":         func(in *Input) { in.AsOf = time.Time{} },
		"bad network":        func(in *Input) { in.Network = "mainnet" },
		"native":             func(in *Input) { in.Asset = "native" },
		"lowercase issuer":   func(in *Input) { in.Asset = "USDC:" + strings.ToLower(issuer) },
		"zero fetched_at":    func(in *Input) { in.Fetch.FetchedAt = time.Time{} },
		"fetched after":      func(in *Input) { in.Fetch.FetchedAt = asOf.Add(time.Second) },
		"wrong fetch URL":    func(in *Input) { in.Fetch.URL = "https://other.example/.well-known/stellar.toml" },
		"missing fetch URL":  func(in *Input) { in.Fetch.URL = "" },
		"non-ASCII asset":    func(in *Input) { in.Asset = "USD\u0421:" + issuer },
		"bidi in asset code": func(in *Input) { in.Asset = "US\u202eDC:" + issuer },
	}
	for name, mut := range cases {
		in := okInput([]byte(""))
		mut(&in)
		if _, err := Detect(in); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	in := okInput(nil)
	in.HomeDomain = ""
	if _, err := Detect(in); !errors.Is(err, ErrNoHomeDomain) {
		t.Errorf("no home_domain: %v", err)
	}
}

// TestHomeDomainCurrenciesMismatchCases covers issue #148: a valid
// stellar.toml that omits [[CURRENCIES]], lists another issuer for the same
// code, or lists another code for the same issuer must never look consistent.
func TestHomeDomainCurrenciesMismatchCases(t *testing.T) {
	otherIssuer := "GSECONDISSUERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cases := []struct {
		name             string
		body             string
		wantEntries      string
		wantCodeOtherIss string
		wantCaseDiffers  string
	}{
		{
			name:             "missing CURRENCIES array",
			body:             "VERSION = \"2.7.0\"\n",
			wantEntries:      "0",
			wantCodeOtherIss: "false",
			wantCaseDiffers:  "false",
		},
		{
			name:             "empty CURRENCIES array",
			body:             "CURRENCIES = []\n",
			wantEntries:      "0",
			wantCodeOtherIss: "false",
			wantCaseDiffers:  "false",
		},
		{
			name:             "matching code with wrong issuer",
			body:             fmt.Sprintf("[[CURRENCIES]]\ncode = \"USDC\"\nissuer = \"%s\"\n", otherIssuer),
			wantEntries:      "1",
			wantCodeOtherIss: "true",
			wantCaseDiffers:  "false",
		},
		{
			name:             "matching issuer with wrong code",
			body:             fmt.Sprintf("[[CURRENCIES]]\ncode = \"EURC\"\nissuer = \"%s\"\n", issuer),
			wantEntries:      "1",
			wantCodeOtherIss: "false",
			wantCaseDiffers:  "false",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := one(t, okInput([]byte(tc.body)))
			if got := fact(t, e, "reason"); got != ReasonNotListed {
				t.Fatalf("reason = %q, want %q; an absent or mismatched entry must not yield consistent", got, ReasonNotListed)
			}
			if got := fact(t, e, "currency_entries"); got != tc.wantEntries {
				t.Errorf("currency_entries = %q, want %q", got, tc.wantEntries)
			}
			if got := fact(t, e, "code_listed_other_issuer"); got != tc.wantCodeOtherIss {
				t.Errorf("code_listed_other_issuer = %q, want %q", got, tc.wantCodeOtherIss)
			}
			if got := fact(t, e, "issuer_case_differs"); got != tc.wantCaseDiffers {
				t.Errorf("issuer_case_differs = %q, want %q", got, tc.wantCaseDiffers)
			}
		})
	}
}

// TestHomeDomainIDNAndLengthBounds covers issue #146: raw IDNs, malformed
// punycode A-labels and overlong domains must be rejected without panicking,
// while valid punycode domains normalize per schemas/canonical-key.md.
func TestHomeDomainIDNAndLengthBounds(t *testing.T) {
	valid253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".com"
	if len(valid253) != 253 {
		t.Fatalf("test fixture length = %d, want 253", len(valid253))
	}
	over253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 58) + ".com"

	for _, tc := range []struct {
		name    string
		input   string
		want    string
		wantErr entity.ErrorCode
	}{
		{name: "valid punycode A-label", input: "xn--exmple-cua.com", want: "testnet|domain|xn--exmple-cua.com"},
		{name: "punycode upper case with trailing dot", input: "XN--EXMPLE-CUA.COM.", want: "testnet|domain|xn--exmple-cua.com"},
		{name: "max length 253 accepted", input: valid253, want: "testnet|domain|" + valid253},
		{name: "raw non-ASCII IDN rejected", input: "exämple.com", wantErr: entity.ErrNonASCII},
		{name: "Cyrillic homoglyph rejected", input: "еxample.com", wantErr: entity.ErrNonASCII},
		{name: "punycode with empty payload", input: "xn--.com", wantErr: entity.ErrInvalidKey},
		{name: "punycode ending in hyphen", input: "xn--a-.com", wantErr: entity.ErrInvalidKey},
		{name: "punycode starting with hyphen", input: "-xn--a.com", wantErr: entity.ErrInvalidKey},
		{name: "empty label from double trailing dot", input: "example.com..", wantErr: entity.ErrInvalidKey},
		{name: "label over 63 bytes", input: strings.Repeat("a", 64) + ".com", wantErr: entity.ErrInvalidKey},
		{name: "domain over 253 bytes", input: over253, wantErr: entity.ErrInvalidKey},
		{name: "domain over 300 bytes", input: strings.Repeat("a", 400) + ".com", wantErr: entity.ErrInvalidKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := entity.Canonical(entity.Testnet, entity.Domain, tc.input)
			if tc.wantErr != "" {
				var e *entity.Error
				if !errors.As(err, &e) || e.Code != tc.wantErr {
					t.Fatalf("Canonical(%q) = %q, %v; want error %q", tc.input, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Canonical(%q) = %q, %v; want %q", tc.input, got, err, tc.want)
			}
		})
	}

	// Invalid domains become evidence, never a clean result and never a panic.
	for _, d := range []string{
		"xn--.com", "xn--a-.com", "example.com..",
		strings.Repeat("a", 64) + ".com", over253, strings.Repeat("a", 10_000) + ".com",
	} {
		in := okInput(nil)
		in.HomeDomain = d
		in.Fetch = Fetch{}
		e := one(t, in)
		if got := fact(t, e, "fetch_error"); got != "invalid_domain" {
			t.Errorf("domain %q: fetch_error = %q, want invalid_domain", d, got)
		}
		if _, ok := e.Fact("home_domain"); ok {
			t.Errorf("domain %q: untrusted domain copied into facts", d)
		}
	}

	// A valid A-label with upper case and a trailing dot is normalized before
	// fetching, and the normalized domain is the one recorded in facts.
	const puny = "xn--exmple-cua.com"
	punyURL := "https://" + puny + "/.well-known/stellar.toml"
	in := Input{
		Network: entity.Testnet, Asset: asset, HomeDomain: "XN--EXMPLE-CUA.COM.", AsOf: asOf,
		Fetch: Fetch{
			URL: punyURL, FinalURL: punyURL, Status: 200, FetchedAt: fetchedAt,
			Body: fmt.Appendf(nil, "[[CURRENCIES]]\ncode = \"USDC\"\nissuer = \"%s\"\n", "GSECONDISSUERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		},
	}
	e := one(t, in)
	if got := fact(t, e, "home_domain"); got != puny {
		t.Errorf("home_domain = %q, want %q", got, puny)
	}
	if got := fact(t, e, "toml_url"); got != punyURL {
		t.Errorf("toml_url = %q, want %q", got, punyURL)
	}
}

// TestHomeDomainReverificationDecay covers issue #147: a matching stellar.toml
// at t0 is consistent (no mismatch evidence), and an updated file that drops
// the asset at t1 produces a mismatch observation with its own as_of. The
// detector is pure; stored evidence rows are appended by the pipeline, never
// rewritten, so both observations keep their distinct timestamps.
func TestHomeDomainReverificationDecay(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	matching := fmt.Appendf(nil, "[[CURRENCIES]]\ncode = \"USDC\"\nissuer = \"%s\"\n", issuer)
	updated := fmt.Appendf(nil, "[[CURRENCIES]]\ncode = \"EURC\"\nissuer = \"%s\"\n", issuer)
	at := func(asOf time.Time, body []byte) Input {
		in := okInput(body)
		in.AsOf = asOf
		in.Fetch.FetchedAt = asOf.Add(-30 * time.Second)
		return in
	}

	type observation struct {
		asOf time.Time
		res  Result
	}
	observations := make([]observation, 0, 2)

	r0, err := Detect(at(t0, matching))
	if err != nil {
		t.Fatalf("t0 Detect: %v", err)
	}
	if len(r0.Evidence) != 0 || len(r0.NotChecked) != 0 {
		t.Fatalf("t0 matching stellar.toml = %+v; want consistent with no evidence", r0)
	}
	observations = append(observations, observation{asOf: t0, res: r0})

	r1, err := Detect(at(t1, updated))
	if err != nil {
		t.Fatalf("t1 Detect: %v", err)
	}
	if len(r1.Evidence) != 1 || len(r1.NotChecked) != 0 {
		t.Fatalf("t1 updated stellar.toml = %+v; want one mismatch evidence", r1)
	}
	e := r1.Evidence[0]
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := fact(t, e, "reason"); got != ReasonNotListed {
		t.Errorf("reason = %q, want %q", got, ReasonNotListed)
	}
	if !e.ObservedAt.Equal(t1) || e.ObservedAt.Equal(t0) {
		t.Errorf("t1 evidence observed_at = %v, want %v and distinct from %v", e.ObservedAt, t1, t0)
	}
	observations = append(observations, observation{asOf: t1, res: r1})

	// Both observations stay distinct and the earlier result remains unchanged.
	if len(observations) != 2 || !observations[0].asOf.Before(observations[1].asOf) {
		t.Fatalf("observations = %+v; want two distinct as_of timestamps", observations)
	}
	if len(observations[0].res.Evidence) != 0 {
		t.Errorf("t0 observation changed after t1 re-verification: %+v", observations[0].res)
	}
}

func TestTemplateMatches(t *testing.T) {
	for _, tc := range []struct {
		tmpl, code string
		want       bool
	}{
		{"CORN????????", "CORN20180604", true},
		{"US??", "USDC", true},
		{"US??", "USD", false},
		{"US??", "usdc", false},
		{"", "", false},
	} {
		if got := templateMatches(tc.tmpl, tc.code); got != tc.want {
			t.Errorf("%q %q = %v", tc.tmpl, tc.code, got)
		}
	}
}

// Golden-corpus-style test over synthetic labeled fixtures.
func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		AsOf       time.Time      `json:"as_of"`
		FetchedAt  time.Time      `json:"fetched_at"`
		Network    entity.Network `json:"network"`
		Asset      string         `json:"asset"`
		HomeDomain string         `json:"home_domain"`
		Cases      []struct {
			Name       string `json:"name"`
			TOML       string `json:"toml"`
			FetchError string `json:"fetch_error"`
			Status     int    `json:"status"`
			Expect     string `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	url, _ := fetcher.StellarTOMLURL(c.HomeDomain)
	used := map[string]bool{}
	for _, tc := range c.Cases {
		in := Input{Network: c.Network, Asset: c.Asset, HomeDomain: c.HomeDomain, AsOf: c.AsOf,
			Fetch: Fetch{URL: url, FinalURL: url, Status: 200, FetchedAt: c.FetchedAt}}
		if tc.TOML != "" {
			used[tc.TOML] = true
			if in.Fetch.Body, err = os.ReadFile(filepath.Join(testdata, tc.TOML)); err != nil {
				t.Fatal(err)
			}
		}
		if tc.FetchError != "" {
			in.Fetch.Err = errors.New(tc.FetchError)
		}
		if tc.Status != 0 {
			in.Fetch.Status = tc.Status
		}
		r, err := Detect(in)
		if err != nil {
			t.Errorf("%s: %v", tc.Name, err)
			continue
		}
		var got string
		switch {
		case len(r.NotChecked) > 0:
			got = "not_checked"
		case len(r.Evidence) == 0:
			got = "listed"
		default:
			got, _ = r.Evidence[0].Fact("reason")
			if err := r.Evidence[0].Validate(); err != nil {
				t.Errorf("%s: %v", tc.Name, err)
			}
		}
		if got != tc.Expect {
			t.Errorf("%s: got %s, want %s", tc.Name, got, tc.Expect)
		}
	}
	files, _ := filepath.Glob(filepath.Join(testdata, "*.toml"))
	for _, f := range files {
		if !used[filepath.Base(f)] {
			t.Errorf("fixture %s has no labeled case", filepath.Base(f))
		}
	}
}

func TestHomeDomainOutcomeMetrics(t *testing.T) {
	var logBuf bytes.Buffer
	metrics := monitoring.NewDetectorMetrics(slog.New(slog.NewJSONHandler(&logBuf, nil)))

	// Success (listed asset) -> ok
	okBody := fmt.Appendf(nil, "[[CURRENCIES]]\ncode=\"USDC\"\nissuer=\"%s\"\n", issuer)
	inOK := okInput(okBody)
	inOK.Observer = metrics
	if _, err := Detect(inOK); err != nil {
		t.Fatalf("ok Detect: %v", err)
	}

	// Success (valid TOML, asset not listed) -> ok
	notListed := okInput([]byte("[[CURRENCIES]]\ncode=\"EURC\"\nissuer=\"" + issuer + "\"\n"))
	notListed.Observer = metrics
	if _, err := Detect(notListed); err != nil {
		t.Fatalf("not-listed Detect: %v", err)
	}

	// Timeout -> timeout
	inTimeout := okInput(nil)
	inTimeout.Fetch.Err = fmt.Errorf("fetch: %w", context.DeadlineExceeded)
	inTimeout.Observer = metrics
	if _, err := Detect(inTimeout); err != nil {
		t.Fatalf("timeout Detect: %v", err)
	}

	// SSRF refusal -> ssrf_blocked
	inSSRF := okInput(nil)
	inSSRF.HomeDomain = "127.0.0.1"
	inSSRF.Fetch = Fetch{
		URL:       "https://127.0.0.1/.well-known/stellar.toml",
		Err:       fetcher.ErrBlocked,
		FetchedAt: fetchedAt,
	}
	inSSRF.Observer = metrics
	if _, err := Detect(inSSRF); err != nil {
		t.Fatalf("ssrf Detect: %v", err)
	}

	// Other fetch/parse failure -> error
	inErr := okInput(nil)
	inErr.Fetch.Status = 500
	inErr.Observer = metrics
	if _, err := Detect(inErr); err != nil {
		t.Fatalf("http 500 Detect: %v", err)
	}

	if got := metrics.Count(Code, monitoring.OutcomeOK); got != 2 {
		t.Errorf("ok count = %d, want 2", got)
	}
	if got := metrics.Count(Code, monitoring.OutcomeTimeout); got != 1 {
		t.Errorf("timeout count = %d, want 1", got)
	}
	if got := metrics.Count(Code, monitoring.OutcomeSSRFBlocked); got != 1 {
		t.Errorf("ssrf_blocked count = %d, want 1", got)
	}
	if got := metrics.Count(Code, monitoring.OutcomeError); got != 1 {
		t.Errorf("error count = %d, want 1", got)
	}

	// Structured logs must never contain issuer addresses or raw URLs.
	logged := logBuf.String()
	for _, forbidden := range []string{issuer, tomlURL, "127.0.0.1", "issuer.example"} {
		if strings.Contains(logged, forbidden) {
			t.Errorf("unbounded value %q leaked into detector metric logs:\n%s", forbidden, logged)
		}
	}
}

func TestDomainLookalikeIDNPrototype(t *testing.T) {
	ref, err := NewDomainReference([]string{"stellar.org", "circle.com", "lobster.co"})
	if err != nil {
		t.Fatalf("NewDomainReference: %v", err)
	}

	t.Run("skeleton normalizes ASCII and punycode confusables", func(t *testing.T) {
		stellarSkel, err := DomainSkeleton("stellar.org")
		if err != nil {
			t.Fatalf("DomainSkeleton(stellar.org): %v", err)
		}
		for _, variant := range []string{
			"STELLAR.ORG.",
			"ste11ar.org",
			"5tellar.org",
			"stella1.org", // different skeleton (r != i), checked below
		} {
			got, err := DomainSkeleton(variant)
			if err != nil {
				t.Fatalf("DomainSkeleton(%q): %v", variant, err)
			}
			if variant == "stella1.org" {
				if got == stellarSkel {
					t.Errorf("stella1.org should not equal stellar.org skeleton %q", stellarSkel)
				}
				continue
			}
			if got != stellarSkel {
				t.Errorf("DomainSkeleton(%q) = %q, want %q", variant, got, stellarSkel)
			}
		}

		// Punycode A-labels for stеllar.org (Cyrillic е U+0435) and exämple.com (Latin ä U+00E4).
		for _, tc := range []struct {
			puny string
			want string
		}{
			{"xn--stllar-4of.org", stellarSkel},
			{"XN--STLLAR-4OF.ORG.", stellarSkel},
			{"xn--exmple-cua.com", "exampie.com"},
			{"xn--pple-43d.com", "appie.com"},
		} {
			got, err := DomainSkeleton(tc.puny)
			if err != nil {
				t.Fatalf("DomainSkeleton(%q): %v", tc.puny, err)
			}
			if got != tc.want {
				t.Errorf("DomainSkeleton(%q) = %q, want %q", tc.puny, got, tc.want)
			}
		}
	})

	t.Run("benign subdomains, punycode lookalikes, and subdomain impersonation", func(t *testing.T) {
		cases := []struct {
			name      string
			candidate string
			wantRef   string
			wantKind  string
		}{
			{name: "exact reference domain", candidate: "stellar.org"},
			{name: "benign single subdomain", candidate: "api.stellar.org"},
			{name: "benign nested subdomain", candidate: "horizon.v2.stellar.org"},
			{name: "benign uppercase trailing dot subdomain", candidate: "WWW.STELLAR.ORG."},
			{name: "unrelated domain", candidate: "example.com"},
			{name: "ASCII confusable domain", candidate: "ste11ar.org", wantRef: "stellar.org", wantKind: DomainMatchConfusable},
			{name: "ASCII confusable with subdomain", candidate: "app.ste11ar.org", wantRef: "stellar.org", wantKind: DomainMatchConfusable},
			{name: "punycode Cyrillic lookalike", candidate: "xn--stllar-4of.org", wantRef: "stellar.org", wantKind: DomainMatchConfusable},
			{name: "punycode lookalike with subdomain", candidate: "wallet.xn--stllar-4of.org", wantRef: "stellar.org", wantKind: DomainMatchConfusable},
			{name: "raw Unicode Cyrillic lookalike", candidate: "stеllar.org", wantRef: "stellar.org", wantKind: DomainMatchConfusable},
			{name: "subdomain impersonation direct", candidate: "stellar.org.attacker.tld", wantRef: "stellar.org", wantKind: DomainMatchSubdomainImpersonation},
			{name: "subdomain impersonation nested", candidate: "login.stellar.org.attacker.tld", wantRef: "stellar.org", wantKind: DomainMatchSubdomainImpersonation},
			{name: "subdomain impersonation punycode", candidate: "xn--stllar-4of.org.attacker.tld", wantRef: "stellar.org", wantKind: DomainMatchSubdomainImpersonation},
			{name: "subdomain impersonation hyphenated", candidate: "stellar-org.attacker.tld", wantRef: "stellar.org", wantKind: DomainMatchSubdomainImpersonation},
			{name: "digraph confusable rn->m", candidate: "circle.corn", wantRef: "circle.com", wantKind: DomainMatchConfusable},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				matches, err := ref.MatchDomain(tc.candidate)
				if err != nil {
					t.Fatalf("MatchDomain(%q): %v", tc.candidate, err)
				}
				if tc.wantRef == "" {
					if len(matches) != 0 {
						t.Fatalf("MatchDomain(%q) = %+v, want no matches", tc.candidate, matches)
					}
					return
				}
				if len(matches) != 1 {
					t.Fatalf("MatchDomain(%q) got %d matches %+v, want 1", tc.candidate, len(matches), matches)
				}
				m := matches[0]
				if m.Detector != DomainLookalikeCode || m.ReferenceDomain != tc.wantRef || m.Kind != tc.wantKind {
					t.Fatalf("MatchDomain(%q) = %+v, want ref=%q kind=%q", tc.candidate, m, tc.wantRef, tc.wantKind)
				}
			})
		}
	})

	t.Run("rejects malformed punycode and unsafe domains", func(t *testing.T) {
		for _, bad := range []string{
			"",
			"localhost",
			"xn--.org",
			"xn--a-.org",
			"xn--9999999999999999999999.org",
			"xn--abc9.org",
			"stellar.org..",
			"st\u202eellar.org",
			strings.Repeat("a", 64) + ".org",
		} {
			if _, err := ref.MatchDomain(bad); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("MatchDomain(%q): got %v, want ErrInvalidInput", bad, err)
			}
		}
	})
}

func TestDetectorsConcurrentRaceFree(t *testing.T) {
	t.Parallel()

	const workers = 50
	const iters = 10

	metrics := monitoring.NewDetectorMetrics(nil)
	domRef, err := NewDomainReference([]string{"stellar.org", "circle.com"})
	if err != nil {
		t.Fatalf("NewDomainReference: %v", err)
	}

	okBody := fmt.Appendf(nil, "[[CURRENCIES]]\ncode=\"USDC\"\nissuer=\"%s\"\n", issuer)
	mismatchBody := []byte("[[CURRENCIES]]\ncode=\"EURC\"\nissuer=\"" + issuer + "\"\n")

	inputs := []Input{
		func() Input {
			in := okInput(okBody)
			in.Observer = metrics
			return in
		}(),
		func() Input {
			in := okInput(mismatchBody)
			in.Observer = metrics
			return in
		}(),
		func() Input {
			in := okInput(nil)
			in.Fetch.Err = fmt.Errorf("fetch: %w", context.DeadlineExceeded)
			in.Observer = metrics
			return in
		}(),
		func() Input {
			in := okInput(nil)
			in.HomeDomain = "127.0.0.1"
			in.Fetch = Fetch{URL: "https://127.0.0.1/.well-known/stellar.toml", Err: fetcher.ErrBlocked, FetchedAt: fetchedAt}
			in.Observer = metrics
			return in
		}(),
	}

	domains := []string{
		"api.stellar.org",
		"ste11ar.org",
		"xn--stllar-4of.org",
		"stellar.org.attacker.tld",
		"example.com",
	}

	// Sequential baseline (without observer so counts only measure concurrent run).
	wantResults := make([]Result, len(inputs))
	for i, in := range inputs {
		seqIn := in
		seqIn.Observer = nil
		res, err := Detect(seqIn)
		if err != nil {
			t.Fatalf("sequential Detect[%d]: %v", i, err)
		}
		wantResults[i] = res
	}
	wantMatches := make([][]DomainLookalikeMatch, len(domains))
	for i, d := range domains {
		m, err := domRef.MatchDomain(d)
		if err != nil {
			t.Fatalf("sequential MatchDomain(%q): %v", d, err)
		}
		wantMatches[i] = m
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
				for i, in := range inputs {
					got, err := Detect(in)
					if err != nil {
						errCh <- fmt.Errorf("goroutine %d Detect[%d]: %v", id, i, err)
						return
					}
					if !reflect.DeepEqual(got, wantResults[i]) {
						errCh <- fmt.Errorf("goroutine %d Detect[%d]: got %+v, want %+v", id, i, got, wantResults[i])
						return
					}
				}
				for i, d := range domains {
					got, err := domRef.MatchDomain(d)
					if err != nil {
						errCh <- fmt.Errorf("goroutine %d MatchDomain(%q): %v", id, d, err)
						return
					}
					if !reflect.DeepEqual(got, wantMatches[i]) {
						errCh <- fmt.Errorf("goroutine %d MatchDomain(%q): got %+v, want %+v", id, d, got, wantMatches[i])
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

	wantPerRun := int64(workers * iters)
	if got := metrics.Count(Code, monitoring.OutcomeOK); got != 2*wantPerRun {
		t.Errorf("concurrent ok count = %d, want %d", got, 2*wantPerRun)
	}
	if got := metrics.Count(Code, monitoring.OutcomeTimeout); got != wantPerRun {
		t.Errorf("concurrent timeout count = %d, want %d", got, wantPerRun)
	}
	if got := metrics.Count(Code, monitoring.OutcomeSSRFBlocked); got != wantPerRun {
		t.Errorf("concurrent ssrf_blocked count = %d, want %d", got, wantPerRun)
	}
}
