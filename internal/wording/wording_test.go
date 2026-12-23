package wording

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	root "github.com/SoroSentinel/Sorosentinel-intel/wording"
)

func testConfig() Config {
	return Config{MethodologyURL: "https://sorosentinel.invalid/m", ReviewURL: "https://sorosentinel.invalid/r"}
}

// The standard attribution is the mandatory legal disclaimer. It must parse,
// keep its required text and placeholders, and pass the blocklist lint.
func TestStandardAttributionLoadsAndLints(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	a, ok := reg.attributions["standard_v1"]
	if !ok {
		t.Fatal("standard_v1 attribution not loaded")
	}
	if a.ID != "standard_v1" {
		t.Fatalf("id = %q", a.ID)
	}
	if strings.TrimSpace(a.Text) == "" {
		t.Fatal("attribution text is empty")
	}
	if !strings.Contains(a.Text, "indicator, not a determination of intent or wrongdoing") {
		t.Fatalf("disclaimer text missing: %q", a.Text)
	}
	if len(lintStatus(a.Status)) > 0 {
		t.Fatalf("status = %q", a.Status)
	}
	for _, slot := range requiredAttributionSlots {
		if !strings.Contains(a.Text, "{"+slot+"}") {
			t.Errorf("missing required placeholder {%s}", slot)
		}
	}
	if terms := reg.BlockedTerms(a.Text); len(terms) > 0 {
		t.Fatalf("blocked terms in attribution: %v", terms)
	}
	for _, p := range reg.Lint() {
		if p.Where == "attribution standard_v1" {
			t.Fatalf("attribution lint problem: %v", p)
		}
	}
}

func TestEmbeddedRegistryLintsClean(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if p := reg.Lint(); len(p) > 0 {
		t.Fatalf("lint problems: %v", p)
	}
}

// The shipped template is a draft until counsel approves it, so production
// rendering must fail closed and leave only facts.
func TestEmbeddedDraftTemplateFailsClosed(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	asset, _ := NewValue(SlotAssetKey, "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	issuer, _ := NewValue(SlotAccount, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
	req := Request{
		TemplateID: "asset.lookalike.v1", Level: signal.Caution,
		AsOf: time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC), Method: "D-ASSET-LOOKALIKE", RulesetVersion: "2026.10.1",
		Slots: map[string]Value{"known_asset": asset, "known_issuer": issuer},
	}
	stmt, err := rnd.Render(req)
	var we *Error
	if !errors.As(err, &we) || we.Code != ErrNotApproved {
		t.Fatalf("want not_approved, got %v", err)
	}
	if stmt.Text != "" || stmt.Attribution != "" {
		t.Fatal("prose returned on failure")
	}
	if f := Facts(req); f["known_issuer"] == "" || f["as_of"] != "2026-10-26T14:02:00Z" {
		t.Fatalf("facts fallback incomplete: %v", f)
	}
}

// Unknown, mistyped or empty template IDs must fail closed with the typed
// ErrUnknownTemplate error: never an empty statement and never a panic.
func TestRendererUnknownTemplateID(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"",
		"no.such.template",
		"asset.lookalike",       // real ID missing the version suffix
		"asset.lookalike.v2",    // real template, wrong version
		"Asset.Lookalike.V1",    // real template, wrong case
		"asset.lookalike.v1 ",   // real template, trailing space
		"../asset.lookalike.v1", // traversal-looking input
	} {
		stmt, err := rnd.Render(Request{TemplateID: id})
		var we *Error
		if !errors.As(err, &we) || we.Code != ErrUnknownTemplate {
			t.Errorf("%q: want ErrUnknownTemplate, got %v", id, err)
			continue
		}
		if stmt.Text != "" || stmt.Attribution != "" {
			t.Errorf("%q: prose returned on failure", id)
		}
	}
}

func TestBlocklistMatching(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	hits := []string{"Scam", "SCAMS", "scammed", "rug  pull", "rug-pull", "Rug_Pulls", "designed to", "fraudulent", "hacker", "Ponzi"}
	for _, s := range hits {
		if len(reg.BlockedTerms("x "+s+" y")) == 0 {
			t.Errorf("%q not blocked", s)
		}
	}
	misses := []string{"scampi", "hackathon", "fakery", "designer", "unsafe-ish"}
	for _, s := range misses {
		if got := reg.BlockedTerms(s); len(got) > 0 {
			t.Errorf("%q falsely blocked: %v", s, got)
		}
	}
}

func lintOne(t *testing.T, tmpl Template) []string {
	t.Helper()
	reg, err := NewRegistry([]Template{tmpl}, []Attribution{{
		ID: "a_v1", Status: StatusApproved,
		Text: "{method} {ruleset_version} {as_of}. This is an indicator, not a determination of intent or wrongdoing. {methodology_url} {review_url}",
	}}, Blocklist{Terms: []string{"scam", "designed to"}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range reg.Lint() {
		out = append(out, p.Msg)
	}
	return out
}

func TestLintCatchesBadTemplates(t *testing.T) {
	good := Template{
		ID: "x.y.v1", SignalLevels: []signal.Public{signal.Caution},
		Text: "Asset {asset} observed {as_of}.", Slots: map[string]SlotType{"asset": SlotAssetKey},
		Attribution: "a_v1", Status: StatusDraft,
	}
	if p := lintOne(t, good); len(p) > 0 {
		t.Fatalf("good template flagged: %v", p)
	}
	cases := map[string]func(*Template){
		"blocked terms: scam":     func(t *Template) { t.Text = "This scam {asset} {as_of}" },
		"blocked terms: designed": func(t *Template) { t.Text = "Contract designed  to {asset}" },
		"not declared":            func(t *Template) { t.Text = "{asset} {other}" },
		"declared but unused":     func(t *Template) { t.Text = "nothing here" },
		"is reserved":             func(t *Template) { t.Slots = map[string]SlotType{"asset": SlotAssetKey, "as_of": SlotTimestamp} },
		"unknown type":            func(t *Template) { t.Slots = map[string]SlotType{"asset": "free_text"} },
		"not found":               func(t *Template) { t.Attribution = "missing_v1" },
		"printable ASCII":         func(t *Template) { t.Text = "Asset {asset} scаm" },
		"unknown status":          func(t *Template) { t.Status = "approved" },
		"unmatched":               func(t *Template) { t.Text = "Asset {asset" },
		"signal_levels is empty":  func(t *Template) { t.SignalLevels = nil },
		"not both":                func(t *Template) { t.Severities = []Severity{"high"} },
		"unknown severity":        func(t *Template) { t.SignalLevels = nil; t.Severities = []Severity{"severe"} },
		"unknown signal level":    func(t *Template) { t.SignalLevels = []signal.Public{"malicious"} },
		"id must look like":       func(t *Template) { t.ID = "Bad ID" },
	}
	for want, mutate := range cases {
		tmpl := good
		tmpl.Slots = map[string]SlotType{"asset": SlotAssetKey}
		mutate(&tmpl)
		p := lintOne(t, tmpl)
		if !strings.Contains(strings.Join(p, "|"), want) {
			t.Errorf("%s: problems %v do not mention %q", want, p, want)
		}
	}
}

func TestLintDocumentReportsLines(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	doc := "# Title\nThis asset is FAKE.\nA neutral line.\nIt was designed  to mislead."
	p := reg.LintDocument("page.md", doc)
	if len(p) != 2 || p[0].Where != "page.md:2" || p[1].Where != "page.md:4" {
		t.Fatalf("problems = %v", p)
	}
	if got := reg.LintDocument("ok.md", "No signals were observed as of the stated time."); len(got) != 0 {
		t.Fatalf("clean text flagged: %v", got)
	}
}

func TestLintRequiresAttributionDisclaimer(t *testing.T) {
	reg, err := NewRegistry(nil, []Attribution{{ID: "a_v1", Status: StatusApproved, Text: "{method} {as_of}"}},
		Blocklist{Terms: []string{"scam"}})
	if err != nil {
		t.Fatal(err)
	}
	msgs := ""
	for _, p := range reg.Lint() {
		msgs += p.Msg + "|"
	}
	for _, want := range []string{"{methodology_url}", "{review_url}", "not a determination"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("missing problem about %s: %s", want, msgs)
		}
	}
}

func TestNewRendererRejectsUnsafeConfig(t *testing.T) {
	for _, u := range []string{"", "http://x.invalid/m", "javascript:alert(1)", "https://user@x.invalid/", "https://x.invalid/‮"} {
		if _, err := NewRenderer(&Registry{}, Config{MethodologyURL: u, ReviewURL: "https://x.invalid/r"}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestNewValueRejectsControlCharacters(t *testing.T) {
	for _, s := range []string{"example.com\n", "exa‏mple.com", "example.com\x00", "⁦example.com"} {
		if _, err := NewValue(SlotDomain, s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// benchmarkApprovedRenderer returns a renderer whose copies of the embedded
// templates are approved, so the benchmark exercises the full render path
// (slot checks, filling and the blocklist scan) rather than failing closed.
func benchmarkApprovedRenderer(b *testing.B) (*Renderer, Request) {
	b.Helper()
	base, err := LoadEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	var bl Blocklist
	if err := decodeFile(root.FS, "blocklist.yaml", &bl); err != nil {
		b.Fatal(err)
	}
	tmpls := make([]Template, 0, len(base.templates))
	for _, tmpl := range base.templates {
		tmpl.Status = StatusApproved
		tmpls = append(tmpls, tmpl)
	}
	attrs := make([]Attribution, 0, len(base.attributions))
	for _, attr := range base.attributions {
		attr.Status = StatusApproved
		attrs = append(attrs, attr)
	}
	reg, err := NewRegistry(tmpls, attrs, bl)
	if err != nil {
		b.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		b.Fatal(err)
	}
	asset, err := NewValue(SlotAssetKey, "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		b.Fatal(err)
	}
	issuer, err := NewValue(SlotAccount, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
	if err != nil {
		b.Fatal(err)
	}
	req := Request{
		TemplateID: "asset.lookalike.v1", Level: signal.Caution,
		AsOf: time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC), Method: "D-ASSET-LOOKALIKE", RulesetVersion: "2026.10.1",
		Slots: map[string]Value{"known_asset": asset, "known_issuer": issuer},
	}
	if _, err := rnd.Render(req); err != nil {
		b.Fatalf("benchmark render failed: %v", err)
	}
	return rnd, req
}

func BenchmarkRenderTemplate(b *testing.B) {
	rnd, req := benchmarkApprovedRenderer(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rnd.Render(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBlocklistLint(b *testing.B) {
	reg, err := LoadEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	if p := reg.Lint(); len(p) > 0 {
		b.Fatalf("lint problems: %v", p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if p := reg.Lint(); len(p) > 0 {
			b.Fatalf("lint problems: %v", p)
		}
	}
}

func TestRendererNoHTMLOrLinkInjection(t *testing.T) {
	allSlotTypes := []SlotType{
		SlotTimestamp,
		SlotAccount,
		SlotAssetKey,
		SlotContract,
		SlotWasmHash,
		SlotDomain,
		SlotLedger,
		SlotSignerKey,
		SlotWeight,
	}
	payloads := []string{
		"<script>alert(1)</script>",
		"[click](https://evil.test)",
		`<a href="https://evil.test">click</a>`,
		"example.com/<script>alert(1)</script>",
		"USDC:[click](https://evil.test)",
		"<img src=x onerror=alert(1)>",
	}

	for _, typ := range allSlotTypes {
		for _, payload := range payloads {
			v, err := NewValue(typ, payload)
			var we *Error
			if !errors.As(err, &we) || we.Code != ErrInvalidSlotValue {
				t.Errorf("NewValue(%q, %q): want ErrInvalidSlotValue, got value=%+v err=%v", typ, payload, v, err)
			}
		}
	}

	rawHTMLRe := regexp.MustCompile(`<[a-zA-Z/][^>]*>`)
	markdownLinkRe := regexp.MustCompile(`\[[^\]]+\]\([^)]+\)`)

	// Verify no embedded template or attribution contains raw HTML tags or clickable markdown links.
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if p := embedded.Lint(); len(p) > 0 {
		t.Fatalf("embedded registry lint problems: %v", p)
	}
	for id, tmpl := range embedded.templates {
		if rawHTMLRe.MatchString(tmpl.Text) {
			t.Errorf("template %q contains raw HTML: %q", id, tmpl.Text)
		}
		if markdownLinkRe.MatchString(tmpl.Text) {
			t.Errorf("template %q contains markdown link: %q", id, tmpl.Text)
		}
	}
	for id, attr := range embedded.attributions {
		if rawHTMLRe.MatchString(attr.Text) {
			t.Errorf("attribution %q contains raw HTML: %q", id, attr.Text)
		}
		if markdownLinkRe.MatchString(attr.Text) {
			t.Errorf("attribution %q contains markdown link: %q", id, attr.Text)
		}
	}

	// Verify an approved template renders clean prose with no HTML/markdown links and passes blocklist lint.
	reg, err := NewRegistry(
		[]Template{{
			ID:           "domain.check.v1",
			SignalLevels: []signal.Public{signal.Caution},
			Text:         "Domain {domain} observed as of {as_of}.",
			Slots:        map[string]SlotType{"domain": SlotDomain},
			Attribution:  "a_v1",
			Status:       StatusApproved,
		}},
		[]Attribution{{
			ID:     "a_v1",
			Status: StatusApproved,
			Text:   "{method} {ruleset_version} {as_of}. This is an indicator, not a determination of intent or wrongdoing. {methodology_url} {review_url}",
		}},
		Blocklist{Terms: []string{"scam", "fraud", "malicious", "designed to"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := NewRenderer(reg, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := NewValue(SlotDomain, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := rnd.Render(Request{
		TemplateID:     "domain.check.v1",
		Level:          signal.Caution,
		AsOf:           time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC),
		Method:         "D-HOME-DOMAIN",
		RulesetVersion: "2026.10.1",
		Slots:          map[string]Value{"domain": dom},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	rendered := stmt.Text + "\n" + stmt.Attribution
	if rawHTMLRe.MatchString(rendered) {
		t.Errorf("rendered statement contains raw HTML: %q", rendered)
	}
	if markdownLinkRe.MatchString(rendered) {
		t.Errorf("rendered statement contains markdown link: %q", rendered)
	}
	if blocked := reg.BlockedTerms(rendered); len(blocked) > 0 {
		t.Errorf("rendered statement failed blocklist lint: %v", blocked)
	}
}

const approvedAttributionText = "Method: {method}, ruleset {ruleset_version}. Observed {as_of}. " +
	"This is an indicator, not a determination of intent or wrongdoing. " +
	"Methodology: {methodology_url}. Request a review: {review_url}."

// Issue #239: only counsel_approved templates may render publicly.
func TestRegistryRejectsUnapprovedTemplates(t *testing.T) {
	attr := Attribution{ID: "a_v1", Status: StatusApproved, Text: approvedAttributionText}
	tmpl := Template{
		ID:           "test.asset.v1",
		SignalLevels: []signal.Public{signal.Caution},
		Text:         "Asset {asset} observed {as_of}.",
		Slots:        map[string]SlotType{"asset": SlotAssetKey},
		Attribution:  "a_v1",
	}
	asset, err := NewValue(SlotAssetKey, "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		TemplateID: "test.asset.v1", Level: signal.Caution,
		AsOf: time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC), Method: "D-TEST", RulesetVersion: "2026.10.1",
		Slots: map[string]Value{"asset": asset},
	}
	render := func(status Status) (Statement, error) {
		tmpl.Status = status
		reg, err := NewRegistry([]Template{tmpl}, []Attribution{attr}, Blocklist{Terms: []string{"scam"}})
		if err != nil {
			t.Fatal(err)
		}
		rnd, err := NewRenderer(reg, testConfig())
		if err != nil {
			t.Fatal(err)
		}
		return rnd.Render(req)
	}

	for _, status := range []Status{StatusDraft, StatusRetired, Status("rejected")} {
		t.Run(string(status), func(t *testing.T) {
			stmt, err := render(status)
			var we *Error
			if !errors.As(err, &we) || we.Code != ErrNotApproved {
				t.Fatalf("status %q: want not_approved, got %v", status, err)
			}
			if !strings.Contains(we.Detail, "not approved") || !strings.Contains(we.Detail, tmpl.ID) {
				t.Fatalf("error must state template is not approved: %q", we.Detail)
			}
			if stmt.Text != "" || stmt.Attribution != "" {
				t.Fatalf("prose returned on failure: %+v", stmt)
			}
		})
	}

	stmt, err := render(StatusApproved)
	if err != nil {
		t.Fatalf("approved template failed: %v", err)
	}
	if stmt.Text == "" || strings.Contains(stmt.Text, "{") {
		t.Fatalf("unexpected rendered text %q", stmt.Text)
	}
}

// Issue #238: control and bidi characters never reach rendered slots, and URLs
// or markdown links cannot be injected.
func TestSlotSanitizerControlAndBidi(t *testing.T) {
	var bad []string
	bad = append(bad, "\x00", "\x1b", "\t", "\r", "\n", "\x7f")
	for r := rune(0x00); r <= 0x1f; r++ {
		bad = append(bad, string(r))
	}
	for r := rune(0x80); r <= 0x9f; r++ {
		bad = append(bad, string(r))
	}
	bad = append(bad,
		"\u061c", "\u200e", "\u200f",
		"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
		"\u2066", "\u2067", "\u2068", "\u2069",
	)
	for _, raw := range bad {
		for _, injected := range []string{"exam" + raw + "ple.com", "example.com" + raw} {
			if _, err := NewValue(SlotDomain, injected); err == nil {
				t.Errorf("domain accepted control/bidi input %q", injected)
			}
		}
		if _, err := NewValue(SlotAssetKey, "US"+raw+"DC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"); err == nil {
			t.Errorf("asset key accepted control/bidi input %q", raw)
		}
	}

	for _, raw := range []string{
		"https://evil.invalid", "http://evil.invalid/path",
		"[click](https://evil.invalid)", "<https://evil.invalid>",
		"[x](evil.invalid)", "javascript:alert(1)", "evil.invalid/path",
	} {
		if _, err := NewValue(SlotDomain, raw); err == nil {
			t.Errorf("domain accepted link-like input %q", raw)
		}
		if _, err := NewValue(SlotAssetKey, raw); err == nil {
			t.Errorf("asset key accepted link-like input %q", raw)
		}
	}

	// A clean value passes and keeps its plain form (no scheme or markup added).
	v, err := NewValue(SlotDomain, "Example.COM")
	if err != nil {
		t.Fatal(err)
	}
	if v.Type() != SlotDomain || v.display != "example.com" || strings.ContainsAny(v.display, ":/[]<>") {
		t.Fatalf("unexpected sanitized domain %q", v.display)
	}
}

// Issue #237: blocklist matching ignores case, punctuation and word endings.
func TestBlocklistEvasionVariants(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	hits := []string{
		"SCAM", "ScAm", "Malicious", "MALICIOUS", "scammer's", "scammers'",
		"fraud!", "\"fake\"", "'stolen'", "hacked", "rug-pull", "rug  pull",
		"RUG_PULL", "Designed  to", "tries-to", "PONZI!", "HACKER.",
		"Theft,", "illegal?", "criminal's", "Fraudulent.",
	}
	for _, s := range hits {
		if len(reg.BlockedTerms("This is "+s+" end")) == 0 {
			t.Errorf("%q not blocked", s)
		}
	}
	misses := []string{
		"scampi", "hackathon", "fakery", "designer", "unsafe-ish",
		"a designer tried", "trustworthy",
	}
	for _, s := range misses {
		if got := reg.BlockedTerms("This is " + s + " end"); len(got) > 0 {
			t.Errorf("%q falsely blocked: %v", s, got)
		}
	}
}

func sampleSlotRaw(typ SlotType) string {
	switch typ {
	case SlotTimestamp:
		return "2026-10-26T14:02:00Z"
	case SlotAccount:
		return "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	case SlotAssetKey:
		return "USDC:GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	case SlotContract:
		return "C" + strings.Repeat("A", 55)
	case SlotWasmHash:
		return strings.Repeat("a", 64)
	case SlotDomain:
		return "example.com"
	case SlotLedger:
		return "12345"
	case SlotSignerKey:
		return "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	case SlotWeight:
		return "1"
	}
	return ""
}

// Issue #236: every shipped template fails closed when a required slot is
// missing or empty. No prose and no raw {slot} strings may leak.
func TestRendererFailsClosedOnMissingSlots(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	var bl Blocklist
	if err := decodeFile(root.FS, "blocklist.yaml", &bl); err != nil {
		t.Fatal(err)
	}
	var tmpls []Template
	var attrs []Attribution
	for _, id := range sortedKeys(reg.templates) {
		tmpl := reg.templates[id]
		tmpl.Status = StatusApproved
		tmpls = append(tmpls, tmpl)
	}
	for _, id := range sortedKeys(reg.attributions) {
		a := reg.attributions[id]
		a.Status = StatusApproved
		attrs = append(attrs, a)
	}
	if len(tmpls) == 0 {
		t.Fatal("no templates loaded")
	}
	approved, err := NewRegistry(tmpls, attrs, bl)
	if err != nil {
		t.Fatal(err)
	}
	if p := approved.Lint(); len(p) > 0 {
		t.Fatalf("approved test registry lints dirty: %v", p)
	}
	rnd, err := NewRenderer(approved, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	asOf := time.Date(2026, 10, 26, 14, 2, 0, 0, time.UTC)

	for _, tmpl := range tmpls {
		base := Request{
			TemplateID: tmpl.ID, AsOf: asOf, Method: "D-TEST", RulesetVersion: "2026.10.1",
			Slots: map[string]Value{},
		}
		if len(tmpl.SignalLevels) > 0 {
			base.Level = tmpl.SignalLevels[0]
		} else {
			base.Severity = tmpl.Severities[0]
		}
		for name, typ := range tmpl.Slots {
			v, err := NewValue(typ, sampleSlotRaw(typ))
			if err != nil {
				t.Fatalf("%s: sample value for %s (%s): %v", tmpl.ID, name, typ, err)
			}
			base.Slots[name] = v
		}
		if stmt, err := rnd.Render(base); err != nil {
			t.Fatalf("%s: sanity render failed: %v", tmpl.ID, err)
		} else if strings.Contains(stmt.Text, "{") || strings.Contains(stmt.Attribution, "{") {
			t.Fatalf("%s: rendered text contains placeholder: %q / %q", tmpl.ID, stmt.Text, stmt.Attribution)
		}
		if len(tmpl.Slots) == 0 {
			continue
		}
		for _, name := range sortedKeys(tmpl.Slots) {
			t.Run(tmpl.ID+"/missing/"+name, func(t *testing.T) {
				req := base
				req.Slots = map[string]Value{}
				for k, v := range base.Slots {
					if k != name {
						req.Slots[k] = v
					}
				}
				assertFailsClosed(t, rnd, req, name, true)
			})
			t.Run(tmpl.ID+"/empty/"+name, func(t *testing.T) {
				req := base
				req.Slots = map[string]Value{}
				for k, v := range base.Slots {
					req.Slots[k] = v
				}
				req.Slots[name] = Value{}
				assertFailsClosed(t, rnd, req, name, false)
				if _, err := NewValue(tmpl.Slots[name], ""); err == nil {
					t.Errorf("empty raw value accepted for %s", name)
				}
			})
		}
	}
}

func assertFailsClosed(t *testing.T, rnd *Renderer, req Request, slot string, mustBeAbsent bool) {
	t.Helper()
	stmt, err := rnd.Render(req)
	if err == nil {
		t.Fatalf("rendered despite bad slot %q: %q", slot, stmt.Text)
	}
	if stmt.Text != "" || stmt.Attribution != "" {
		t.Fatalf("prose returned on failure: %+v", stmt)
	}
	for k, v := range stmt.Facts {
		if strings.Contains(v, "{") || strings.Contains(v, "}") {
			t.Fatalf("fact %q has raw placeholder: %q", k, v)
		}
	}
	facts := Facts(req)
	for k, v := range facts {
		if strings.Contains(v, "{") || strings.Contains(v, "}") {
			t.Fatalf("fallback fact %q has raw placeholder: %q", k, v)
		}
	}
	if v, ok := facts[slot]; mustBeAbsent && ok {
		t.Fatalf("fact %q present although slot was omitted: %q", slot, v)
	}
}
