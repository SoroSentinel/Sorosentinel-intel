// Package homedomain implements D-HOMEDOMAIN-MISMATCH (ARCHITECTURE §4.2,
// §17 EC17): the stellar.toml at the issuer's `home_domain` does not list the
// asset in its `[[CURRENCIES]]`, cannot be parsed, or could not be fetched.
//
// SEP-1 (v2.7.0, checked 2026-10-27 at github.com/stellar/stellar-protocol,
// ecosystem/sep-0001.md) defines: the file at
// https://DOMAIN/.well-known/stellar.toml, a 100KB maximum size, and
// `[[CURRENCIES]]` entries with `code` (<= 12 chars), `issuer` (G...),
// `code_template` (`?` is a single-character wildcard), and an alternative
// entry holding only `toml="https://DOMAIN/.well-known/CURRENCY.toml"`.
//
// Detect is pure: the caller fetches through internal/fetcher and passes the
// bytes and fetch time in. It emits evidence only; levels are decided by the
// verdict engine and cap at `suspicious`.
package homedomain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/monitoring"
)

const (
	Code     = "D-HOMEDOMAIN-MISMATCH"
	Category = "home_domain_mismatch"

	// MaxTOMLBytes is the SEP-1 size limit, checked again here so the parser
	// never sees more, whatever fetched the bytes.
	MaxTOMLBytes = fetcher.MaxBodyBytes

	ArtifactStellarTOML = "stellar_toml"
)

// Reasons, recorded in the "reason" fact.
const (
	ReasonFetchFailed = "fetch_failed"
	ReasonUnparsable  = "unparsable"
	ReasonNotListed   = "asset_not_listed"
)

// NotCheckedLinkedTOML is reported when the asset was not found and the file
// links out to per-currency TOML files, which this detector does not fetch.
// TODO: fetch linked currency files through internal/fetcher.
const NotCheckedLinkedTOML = "linked_currency_toml"

var (
	// ErrInvalidInput is returned for inputs that fail validation. Callers
	// treat it as "not analyzed", never as no signal.
	ErrInvalidInput = errors.New("homedomain: invalid input")
	// ErrNoHomeDomain means the issuer has no home_domain set; there is
	// nothing to compare, which is "not checked", not a mismatch.
	ErrNoHomeDomain = errors.New("homedomain: issuer has no home_domain")
)

// Fetch is the outcome of fetching the stellar.toml, as returned by
// fetcher.Fetcher.Get, plus the time of the attempt.
type Fetch struct {
	URL       string // requested URL; must equal fetcher.StellarTOMLURL(HomeDomain)
	FinalURL  string
	Status    int
	Body      []byte
	Err       error
	FetchedAt time.Time
}

// Input is one issuer/asset check.
type Input struct {
	Network    entity.Network
	Asset      string // CODE:ISSUER; the issuer is the account whose home_domain was read
	HomeDomain string // the issuer's on-chain home_domain, untrusted
	Fetch      Fetch  // ignored when HomeDomain is not a valid domain
	AsOf       time.Time
	// Observer optionally records bounded detector outcome metrics and duration.
	// It never receives user addresses or raw untrusted URLs.
	Observer monitoring.DetectorObserver
}

// Result holds at most one evidence item, plus what could not be checked.
// No evidence and no NotChecked entries means the file lists the asset.
type Result struct {
	Evidence   []detectors.Evidence
	NotChecked []string
}

// Detect compares the issuer's stellar.toml with the asset.
func Detect(in Input) (res Result, err error) {
	outcome := monitoring.OutcomeError
	var start time.Time
	if in.Observer != nil {
		start = time.Now()
		defer func() {
			in.Observer.ObserveDetector(monitoring.DetectorObservation{
				Detector: Code,
				Outcome:  outcome,
				Duration: time.Since(start),
			})
		}()
	}

	if in.AsOf.IsZero() {
		return Result{}, fmt.Errorf("%w: as_of is required", ErrInvalidInput)
	}
	key, err := entity.Canonical(in.Network, entity.Asset, in.Asset)
	if err != nil || in.Asset == "native" {
		return Result{}, fmt.Errorf("%w: asset %v", ErrInvalidInput, err)
	}
	if in.HomeDomain == "" {
		return Result{}, ErrNoHomeDomain
	}
	code, issuer, _ := strings.Cut(in.Asset, ":")
	ev := detectors.Evidence{
		Detector: Code,
		Class:    detectors.ClassDomain,
		Category: Category,
		Entity:   key,
		MaxLevel: detectors.MaxAutomatedLevel,
		Facts: []detectors.Fact{
			{Name: "asset", Value: in.Asset},
			{Name: "issuer", Value: issuer},
		},
		ObservedAt: in.AsOf.UTC(),
	}

	domain, derr := entity.NormalizeKey(entity.Domain, in.HomeDomain)
	if derr != nil {
		// Not fetchable at all (IDN, IP literal, bad shape). The raw value is
		// untrusted and is not copied into facts.
		ev.Facts = append(ev.Facts,
			detectors.Fact{Name: "reason", Value: ReasonFetchFailed},
			detectors.Fact{Name: "fetch_error", Value: "invalid_domain"})
		return Result{Evidence: []detectors.Evidence{ev}}, nil
	}
	wantURL, err := fetcher.StellarTOMLURL(domain)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	f := in.Fetch
	switch {
	case f.URL != wantURL:
		return Result{}, fmt.Errorf("%w: fetch URL does not match home_domain", ErrInvalidInput)
	case f.FetchedAt.IsZero(), f.FetchedAt.After(in.AsOf):
		return Result{}, fmt.Errorf("%w: fetched_at must be set and not after as_of", ErrInvalidInput)
	}
	fetchedAt := f.FetchedAt.UTC()
	ev.Facts = append(ev.Facts,
		detectors.Fact{Name: "home_domain", Value: domain},
		detectors.Fact{Name: "toml_url", Value: wantURL},
		detectors.Fact{Name: "fetched_at", Value: fetchedAt.Format(time.RFC3339)})

	if f.Err != nil || f.Status != http.StatusOK {
		ev.Facts = append(ev.Facts, detectors.Fact{Name: "reason", Value: ReasonFetchFailed})
		if f.Err != nil {
			kind := classifyFetchError(f.Err)
			ev.Facts = append(ev.Facts, detectors.Fact{Name: "fetch_error", Value: kind})
			switch kind {
			case "blocked":
				outcome = monitoring.OutcomeSSRFBlocked
			case "timeout":
				outcome = monitoring.OutcomeTimeout
			default:
				outcome = monitoring.OutcomeError
			}
		} else {
			outcome = monitoring.OutcomeError
			ev.Facts = append(ev.Facts,
				detectors.Fact{Name: "fetch_error", Value: "http_status"},
				detectors.Fact{Name: "http_status", Value: strconv.Itoa(f.Status)})
		}
		return Result{Evidence: []detectors.Evidence{ev}}, nil
	}

	sum := sha256.Sum256(f.Body)
	digest := hex.EncodeToString(sum[:])
	ev.Facts = append(ev.Facts, detectors.Fact{Name: "toml_sha256", Value: digest})
	if f.FinalURL != "" && f.FinalURL != wantURL {
		ev.Facts = append(ev.Facts, detectors.Fact{Name: "final_url", Value: f.FinalURL})
	}
	artifactURL := wantURL
	if f.FinalURL != "" {
		artifactURL = f.FinalURL
	}
	ev.Artifacts = []detectors.ArtifactRef{{Kind: ArtifactStellarTOML, URL: artifactURL, SHA256: digest, FetchedAt: fetchedAt}}

	if len(f.Body) > MaxTOMLBytes {
		ev.Facts = append(ev.Facts,
			detectors.Fact{Name: "reason", Value: ReasonUnparsable},
			detectors.Fact{Name: "parse_error", Value: "too_large"})
		return Result{Evidence: []detectors.Evidence{ev}}, nil
	}
	entries, err := parseCurrencies(f.Body)
	if err != nil {
		ev.Facts = append(ev.Facts,
			detectors.Fact{Name: "reason", Value: ReasonUnparsable},
			detectors.Fact{Name: "parse_error", Value: "syntax"})
		return Result{Evidence: []detectors.Evidence{ev}}, nil
	}

	outcome = monitoring.OutcomeOK
	var invalid int
	var linked, codeOtherIssuer, issuerCaseDiffers bool
	for _, c := range entries {
		if c.link != "" {
			linked = true
		}
		if c.bad {
			invalid++
			continue
		}
		codeMatch := c.code == code || templateMatches(c.codeTemplate, code)
		switch {
		case codeMatch && c.issuer == issuer:
			return Result{}, nil // listed
		case codeMatch && strings.EqualFold(c.issuer, issuer):
			issuerCaseDiffers = true
		case codeMatch:
			codeOtherIssuer = true
		}
	}
	if linked {
		return Result{NotChecked: []string{NotCheckedLinkedTOML}}, nil
	}
	ev.Facts = append(ev.Facts,
		detectors.Fact{Name: "reason", Value: ReasonNotListed},
		detectors.Fact{Name: "currency_entries", Value: strconv.Itoa(len(entries))},
		detectors.Fact{Name: "invalid_entries", Value: strconv.Itoa(invalid)},
		detectors.Fact{Name: "code_listed_other_issuer", Value: strconv.FormatBool(codeOtherIssuer)},
		detectors.Fact{Name: "issuer_case_differs", Value: strconv.FormatBool(issuerCaseDiffers)})
	return Result{Evidence: []detectors.Evidence{ev}}, nil
}

// templateMatches applies a SEP-1 code_template, where `?` matches exactly
// one character. Templates are compared byte-wise; codes are ASCII.
func templateMatches(tmpl, code string) bool {
	if tmpl == "" || len(tmpl) != len(code) || len(tmpl) > 12 {
		return false
	}
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] != '?' && tmpl[i] != code[i] {
			return false
		}
	}
	return true
}

func classifyFetchError(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, fetcher.ErrTooLarge):
		return "too_large"
	case errors.Is(err, fetcher.ErrBlocked):
		return "blocked"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "unreachable"
}

// Internal-only domain-lookalike IDN confusable detector prototype (HQ2).
// Gated for E3 corpus evaluation only: it emits structured match records and
// never emits public prose or user-facing statements.
const (
	DomainLookalikeCode = "D-DOMAIN-LOOKALIKE"

	DomainMatchConfusable             = "confusable"
	DomainMatchSubdomainImpersonation = "subdomain_impersonation"

	maxReferenceDomains = 10_000
	maxDomainBytes      = 253
	maxLabelBytes       = 63
)

// DomainLookalikeMatch is an internal-only structured match record produced by
// DomainReference.MatchDomain. It intentionally contains no public prose.
type DomainLookalikeMatch struct {
	Detector          string
	ReferenceDomain   string
	CandidateDomain   string
	ReferenceSkeleton string
	CandidateSkeleton string
	Kind              string
}

type domainRefEntry struct {
	domain         string
	skeleton       string
	skelLabels     []string
	hyphenSkeleton string
}

// DomainReference is an immutable, concurrency-safe reference domain set for
// internal IDN and ASCII confusable lookalike evaluation.
type DomainReference struct {
	entries []domainRefEntry
}

// NewDomainReference validates and indexes a reference domain set.
func NewDomainReference(domains []string) (*DomainReference, error) {
	if len(domains) == 0 || len(domains) > maxReferenceDomains {
		return nil, fmt.Errorf("%w: reference domain set has %d entries", ErrInvalidInput, len(domains))
	}
	seen := make(map[string]bool, len(domains))
	entries := make([]domainRefEntry, 0, len(domains))
	for _, raw := range domains {
		norm, err := entity.NormalizeKey(entity.Domain, raw)
		if err != nil {
			return nil, fmt.Errorf("%w: reference domain %q: %v", ErrInvalidInput, raw, err)
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		skel, err := DomainSkeleton(norm)
		if err != nil {
			return nil, fmt.Errorf("%w: reference domain %q: %v", ErrInvalidInput, raw, err)
		}
		entries = append(entries, domainRefEntry{
			domain:         norm,
			skeleton:       skel,
			skelLabels:     strings.Split(skel, "."),
			hyphenSkeleton: strings.ReplaceAll(skel, ".", "-"),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].domain < entries[j].domain })
	return &DomainReference{entries: entries}, nil
}

// MatchDomain compares a candidate ASCII, punycode, or Unicode domain against
// the reference domain set. Exact reference domains and their benign subdomains
// (e.g. "api.stellar.org" for "stellar.org") return no matches. Matches are
// returned in deterministic reference-domain order and carry no public prose.
func (r *DomainReference) MatchDomain(candidate string) ([]DomainLookalikeMatch, error) {
	if r == nil || len(r.entries) == 0 {
		return nil, fmt.Errorf("%w: empty domain reference", ErrInvalidInput)
	}
	norm, candSkel, err := normalizeAndSkeleton(candidate)
	if err != nil {
		return nil, err
	}
	for _, ref := range r.entries {
		if norm == ref.domain || strings.HasSuffix(norm, "."+ref.domain) {
			return nil, nil
		}
	}
	candLabels := strings.Split(candSkel, ".")
	var matches []DomainLookalikeMatch
	for _, ref := range r.entries {
		kind := matchDomainEntry(candSkel, candLabels, ref)
		if kind == "" {
			continue
		}
		matches = append(matches, DomainLookalikeMatch{
			Detector:          DomainLookalikeCode,
			ReferenceDomain:   ref.domain,
			CandidateDomain:   norm,
			ReferenceSkeleton: ref.skeleton,
			CandidateSkeleton: candSkel,
			Kind:              kind,
		})
	}
	return matches, nil
}

func matchDomainEntry(candSkel string, candLabels []string, ref domainRefEntry) string {
	if candSkel == ref.skeleton {
		return DomainMatchConfusable
	}
	refLen := len(ref.skelLabels)
	if len(candLabels) > refLen && slices.Equal(candLabels[len(candLabels)-refLen:], ref.skelLabels) {
		return DomainMatchConfusable
	}
	// Subdomain impersonation: the reference domain appears inside subdomain
	// labels while hosted under a different parent domain, e.g.
	// "stellar.org.attacker.tld" or "login.stellar.org.attacker.tld".
	if len(candLabels) > refLen {
		prefix := candLabels[:len(candLabels)-1]
		for i := 0; i+refLen <= len(prefix); i++ {
			if slices.Equal(prefix[i:i+refLen], ref.skelLabels) {
				return DomainMatchSubdomainImpersonation
			}
		}
	}
	if len(candLabels) >= 3 {
		for _, lbl := range candLabels[:len(candLabels)-2] {
			if lbl == ref.hyphenSkeleton {
				return DomainMatchSubdomainImpersonation
			}
		}
	}
	return ""
}

// DomainSkeleton computes a deterministic ASCII confusable skeleton for an
// ASCII, punycode (xn--), or Unicode domain name.
func DomainSkeleton(domain string) (string, error) {
	_, skel, err := normalizeAndSkeleton(domain)
	return skel, err
}

func normalizeAndSkeleton(raw string) (string, string, error) {
	if raw == "" {
		return "", "", fmt.Errorf("%w: empty domain", ErrInvalidInput)
	}
	if !utf8.ValidString(raw) {
		return "", "", fmt.Errorf("%w: invalid UTF-8 domain", ErrInvalidInput)
	}
	d := strings.TrimSuffix(raw, ".")
	if d == "" || len(d) > maxDomainBytes {
		return "", "", fmt.Errorf("%w: domain length out of bounds", ErrInvalidInput)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", "", fmt.Errorf("%w: domain needs at least two labels", ErrInvalidInput)
	}
	normLabels := make([]string, len(labels))
	skelLabels := make([]string, len(labels))
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > maxLabelBytes {
			return "", "", fmt.Errorf("%w: invalid label length", ErrInvalidInput)
		}
		lower := strings.ToLower(lbl)
		if lower[0] == '-' || lower[len(lower)-1] == '-' {
			return "", "", fmt.Errorf("%w: label starts or ends with hyphen", ErrInvalidInput)
		}
		var runes []rune
		if strings.HasPrefix(lower, "xn--") {
			dec, err := decodePunycode(lower[4:])
			if err != nil {
				return "", "", fmt.Errorf("%w: invalid punycode label: %v", ErrInvalidInput, err)
			}
			runes = dec
		} else {
			for _, r := range lower {
				if isUnsafeDomainRune(r) {
					return "", "", fmt.Errorf("%w: unsafe domain character", ErrInvalidInput)
				}
				if r < 0x80 && !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return "", "", fmt.Errorf("%w: invalid ASCII domain character", ErrInvalidInput)
				}
				runes = append(runes, r)
			}
		}
		normLabels[i] = lower
		skelLabels[i] = labelSkeleton(runes)
	}
	return strings.Join(normLabels, "."), strings.Join(skelLabels, "."), nil
}

func isUnsafeDomainRune(r rune) bool {
	if r <= 0x20 || r == 0x7F || unicode.IsControl(r) || unicode.IsSpace(r) {
		return true
	}
	// Reject bidirectional control / zero-width format characters.
	switch r {
	case '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u202A', '\u202B',
		'\u202C', '\u202D', '\u202E', '\u2066', '\u2067', '\u2068', '\u2069', '\uFEFF':
		return true
	}
	return false
}

func labelSkeleton(runes []rune) string {
	var b strings.Builder
	b.Grow(len(runes))
	for _, r := range runes {
		r = unicode.ToLower(r)
		if mapped, ok := confusableRunes[r]; ok {
			b.WriteRune(mapped)
			continue
		}
		b.WriteRune(r)
	}
	s := b.String()
	// Common ASCII digraph confusables.
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	return s
}

// confusableRunes maps common ASCII visual confusables, Latin diacritics, and
// Cyrillic/Greek homoglyphs to a canonical lowercase ASCII character.
var confusableRunes = map[rune]rune{
	// ASCII visual confusables
	'0': 'o',
	'1': 'i',
	'l': 'i',
	'5': 's',
	'2': 'z',
	'8': 'b',
	// Latin diacritics & lookalikes
	'á': 'a', 'à': 'a', 'â': 'a', 'ä': 'a', 'ã': 'a', 'å': 'a', 'ā': 'a', 'ă': 'a', 'ą': 'a',
	'ć': 'c', 'ĉ': 'c', 'ċ': 'c', 'č': 'c', 'ç': 'c',
	'ď': 'd', 'đ': 'd',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e', 'ē': 'e', 'ĕ': 'e', 'ė': 'e', 'ę': 'e', 'ě': 'e',
	'ĝ': 'g', 'ğ': 'g', 'ġ': 'g', 'ģ': 'g',
	'ĥ': 'h', 'ħ': 'h',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i', 'ĩ': 'i', 'ī': 'i', 'ĭ': 'i', 'į': 'i', 'ı': 'i',
	'ĵ': 'j',
	'ķ': 'k',
	'ĺ': 'i', 'ļ': 'i', 'ľ': 'i', 'ŀ': 'i', 'ł': 'i',
	'ń': 'n', 'ņ': 'n', 'ň': 'n', 'ñ': 'n',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'ö': 'o', 'õ': 'o', 'ø': 'o', 'ō': 'o', 'ŏ': 'o', 'ő': 'o',
	'ŕ': 'r', 'ŗ': 'r', 'ř': 'r',
	'ś': 's', 'ŝ': 's', 'ş': 's', 'š': 's', 'ș': 's',
	'ţ': 't', 'ť': 't', 'ŧ': 't', 'ț': 't',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u', 'ũ': 'u', 'ū': 'u', 'ŭ': 'u', 'ů': 'u', 'ű': 'u', 'ų': 'u',
	'ŵ': 'w',
	'ý': 'y', 'ÿ': 'y', 'ŷ': 'y',
	'ź': 'z', 'ż': 'z', 'ž': 'z',
	// Cyrillic homoglyphs
	'а': 'a', // U+0430
	'в': 'b', // U+0432
	'с': 'c', // U+0441
	'ԁ': 'd', // U+0501
	'е': 'e', // U+0435
	'ё': 'e', // U+0451
	'є': 'e', // U+0454
	'ѕ': 's', // U+0455
	'і': 'i', // U+0456
	'ї': 'i', // U+0457
	'ӏ': 'i', // U+04CF
	'ј': 'j', // U+0458
	'к': 'k', // U+043A
	'м': 'm', // U+043C
	'н': 'h', // U+043D
	'о': 'o', // U+043E
	'р': 'p', // U+0440
	'г': 'r', // U+0433
	'т': 't', // U+0442
	'у': 'y', // U+0443
	'ѵ': 'v', // U+0475
	'ԝ': 'w', // U+051D
	'х': 'x', // U+0445
	// Greek homoglyphs
	'α': 'a', // U+03B1
	'β': 'b', // U+03B2
	'ε': 'e', // U+03B5
	'η': 'n', // U+03B7
	'ι': 'i', // U+03B9
	'κ': 'k', // U+03BA
	'μ': 'm', // U+03BC
	'ν': 'v', // U+03BD
	'ο': 'o', // U+03BF
	'ρ': 'p', // U+03C1
	'τ': 't', // U+03C4
	'υ': 'u', // U+03C5
	'χ': 'x', // U+03C7
}

// decodePunycode decodes an RFC 3492 punycode payload (after the "xn--" prefix).
func decodePunycode(encoded string) ([]rune, error) {
	const (
		base        = 36
		tMin        = 1
		tMax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)
	if encoded == "" {
		return nil, errors.New("empty punycode payload")
	}
	var out []rune
	pos := 0
	if delim := strings.LastIndexByte(encoded, '-'); delim >= 0 {
		for j := 0; j < delim; j++ {
			b := encoded[j]
			if b >= 0x80 || !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return nil, errors.New("invalid basic punycode character")
			}
			out = append(out, rune(b))
		}
		pos = delim + 1
	}
	if pos >= len(encoded) {
		return nil, errors.New("missing punycode delta sequence")
	}

	n := initialN
	i := 0
	bias := initialBias
	decodedNonASCII := false
	for pos < len(encoded) {
		oldi := i
		w := 1
		for k := base; ; k += base {
			if pos >= len(encoded) {
				return nil, errors.New("truncated punycode sequence")
			}
			digit, ok := punycodeDigit(encoded[pos])
			if !ok {
				return nil, errors.New("invalid punycode digit")
			}
			pos++
			if digit > (math.MaxInt32-i)/w {
				return nil, errors.New("punycode overflow")
			}
			i += digit * w
			t := k - bias
			if t < tMin {
				t = tMin
			} else if t > tMax {
				t = tMax
			}
			if digit < t {
				break
			}
			if w > math.MaxInt32/(base-t) {
				return nil, errors.New("punycode weight overflow")
			}
			w *= base - t
		}
		outLen := len(out) + 1
		bias = adaptPunycodeBias(i-oldi, outLen, oldi == 0)
		if i/outLen > math.MaxInt32-n {
			return nil, errors.New("punycode code point overflow")
		}
		n += i / outLen
		i %= outLen
		if n < 0x80 || n > utf8.MaxRune || (n >= 0xD800 && n <= 0xDFFF) || isUnsafeDomainRune(rune(n)) {
			return nil, errors.New("invalid decoded punycode code point")
		}
		if len(out) >= maxLabelBytes {
			return nil, errors.New("decoded punycode label too long")
		}
		out = slices.Insert(out, i, rune(n))
		decodedNonASCII = true
		i++
	}
	if !decodedNonASCII {
		return nil, errors.New("punycode decoded no non-ASCII runes")
	}
	return out, nil
}

func punycodeDigit(b byte) (int, bool) {
	switch {
	case b >= 'a' && b <= 'z':
		return int(b - 'a'), true
	case b >= 'A' && b <= 'Z':
		return int(b - 'A'), true
	case b >= '0' && b <= '9':
		return int(b-'0') + 26, true
	default:
		return 0, false
	}
}

func adaptPunycodeBias(delta, numPoints int, firstTime bool) int {
	const (
		base = 36
		tMin = 1
		tMax = 26
		skew = 38
		damp = 700
	)
	if firstTime {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tMin)*tMax)/2 {
		delta /= base - tMin
		k += base
	}
	return k + (((base - tMin + 1) * delta) / (delta + skew))
}
