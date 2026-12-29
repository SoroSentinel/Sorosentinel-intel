// Package pipeline wires ingestion to the Phase 1 detectors, the evidence
// store and the verdict engine (ADR 0002): for each ingested ledger it runs
// D-ASSET-LOOKALIKE on every asset that gained a trustline, runs
// D-HOMEDOMAIN-MISMATCH on look-alike candidates, stores evidence (creating
// entities lazily) and recomputes the touched entities' verdicts.
//
// Home-domain checks are limited to look-alike candidates on purpose: asset
// creation is cheap, so checking every new asset would let anyone drive
// unbounded stellar.toml fetches and fill the entity table (ARCHITECTURE §4.1
// lazy creation). Look-alike candidates are just as cheap to create, so the
// checks also share a time allowance: one that does not fit is left for the
// asset's next trustline, and the look-alike evidence flags the asset meanwhile.
//
// The detectors and the rule table never read the clock. The pipeline gets
// time only from Config.Now, supplied by the worker, and passes it in as
// observed_at / as_of.
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/assetlookalike"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/homedomain"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/fetcher"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

// Source names recorded for the pipeline's evidence (table source).
const (
	SourceAssetLookalike = "detector.asset-lookalike"
	SourceHomeDomain     = "detector.homedomain"
)

// DefaultFetchInterval is the minimum gap between two stellar.toml fetches.
const DefaultFetchInterval = 2 * time.Second

// maxChecked bounds the in-memory set of assets already home-domain checked
// in this process; it is cleared when full (a restart clears it too, which
// only costs one extra fetch per candidate).
const maxChecked = 100_000

// Home-domain checks wait for servers an attacker may control. They get one
// part in checkShare of the time between ledgers and can save up at most
// maxSaved of it, so ingestion always keeps up with the network.
const (
	checkShare = 2
	maxSaved   = time.Minute
)

// maxRechecks is how many known assets one ledger's home_domain changes can put
// up for a re-check. Real issuers have a handful of look-alike candidates.
const maxRechecks = 1000

// recheckAfter is how long a recorded home-domain mismatch stands before the
// same asset gets another one, unless a human reviewed it in between. Without
// it an issuer could add a row per asset with every ledger.
const recheckAfter = 24 * time.Hour

// Store is what the pipeline needs from internal/store.
type Store interface {
	EnsureSource(ctx context.Context, name string, kind evidence.SourceKind) (int16, error)
	UpsertEntity(ctx context.Context, network entity.Network, typ entity.Type, key string, attrs json.RawMessage) (int64, error)
	AppendEvidence(ctx context.Context, n evidence.New) (int64, error)
	HasEvidence(ctx context.Context, q store.EvidenceQuery) (bool, error)
	RecentEvidence(ctx context.Context, entityID int64, detector string, since time.Time) (bool, error)
	AssetsOfIssuers(ctx context.Context, network entity.Network, issuers []string, limit int) ([]store.Asset, error)
	Recompute(ctx context.Context, entityID int64, asOf time.Time, rs verdict.Ruleset) (verdict.Verdict, bool, error)
	// ProjectAllowances applies one ledger's SEP-41 approve events and advances
	// the projection's coverage. It is called for every ledger, with no rows
	// when the ledger carried no approvals.
	ProjectAllowances(ctx context.Context, network entity.Network, ledgerSeq uint32, rows []store.Allowance) error
}

// Domains looks up an account's current home_domain (RPC getLedgerEntries).
// found=false means the account does not exist.
type Domains interface {
	HomeDomain(ctx context.Context, account string) (domain string, found bool, err error)
}

// Fetcher fetches a stellar.toml; *fetcher.Fetcher in production.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (fetcher.Result, error)
}

// Config controls a Pipeline.
type Config struct {
	Network   entity.Network
	Reference *assetlookalike.Reference
	Ruleset   verdict.Ruleset
	// Now is the worker's clock. It supplies fetch times and as_of; nothing
	// below the pipeline reads the clock.
	Now func() time.Time
	// FetchInterval is the minimum gap between stellar.toml fetches.
	FetchInterval time.Duration
	Log           *slog.Logger
}

// Pipeline is an ingest.Sink. It is used by one ingester at a time.
type Pipeline struct {
	cfg     Config
	st      Store
	domains Domains
	fetch   Fetcher
	srcLook int16
	srcHome int16
	checked map[string]map[string]bool // issuer -> its assets already home-domain checked
	nCheck  int                        // assets in checked
	lastGet time.Time
	saved   time.Duration // time home-domain checks may take now; negative after an overrun
	closed  int64         // close time of the previous ledger
	through atomic.Int64  // close time of the newest completed ledger; read by the publisher
	wait    func(ctx context.Context, d time.Duration) error
}

var _ ingest.Sink = (*Pipeline)(nil)

// New validates cfg and registers the evidence sources.
func New(ctx context.Context, cfg Config, st Store, domains Domains, fetch Fetcher) (*Pipeline, error) {
	if cfg.Network != entity.Public && cfg.Network != entity.Testnet {
		return nil, fmt.Errorf("pipeline: unknown network %q", cfg.Network)
	}
	if cfg.Reference == nil || cfg.Now == nil || st == nil || domains == nil || fetch == nil {
		return nil, errors.New("pipeline: reference, clock, store, domains and fetcher are required")
	}
	if err := cfg.Ruleset.Validate(); err != nil {
		return nil, err
	}
	for _, d := range []string{assetlookalike.Code, homedomain.Code} {
		if _, ok := cfg.Ruleset.Detectors[d]; !ok {
			return nil, fmt.Errorf("pipeline: ruleset %s has no rule for %s", cfg.Ruleset.Version, d)
		}
	}
	if cfg.FetchInterval <= 0 {
		cfg.FetchInterval = DefaultFetchInterval
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	look, err := st.EnsureSource(ctx, SourceAssetLookalike, cfg.Ruleset.Detectors[assetlookalike.Code].Source)
	if err != nil {
		return nil, err
	}
	home, err := st.EnsureSource(ctx, SourceHomeDomain, cfg.Ruleset.Detectors[homedomain.Code].Source)
	if err != nil {
		return nil, err
	}
	return &Pipeline{
		cfg: cfg, st: st, domains: domains, fetch: fetch,
		srcLook: look, srcHome: home, checked: map[string]map[string]bool{}, saved: maxSaved, wait: sleep,
	}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ledgerRun is the state of one Ledger call.
type ledgerRun struct {
	f         ingest.LedgerFacts
	log       *slog.Logger
	started   time.Time
	domains   map[string]homeDomain       // by issuer: written in this ledger or looked up during it
	fetched   map[string]homedomain.Fetch // by domain: an issuer's assets share one stellar.toml
	homeDone  map[string]bool             // assets home-domain checked in this ledger
	touched   map[int64]bool
	latest    time.Time // latest observed_at stored in this ledger
	appended  int
	postponed int // home-domain checks left for a later trustline
}

type homeDomain struct {
	name  string
	found bool // false when the account does not exist
}

// IngestedThrough is when the newest ledger this process completed closed. It is
// zero until there is one, and safe to call while Ledger runs.
func (p *Pipeline) IngestedThrough() time.Time {
	if t := p.through.Load(); t > 0 {
		return time.Unix(t, 0).UTC()
	}
	return time.Time{}
}

// Ledger processes one ledger's facts. It is idempotent by (network,
// sequence): evidence already stored for the same input is not appended
// again, and verdicts only change when the evidence set does.
func (p *Pipeline) Ledger(ctx context.Context, f ingest.LedgerFacts) error {
	if f.Network != p.cfg.Network {
		return fmt.Errorf("pipeline: facts for %s, configured %s", f.Network, p.cfg.Network)
	}
	if f.Sequence == 0 || f.CloseTime <= 0 {
		return fmt.Errorf("pipeline: ledger %d has no sequence or close time", f.Sequence)
	}
	r := &ledgerRun{
		f:        f,
		log:      p.cfg.Log.With("correlation_id", string(f.Network)+"-"+strconv.FormatUint(uint64(f.Sequence), 10)),
		started:  p.cfg.Now(),
		domains:  map[string]homeDomain{},
		fetched:  map[string]homedomain.Fetch{},
		homeDone: map[string]bool{},
		touched:  map[int64]bool{},
	}
	p.earn(f.CloseTime)
	defer func() { p.saved = max(p.saved-p.cfg.Now().Sub(r.started), -maxSaved) }()
	for _, hd := range f.Facts.HomeDomains {
		r.domains[hd.Account] = homeDomain{name: hd.Domain, found: true}
		p.nCheck -= len(p.checked[hd.Account])
		delete(p.checked, hd.Account)
	}
	closeTime := time.Unix(f.CloseTime, 0).UTC()

	for _, a := range f.Facts.Assets {
		if err := p.asset(ctx, r, a.Code+":"+a.Issuer, closeTime); err != nil {
			return err
		}
	}
	if err := p.recheck(ctx, r); err != nil {
		return err
	}
	if r.postponed > 0 {
		r.log.Warn("home-domain checks postponed", "seq", f.Sequence, "assets", r.postponed)
	}

	// The allowance projection advances its coverage for every ledger, with
	// rows only when the ledger emitted SEP-41 approve events. A projection
	// error halts ingestion like any other store failure.
	rows := make([]store.Allowance, len(f.Facts.Approvals))
	for i, a := range f.Facts.Approvals {
		rows[i] = store.Allowance{Owner: a.Owner, Token: a.Token, Spender: a.Spender,
			Amount: a.Amount, ExpirationLedger: a.ExpirationLedger}
	}
	if err := p.st.ProjectAllowances(ctx, f.Network, f.Sequence, rows); err != nil {
		return fmt.Errorf("pipeline: allowance projection: %w", err)
	}

	if len(r.touched) > 0 {
		asOf := p.cfg.Now().UTC()
		if asOf.Before(r.latest) {
			// Clock behind the ledger: as_of must not precede the evidence.
			asOf = r.latest
		}
		changed := 0
		for id := range r.touched {
			_, ch, err := p.st.Recompute(ctx, id, asOf, p.cfg.Ruleset)
			if err != nil {
				return fmt.Errorf("pipeline: recompute: %w", err)
			}
			if ch {
				changed++
			}
		}
		r.log.Info("ledger processed", "seq", f.Sequence, "evidence_appended", r.appended,
			"entities_recomputed", len(r.touched), "verdicts_changed", changed)
	}
	p.through.Store(f.CloseTime)
	return nil
}

// earn credits home-domain checks with their share of the time the network took
// to close this ledger.
func (p *Pipeline) earn(closeTime int64) {
	if p.closed > 0 && closeTime > p.closed {
		gap := min(time.Duration(closeTime-p.closed), time.Hour/time.Second) * time.Second
		p.saved = min(p.saved+gap/checkShare, maxSaved)
	}
	p.closed = closeTime
}

// hasTime reports whether this ledger may start another home-domain check.
func (p *Pipeline) hasTime(r *ledgerRun) bool { return p.cfg.Now().Sub(r.started) < p.saved }

// recheck puts the known assets of every issuer that changed its home_domain in
// this ledger through the home-domain check again (ARCHITECTURE §17 EC17:
// re-verify on change).
func (p *Pipeline) recheck(ctx context.Context, r *ledgerRun) error {
	changed := r.f.Facts.HomeDomains
	if len(changed) == 0 {
		return nil
	}
	if !p.hasTime(r) {
		r.log.Warn("home-domain re-check postponed", "seq", r.f.Sequence, "issuers", len(changed))
		return nil
	}
	issuers := make([]string, len(changed))
	for i, hd := range changed {
		issuers[i] = hd.Account
	}
	assets, err := p.st.AssetsOfIssuers(ctx, r.f.Network, issuers, maxRechecks+1)
	if err != nil {
		return fmt.Errorf("pipeline: assets of issuers: %w", err)
	}
	if len(assets) > maxRechecks {
		assets = assets[:maxRechecks]
		r.log.Warn("home-domain re-check covers only part of the assets", "seq", r.f.Sequence, "assets", maxRechecks)
	}
	for _, a := range assets {
		if r.homeDone[a.Key] {
			continue
		}
		_, issuer, _ := strings.Cut(a.Key, ":")
		if err := p.homeDomain(ctx, r, a.EntityID, a.Key, issuer); err != nil {
			return err
		}
	}
	return nil
}

// asset runs the look-alike detector on one asset and, for a candidate,
// the home-domain detector.
func (p *Pipeline) asset(ctx context.Context, r *ledgerRun, key string, observed time.Time) error {
	evs, err := p.cfg.Reference.Detect(r.f.Network, key, observed)
	if err != nil {
		return fmt.Errorf("pipeline: look-alike: %w", err)
	}
	if len(evs) == 0 {
		return nil
	}
	id, err := p.st.UpsertEntity(ctx, r.f.Network, entity.Asset, key, nil)
	if err != nil {
		return err
	}
	for _, ev := range evs {
		// Same asset, same reference match: already recorded (a later
		// trustline or a replayed ledger), so nothing new is observed.
		if _, err := p.store(ctx, r, id, p.srcLook, ev, false); err != nil {
			return err
		}
	}
	_, issuer, _ := strings.Cut(key, ":")
	if p.checked[issuer][key] || r.homeDone[key] {
		return nil
	}
	return p.homeDomain(ctx, r, id, key, issuer)
}

// homeDomain runs D-HOMEDOMAIN-MISMATCH for one asset, if there is time and
// none was recorded for it lately. An asset it returns for without a check is
// not marked as checked, so its next trustline comes back here.
func (p *Pipeline) homeDomain(ctx context.Context, r *ledgerRun, id int64, key, issuer string) error {
	r.homeDone[key] = true
	if !p.hasTime(r) {
		r.postponed++
		return nil
	}
	recent, err := p.st.RecentEvidence(ctx, id, homedomain.Code, p.cfg.Now().Add(-recheckAfter))
	if err != nil {
		return err
	}
	if recent {
		same, err := p.st.HasEvidence(ctx, store.EvidenceQuery{EntityID: id, Detector: homedomain.Code, LedgerSeq: int64(r.f.Sequence)})
		if same {
			r.touched[id] = true // recorded by this ledger before a crash: it still needs its verdict
		}
		return err
	}

	domain, ok := r.domains[issuer]
	if !ok {
		name, found, err := p.domains.HomeDomain(ctx, issuer)
		if err != nil {
			return fmt.Errorf("pipeline: home_domain lookup: %w", err)
		}
		domain = homeDomain{name: name, found: found}
		r.domains[issuer] = domain
	}
	if !domain.found {
		// Issuer merged away: nothing to compare. Not checked, not clean.
		r.log.Info("home-domain not checked", "reason", "issuer_not_found")
		p.markChecked(issuer, key)
		return nil
	}
	if domain.name == "" {
		r.log.Info("home-domain not checked", "reason", "no_home_domain")
		p.markChecked(issuer, key)
		return nil
	}

	in := homedomain.Input{Network: r.f.Network, Asset: key, HomeDomain: domain.name}
	if norm, err := entity.NormalizeKey(entity.Domain, domain.name); err == nil {
		if in.Fetch, err = p.stellarTOML(ctx, r, norm); err != nil {
			return err
		}
	}
	in.AsOf = p.cfg.Now().UTC()
	if !in.Fetch.FetchedAt.IsZero() && in.AsOf.Before(in.Fetch.FetchedAt) {
		in.AsOf = in.Fetch.FetchedAt
	}
	res, err := homedomain.Detect(in)
	if errors.Is(err, homedomain.ErrNoHomeDomain) {
		p.markChecked(issuer, key)
		return nil
	}
	if err != nil {
		return fmt.Errorf("pipeline: home-domain: %w", err)
	}
	for _, nc := range res.NotChecked {
		r.log.Info("home-domain not checked", "reason", nc)
	}
	for _, ev := range res.Evidence {
		if _, err := p.store(ctx, r, id, p.srcHome, ev, true); err != nil {
			return err
		}
	}
	p.markChecked(issuer, key)
	return nil
}

// stellarTOML fetches a domain's stellar.toml, rate-limited and at most once in
// a ledger.
func (p *Pipeline) stellarTOML(ctx context.Context, r *ledgerRun, domain string) (homedomain.Fetch, error) {
	if f, ok := r.fetched[domain]; ok {
		return f, nil
	}
	url, err := fetcher.StellarTOMLURL(domain)
	if err != nil {
		return homedomain.Fetch{}, fmt.Errorf("pipeline: %w", err)
	}
	if err := p.rateLimit(ctx); err != nil {
		return homedomain.Fetch{}, err
	}
	res, ferr := p.fetch.Get(ctx, url)
	if ctx.Err() != nil {
		// Shutdown, not an observation about the domain.
		return homedomain.Fetch{}, ctx.Err()
	}
	if ferr != nil {
		r.log.Error("home-domain fetch failed", "detector", homedomain.Code, "domain", domain, "err", ferr)
	}
	f := homedomain.Fetch{URL: url, FinalURL: res.FinalURL, Status: res.Status, Body: res.Body,
		Err: ferr, FetchedAt: p.cfg.Now().UTC()}
	r.fetched[domain] = f
	return f, nil
}

func (p *Pipeline) markChecked(issuer, key string) {
	if p.nCheck >= maxChecked {
		clear(p.checked)
		p.nCheck = 0
	}
	if p.checked[issuer] == nil {
		p.checked[issuer] = map[string]bool{}
	}
	if !p.checked[issuer][key] {
		p.checked[issuer][key] = true
		p.nCheck++
	}
}

func (p *Pipeline) rateLimit(ctx context.Context) error {
	now := p.cfg.Now()
	if !p.lastGet.IsZero() {
		if d := p.lastGet.Add(p.cfg.FetchInterval).Sub(now); d > 0 {
			if err := p.wait(ctx, d); err != nil {
				return err
			}
			now = p.cfg.Now()
		}
	}
	p.lastGet = now
	return nil
}

// payload is what an evidence row stores. It holds the detector's facts and
// artifact references and leaves out observed_at, so the same observation
// has the same payload and is not appended twice.
type payload struct {
	Entity    string                  `json:"entity"`
	MaxLevel  string                  `json:"max_level"`
	Facts     []detectors.Fact        `json:"facts"`
	Artifacts []detectors.ArtifactRef `json:"artifacts,omitempty"`
}

// store appends ev unless an equal row exists. perLedger dedups on
// (entity, detector, ledger) instead of on the payload, for detectors whose
// payload carries a fetch time.
func (p *Pipeline) store(ctx context.Context, r *ledgerRun, entityID int64, source int16, ev detectors.Evidence, perLedger bool) (bool, error) {
	if err := ev.Validate(); err != nil {
		return false, fmt.Errorf("pipeline: %w", err)
	}
	asset, _ := ev.Fact("asset")
	if want, err := entity.Canonical(r.f.Network, entity.Asset, asset); err != nil || want != ev.Entity {
		return false, fmt.Errorf("pipeline: evidence entity does not match its asset")
	}
	body, err := json.Marshal(payload{Entity: ev.Entity, MaxLevel: string(ev.MaxLevel), Facts: ev.Facts, Artifacts: ev.Artifacts})
	if err != nil {
		return false, err
	}
	q := store.EvidenceQuery{EntityID: entityID, Detector: ev.Detector}
	if perLedger {
		q.LedgerSeq = int64(r.f.Sequence)
	} else {
		q.Payload = body
	}
	// Recompute even when the row exists: a crash between append and
	// recompute must not leave the stored evidence without a verdict.
	r.touched[entityID] = true
	if ev.ObservedAt.After(r.latest) {
		r.latest = ev.ObservedAt
	}
	exists, err := p.st.HasEvidence(ctx, q)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	// TODO: store raw artifacts (the fetched stellar.toml bytes) write-once in
	// the object store and reference them here; the payload keeps their sha256.
	if _, err := p.st.AppendEvidence(ctx, evidence.New{
		EntityID:   entityID,
		SourceID:   source,
		Detector:   ev.Detector,
		Class:      evidence.Class(ev.Class),
		Category:   ev.Category,
		Payload:    body,
		ObservedAt: ev.ObservedAt,
		LedgerSeq:  int64(r.f.Sequence),
	}); err != nil {
		return false, fmt.Errorf("pipeline: append evidence: %w", err)
	}
	r.appended++
	return true, nil
}
