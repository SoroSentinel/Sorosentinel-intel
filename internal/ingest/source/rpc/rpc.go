// Package rpc is an ingest.Source backed by Stellar RPC (JSON-RPC 2.0 over
// HTTPS). The endpoint is trusted configuration, but every response is
// treated as hostile input: size and time caps, no redirects, strict shape
// checks. Methods and fields follow developers.stellar.org (checked
// 2026-10-28): getNetwork, getHealth, getLedgers, getLedgerEntries.
package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
)

// DefaultTestnetURL is SDF's public testnet RPC (developers.stellar.org,
// "RPC providers", checked 2026-10-28). Mainnet has no default: configure one.
const DefaultTestnetURL = "https://soroban-testnet.stellar.org"

const (
	// DefaultMaxBodyBytes caps one response. A page of 10 busy mainnet
	// ledgers is several MB of base64 meta. TODO(verify) against E4 numbers.
	DefaultMaxBodyBytes = 64 << 20
	// DefaultTimeout covers one whole request, body included.
	DefaultTimeout = 30 * time.Second
	userAgent      = "SoroSentinel-ingest/1"
)

var (
	// ErrBadResponse: the response is not a well-formed answer to the request.
	ErrBadResponse = errors.New("rpc: bad response")
	// ErrTooLarge: the body exceeded MaxBodyBytes.
	ErrTooLarge = errors.New("rpc: response too large")
	// ErrLedgerOutOfRetention: the requested ledger is older than the oldest
	// ledger the server still retains. Retrying cannot help; the range needs a
	// backfill. It matches OutOfRetentionError and, like ingest.ErrGap, halts.
	ErrLedgerOutOfRetention = errors.New("rpc: ledger is outside the server's retention window")
)

// codeInvalidRequest is the JSON-RPC code Stellar RPC answers getLedgers with
// when startLedger is outside the ledgers it holds.
const codeInvalidRequest = -32600

// OutOfRetentionError is the typed form of ErrLedgerOutOfRetention. It carries
// the requested ledger and the oldest ledger the server reported, so the
// operator sees how far back the backfill has to reach.
type OutOfRetentionError struct {
	Requested, Oldest uint32
}

func (e *OutOfRetentionError) Error() string {
	return fmt.Sprintf("rpc: ledger %d is older than the oldest retained ledger %d; backfill required", e.Requested, e.Oldest)
}

// Is makes errors.Is(err, ErrLedgerOutOfRetention) true.
func (e *OutOfRetentionError) Is(target error) bool { return target == ErrLedgerOutOfRetention }

// Unwrap reports the condition as ingest.ErrGap, the halting error for a ledger
// the source no longer serves.
func (e *OutOfRetentionError) Unwrap() error { return ingest.ErrGap }

// Error is a JSON-RPC error object returned by the server.
type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("rpc: server error %d", e.Code) }

// ErrHorizonEndpoint is returned for a Horizon URL. SoroSentinel does not depend
// on Horizon (AGENTS.md §3.10): live ingestion reads Stellar RPC, and a Horizon
// endpoint would only fail later with an error that does not say why.
var ErrHorizonEndpoint = errors.New("rpc: this is a Horizon endpoint; SoroSentinel reads Stellar RPC, not Horizon. Pass a Stellar RPC URL instead")

// horizonHosts are the public Horizon services, matched against the host.
var horizonHosts = []string{"horizon.stellar.org", "horizon-testnet.stellar.org"}

func isHorizonHost(host string) bool {
	host = strings.ToLower(host)
	for _, h := range horizonHosts {
		if strings.Contains(host, h) {
			return true
		}
	}
	return false
}

// Config for a Client.
type Config struct {
	URL          string // https only
	Timeout      time.Duration
	MaxBodyBytes int64
	TLSConfig    *tls.Config // tests only; nil uses system roots
}

// Client implements ingest.Source.
type Client struct {
	url     string
	maxBody int64
	http    *http.Client
	id      atomic.Uint64
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
}

var _ ingest.Source = (*Client)(nil)

func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("rpc: endpoint must be a plain https URL")
	}
	if isHorizonHost(u.Hostname()) {
		return nil, ErrHorizonEndpoint
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig: cfg.TLSConfig,
		// HTTP/1.1: a 15 MB getLedgers page from SDF testnet took 17.7s over
		// Go's HTTP/2 and 5.3s over HTTP/1.1 (2026-10-28).
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  cfg.Timeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true, // the cap applies to bytes on the wire
	}
	return &Client{
		url: u.String(), now: time.Now, sleep: sleepContext,
		maxBody: cfg.MaxBodyBytes,
		http: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			Jar:       nil,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("%w: redirect refused", ErrBadResponse)
			},
		},
	}, nil
}

type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *uint64         `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// call posts one request and decodes result into out.
func (c *Client) call(ctx context.Context, method string, params, out any) error {
	id := c.id.Add(1)
	body, err := json.Marshal(request{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return err
	}
	resp, err := c.post(ctx, body)
	if err != nil {
		return fmt.Errorf("rpc: %s: %w", method, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: %w: %s: HTTP %d", ingest.ErrSourceRejected, ErrBadResponse, method, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return fmt.Errorf("rpc: %s: %w", method, err)
	}
	if int64(len(raw)) > c.maxBody {
		return fmt.Errorf("%w: %s", ErrTooLarge, method)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s: HTTP %d", ErrBadResponse, method, resp.StatusCode)
	}
	var env envelope
	if err := strictUnmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrBadResponse, method, err)
	}
	if env.JSONRPC != "2.0" || env.ID == nil || *env.ID != id {
		return fmt.Errorf("%w: %s: envelope", ErrBadResponse, method)
	}
	if env.Error != nil {
		if env.Error.Code == nil {
			return fmt.Errorf("%w: %s: error without code", ErrBadResponse, method)
		}
		return &Error{Code: *env.Error.Code, Message: env.Error.Message}
	}
	if len(env.Result) == 0 || bytes.Equal(env.Result, []byte("null")) {
		return fmt.Errorf("%w: %s: no result", ErrBadResponse, method)
	}
	if err := strictUnmarshal(env.Result, out); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrBadResponse, method, err)
	}
	return nil
}

// strictUnmarshal rejects trailing data after the JSON value. Unknown fields
// are allowed: RPC adds fields over time.
func strictUnmarshal(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// NetworkPassphrase calls getNetwork.
func (c *Client) NetworkPassphrase(ctx context.Context) (string, error) {
	var r struct {
		Passphrase *string `json:"passphrase"`
	}
	if err := c.call(ctx, "getNetwork", nil, &r); err != nil {
		return "", err
	}
	if r.Passphrase == nil {
		return "", fmt.Errorf("%w: getNetwork: missing passphrase", ErrBadResponse)
	}
	return *r.Passphrase, nil
}

// Range calls getHealth and requires status "healthy".
func (c *Client) Range(ctx context.Context) (ingest.Range, error) {
	var r struct {
		Status       *string `json:"status"`
		LatestLedger *uint32 `json:"latestLedger"`
		OldestLedger *uint32 `json:"oldestLedger"`
	}
	if err := c.call(ctx, "getHealth", nil, &r); err != nil {
		return ingest.Range{}, err
	}
	if r.Status == nil || r.LatestLedger == nil || r.OldestLedger == nil {
		return ingest.Range{}, fmt.Errorf("%w: getHealth: missing fields", ErrBadResponse)
	}
	// The docs type status as a string without listing values; "healthy" is
	// what SDF testnet returned on 2026-10-28. TODO(verify) other values.
	if *r.Status != "healthy" {
		return ingest.Range{}, fmt.Errorf("%w: getHealth: status not healthy", ErrBadResponse)
	}
	return ingest.Range{Oldest: *r.OldestLedger, Latest: *r.LatestLedger}, nil
}

type ledgersParams struct {
	StartLedger uint32     `json:"startLedger"`
	Pagination  pagination `json:"pagination"`
	XDRFormat   string     `json:"xdrFormat"`
}

type pagination struct {
	Limit uint32 `json:"limit"`
}

// Ledgers calls getLedgers with base64 XDR and decodes each ledger's meta.
func (c *Client) Ledgers(ctx context.Context, start, limit uint32) ([]ingest.RawLedger, error) {
	if limit == 0 || limit > 200 {
		return nil, fmt.Errorf("rpc: getLedgers limit %d outside 1..200", limit)
	}
	var r struct {
		Ledgers []struct {
			Hash        *string `json:"hash"`
			Sequence    *uint32 `json:"sequence"`
			MetadataXDR *string `json:"metadataXdr"`
		} `json:"ledgers"`
	}
	p := ledgersParams{StartLedger: start, Pagination: pagination{Limit: limit}, XDRFormat: "base64"}
	if err := c.call(ctx, "getLedgers", p, &r); err != nil {
		return nil, c.classifyLedgersError(ctx, start, err)
	}
	if r.Ledgers == nil {
		return nil, fmt.Errorf("%w: getLedgers: missing ledgers", ErrBadResponse)
	}
	out := make([]ingest.RawLedger, 0, len(r.Ledgers))
	for i, l := range r.Ledgers {
		if l.Hash == nil || l.Sequence == nil || l.MetadataXDR == nil {
			return nil, fmt.Errorf("%w: getLedgers: ledger %d missing fields", ErrBadResponse, i)
		}
		if h, err := hex.DecodeString(*l.Hash); err != nil || len(h) != 32 || hex.EncodeToString(h) != *l.Hash {
			return nil, fmt.Errorf("%w: getLedgers: ledger %d hash", ErrBadResponse, *l.Sequence)
		}
		meta, err := base64.StdEncoding.Strict().DecodeString(*l.MetadataXDR)
		if err != nil {
			return nil, fmt.Errorf("%w: getLedgers: ledger %d metadataXdr", ErrBadResponse, *l.Sequence)
		}
		out = append(out, ingest.RawLedger{Sequence: *l.Sequence, Hash: *l.Hash, Meta: meta})
	}
	return out, nil
}

// classifyLedgersError turns the server's out-of-range rejection of a getLedgers
// request into OutOfRetentionError, but only when getHealth confirms the
// requested ledger is older than the oldest retained one. The server's message
// text is not parsed. Any other error, or a failing getHealth, is returned as
// it was.
func (c *Client) classifyLedgersError(ctx context.Context, start uint32, err error) error {
	var rpcErr *Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != codeInvalidRequest {
		return err
	}
	r, rangeErr := c.Range(ctx)
	if rangeErr != nil || start >= r.Oldest {
		return err
	}
	return &OutOfRetentionError{Requested: start, Oldest: r.Oldest}
}

// HomeDomain reads an account's current home_domain with getLedgerEntries
// (developers.stellar.org, checked against go-stellar-sdk v0.7.3
// protocols/rpc). found=false means the account does not exist. The domain
// is untrusted and empty when unset.
func (c *Client) HomeDomain(ctx context.Context, account string) (domain string, found bool, err error) {
	key, err := xdrcompat.AccountKey(account)
	if err != nil {
		return "", false, err
	}
	var r struct {
		Entries []struct {
			Key *string `json:"key"`
			XDR *string `json:"xdr"`
		} `json:"entries"`
		LatestLedger *uint32 `json:"latestLedger"`
	}
	p := struct {
		Keys      []string `json:"keys"`
		XDRFormat string   `json:"xdrFormat"`
	}{Keys: []string{key}, XDRFormat: "base64"}
	if err := c.call(ctx, "getLedgerEntries", p, &r); err != nil {
		return "", false, err
	}
	if r.LatestLedger == nil {
		return "", false, fmt.Errorf("%w: getLedgerEntries: missing latestLedger", ErrBadResponse)
	}
	switch len(r.Entries) {
	case 0:
		return "", false, nil
	case 1:
	default:
		return "", false, fmt.Errorf("%w: getLedgerEntries: %d entries for one key", ErrBadResponse, len(r.Entries))
	}
	e := r.Entries[0]
	if e.Key == nil || *e.Key != key || e.XDR == nil {
		return "", false, fmt.Errorf("%w: getLedgerEntries: entry does not match the key", ErrBadResponse)
	}
	d, err := xdrcompat.AccountHomeDomain(account, *e.XDR)
	if err != nil {
		return "", false, err
	}
	return d, true, nil
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// post retries only read-only RPC calls. Rebuild the body for each attempt
// while keeping the original JSON-RPC id and caller deadline.
func (c *Client) post(ctx context.Context, body []byte) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case 429, 502, 503, 504:
		default:
			return resp, nil
		}
		if attempt == 3 {
			return resp, nil
		}
		// Equal jitter in the upper half of a bounded exponential window.
		window := 200 * time.Millisecond << attempt
		delay := window/2 + rand.N(window/2)
		if value := resp.Header.Get("Retry-After"); value != "" {
			if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
				if seconds > 30 {
					return resp, nil
				}
				delay = max(delay, time.Duration(seconds)*time.Second)
			} else if at, err := http.ParseTime(value); err == nil {
				delay = max(delay, at.Sub(c.now()))
				if delay > 30*time.Second {
					return resp, nil
				}
			}
		}
		resp.Body.Close()
		if err := c.sleep(ctx, delay); err != nil {
			return nil, err
		}
	}
}
