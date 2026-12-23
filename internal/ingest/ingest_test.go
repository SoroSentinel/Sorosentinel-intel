package ingest_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/source/rpc"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

// fakeRPC serves getNetwork, getHealth and getLedgers from in-memory ledgers.
type fakeRPC struct {
	mu         sync.Mutex
	passphrase string
	oldest     uint32
	latest     uint32
	ledgers    map[uint32]served
	skip       map[uint32]bool // omitted from getLedgers pages (a gap)
	failNext   int             // next N requests get HTTP 500
	requests   int
}

type served struct {
	hash string
	meta []byte
}

func newFake(ls []xdrtest.Ledger) *fakeRPC {
	f := &fakeRPC{passphrase: ingest.TestnetPassphrase, ledgers: map[uint32]served{}, skip: map[uint32]bool{}}
	for _, l := range ls {
		f.put(l.Seq, xdrtest.Hash(l.Seq), l.Bytes())
	}
	return f
}

func (f *fakeRPC) put(seq uint32, h xdr.Hash, meta []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ledgers[seq] = served{hash: hex.EncodeToString(h[:]), meta: meta}
	if f.oldest == 0 || seq < f.oldest {
		f.oldest = seq
	}
	if seq > f.latest {
		f.latest = seq
	}
}

func (f *fakeRPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if f.failNext > 0 {
		f.failNext--
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var req struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Params struct {
			StartLedger uint32 `json:"startLedger"`
			Pagination  struct {
				Limit uint32 `json:"limit"`
			} `json:"pagination"`
		} `json:"params"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	var result any
	switch req.Method {
	case "getNetwork":
		result = map[string]any{"passphrase": f.passphrase, "protocolVersion": 29}
	case "getHealth":
		result = map[string]any{"status": "healthy", "oldestLedger": f.oldest, "latestLedger": f.latest}
	case "getLedgers":
		if req.Params.StartLedger < f.oldest || req.Params.StartLedger > f.latest {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32600,"message":"out of range"}}`, req.ID)
			return
		}
		var page []map[string]any
		for s := req.Params.StartLedger; s <= f.latest && uint32(len(page)) < req.Params.Pagination.Limit; s++ {
			l, ok := f.ledgers[s]
			if !ok || f.skip[s] {
				continue
			}
			page = append(page, map[string]any{
				"hash": l.hash, "sequence": s, "ledgerCloseTime": "0", "headerXdr": "",
				"metadataXdr": base64.StdEncoding.EncodeToString(l.meta),
			})
		}
		result = map[string]any{"ledgers": page, "latestLedger": f.latest, "oldestLedger": f.oldest, "cursor": ""}
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

// setFailNext arms the next n requests with HTTP 500s. Assigning failNext
// directly is a data race: a request the client already gave up on can still be
// running in ServeHTTP after Run has returned.
func (f *fakeRPC) setFailNext(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = n
}

func (f *fakeRPC) client(t *testing.T) *rpc.Client {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c, err := rpc.New(rpc.Config{URL: srv.URL, TLSConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// recordSink records every delivered ledger.
type recordSink struct {
	mu   sync.Mutex
	got  []ingest.LedgerFacts
	fail bool
}

func (s *recordSink) Ledger(_ context.Context, f ingest.LedgerFacts) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("sink down")
	}
	s.got = append(s.got, f)
	return nil
}

func (s *recordSink) seqs() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []uint32
	for _, f := range s.got {
		out = append(out, f.Sequence)
	}
	return out
}

func newIngester(t *testing.T, src ingest.Source, cp ingest.Checkpoint, sink ingest.Sink, start uint32) *ingest.Ingester {
	t.Helper()
	in, err := ingest.New(ingest.Config{Network: entity.Testnet, StartLedger: start, PageSize: 3,
		PollInterval: time.Millisecond, MaxRetries: 3}, src, cp, sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	return in
}

// drain steps until caught up or an error.
func drain(in *ingest.Ingester) error {
	for {
		n, err := in.Step(context.Background())
		if err != nil || n == 0 {
			return err
		}
	}
}

func last(t *testing.T, cp ingest.Checkpoint) uint32 {
	t.Helper()
	s, _, err := cp.Last(context.Background(), entity.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lookalikeOps() map[uint32][]xdr.LedgerEntryChanges {
	return map[uint32][]xdr.LedgerEntryChanges{
		102: {{xdrtest.Created(xdrtest.Trustline(1, "USDC", 9))}},
		105: {{xdrtest.State(xdrtest.Account(9, "")), xdrtest.Updated(xdrtest.Account(9, "issuer.example"))}},
	}
}

func TestNormalSequence(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 107, lookalikeOps()))
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}
	in := newIngester(t, f.client(t), cp, sink, 100)
	if err := drain(in); err != nil {
		t.Fatal(err)
	}
	if got := sink.seqs(); fmt.Sprint(got) != "[100 101 102 103 104 105 106 107]" {
		t.Fatalf("delivered %v", got)
	}
	if last(t, cp) != 107 {
		t.Fatalf("checkpoint = %d", last(t, cp))
	}
	f102, f105 := sink.got[2], sink.got[5]
	if len(f102.Facts.Assets) != 1 || f102.Facts.Assets[0] != (xdrcompat.Asset{Code: "USDC", Issuer: xdrtest.Address(9)}) {
		t.Errorf("ledger 102 facts = %+v", f102.Facts)
	}
	if len(f105.Facts.HomeDomains) != 1 || f105.Facts.HomeDomains[0].Domain != "issuer.example" {
		t.Errorf("ledger 105 facts = %+v", f105.Facts)
	}
	if f102.Network != entity.Testnet || f102.CloseTime != 1_790_000_000+102*5 {
		t.Errorf("ledger 102 = %+v", f102)
	}
	// Caught up: nothing new, no error.
	if n, err := in.Step(context.Background()); n != 0 || err != nil {
		t.Fatalf("caught-up step = %d, %v", n, err)
	}
	// New ledgers arrive and are picked up.
	for _, l := range xdrtest.Chain(108, 109, nil) {
		f.put(l.Seq, xdrtest.Hash(l.Seq), l.Bytes())
	}
	if err := drain(in); err != nil || last(t, cp) != 109 {
		t.Fatalf("after new ledgers: checkpoint %d, %v", last(t, cp), err)
	}
}

func TestRestartFromCheckpointIsIdempotent(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 107, lookalikeOps()))
	src := f.client(t)
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}

	first := newIngester(t, src, cp, sink, 100)
	if _, err := first.Step(context.Background()); err != nil { // one page: 100..102
		t.Fatal(err)
	}
	first.Close()
	// StartLedger is ignored once a checkpoint exists.
	second := newIngester(t, src, cp, sink, 100)
	if err := drain(second); err != nil {
		t.Fatal(err)
	}
	if got := sink.seqs(); fmt.Sprint(got) != "[100 101 102 103 104 105 106 107]" {
		t.Fatalf("delivered %v (each ledger exactly once)", got)
	}
}

func TestSinkFailureDoesNotAdvanceCheckpoint(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 102, nil))
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{fail: true}
	in := newIngester(t, f.client(t), cp, sink, 100)
	_, err := in.Step(context.Background())
	if err == nil || ingest.IsHalt(err) {
		t.Fatalf("err = %v, want retryable", err)
	}
	if _, ok, _ := cp.Last(context.Background(), entity.Testnet); ok {
		t.Fatal("checkpoint written for an undelivered ledger")
	}
	sink.fail = false
	if err := drain(in); err != nil || fmt.Sprint(sink.seqs()) != "[100 101 102]" {
		t.Fatalf("retry delivered %v, %v", sink.seqs(), err)
	}
}

func TestHalts(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(f *fakeRPC)
		start   uint32
		want    error
		lastSeq uint32 // checkpoint after the halt; 0 = none
	}{
		{"gap in page", func(f *fakeRPC) { f.skip[103] = true }, 100, ingest.ErrGap, 102},
		{"start older than retention", func(f *fakeRPC) {}, 90, ingest.ErrGap, 0},
		{"unknown XDR", func(f *fakeRPC) {
			b := xdrtest.Ledger{Seq: 104, Prev: xdrtest.Hash(103)}.Bytes()
			b[3] = 7 // LedgerCloseMeta v7
			f.put(104, xdrtest.Hash(104), b)
		}, 100, xdrcompat.ErrUnknownXDR, 103},
		{"protocol 31", func(f *fakeRPC) {
			f.put(101, xdrtest.Hash(101), xdrtest.Ledger{Seq: 101, Prev: xdrtest.Hash(100), Protocol: 31}.Bytes())
		}, 100, xdrcompat.ErrUnsupportedProtocol, 100},
		{"hash differs from meta", func(f *fakeRPC) {
			f.put(101, xdrtest.Hash(999), xdrtest.Ledger{Seq: 101, Prev: xdrtest.Hash(100)}.Bytes())
		}, 100, ingest.ErrInconsistent, 100},
		{"meta sequence differs", func(f *fakeRPC) {
			f.put(101, xdrtest.Hash(555), xdrtest.Ledger{Seq: 555, Prev: xdrtest.Hash(100)}.Bytes())
		}, 100, ingest.ErrInconsistent, 100},
		{"broken hash chain", func(f *fakeRPC) {
			f.put(102, xdrtest.Hash(102), xdrtest.Ledger{Seq: 102, Prev: xdrtest.Hash(42)}.Bytes())
		}, 100, ingest.ErrInconsistent, 101},
		{"wrong network", func(f *fakeRPC) { f.passphrase = ingest.PublicPassphrase }, 100, ingest.ErrWrongNetwork, 0},
		{"no start ledger", func(f *fakeRPC) {}, 0, ingest.ErrNoStart, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(xdrtest.Chain(100, 107, nil))
			c.setup(f)
			cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}
			in := newIngester(t, f.client(t), cp, sink, c.start)
			err := drain(in)
			if !errors.Is(err, c.want) || !ingest.IsHalt(err) {
				t.Fatalf("err = %v, want halt %v", err, c.want)
			}
			if got := last(t, cp); got != c.lastSeq {
				t.Fatalf("checkpoint = %d, want %d", got, c.lastSeq)
			}
			// Halted stays halted: stepping again does not skip past the bad ledger.
			if err2 := drain(in); !errors.Is(err2, c.want) || last(t, cp) != c.lastSeq {
				t.Fatalf("second attempt: %v, checkpoint %d", err2, last(t, cp))
			}
		})
	}
}

func TestRunRetriesThenGivesUp(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 101, nil))
	src := f.client(t)
	f.setFailNext(2) // two 500s, then healthy
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}
	in := newIngester(t, src, cp, sink, 100)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		for last(t, cp) != 101 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if err := in.Run(ctx); !errors.Is(err, context.Canceled) || last(t, cp) != 101 {
		t.Fatalf("Run = %v, checkpoint %d", err, last(t, cp))
	}
	in.Close()

	f.setFailNext(1000)
	in2 := newIngester(t, src, ingest.NewMemoryCheckpoint(), sink, 100)
	err := in2.Run(context.Background())
	// Giving up is a halt of its own kind: Run returns, the process exits, and the
	// caller must alert rather than read it as one more retryable round (intel #54
	// named this cause, so the source error stays wrapped underneath it).
	if err == nil || !ingest.IsHalt(err) || !errors.Is(err, rpc.ErrBadResponse) ||
		!errors.Is(err, ingest.ErrRetriesExhausted) ||
		ingest.HaltKind(err) != ingest.HaltRetriesExhausted {
		t.Fatalf("Run = %v, want a retries_exhausted halt over the source error", err)
	}
}

func TestRunStopsOnHalt(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 103, nil))
	f.skip[101] = true
	in := newIngester(t, f.client(t), ingest.NewMemoryCheckpoint(), &recordSink{}, 100)
	if err := in.Run(context.Background()); !errors.Is(err, ingest.ErrGap) {
		t.Fatalf("Run = %v", err)
	}
}

func TestSingleWriterPerNetwork(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 100, nil))
	src := f.client(t)
	a := newIngester(t, src, ingest.NewMemoryCheckpoint(), &recordSink{}, 100)
	if _, err := ingest.New(ingest.Config{Network: entity.Testnet}, src, ingest.NewMemoryCheckpoint(), &recordSink{}); !errors.Is(err, ingest.ErrWriterActive) {
		t.Fatalf("second writer: %v", err)
	}
	pub, err := ingest.New(ingest.Config{Network: entity.Public}, src, ingest.NewMemoryCheckpoint(), &recordSink{})
	if err != nil {
		t.Fatalf("other network: %v", err)
	}
	pub.Close()
	a.Close()
	b, err := ingest.New(ingest.Config{Network: entity.Testnet}, src, ingest.NewMemoryCheckpoint(), &recordSink{})
	if err != nil {
		t.Fatalf("after close: %v", err)
	}
	b.Close()
}

func TestConfigValidation(t *testing.T) {
	if _, err := ingest.New(ingest.Config{Network: "futurenet"}, nil, nil, nil); !errors.Is(err, ingest.ErrWrongNetwork) {
		t.Errorf("unknown network: %v", err)
	}
	if _, err := ingest.New(ingest.Config{Network: entity.Testnet, PageSize: 201}, nil, nil, nil); err == nil {
		t.Error("page size 201 accepted")
	}
}

func TestMemoryCheckpointOnlyAdvancesByOne(t *testing.T) {
	cp, ctx := ingest.NewMemoryCheckpoint(), context.Background()
	if err := cp.Set(ctx, entity.Testnet, 10); err != nil {
		t.Fatal(err)
	}
	for _, s := range []uint32{10, 9, 12} {
		if err := cp.Set(ctx, entity.Testnet, s); !errors.Is(err, ingest.ErrGap) {
			t.Errorf("Set(%d) = %v", s, err)
		}
	}
	if err := cp.Set(ctx, entity.Testnet, 11); err != nil {
		t.Fatal(err)
	}
}

func TestIngestDetectsLedgerGap(t *testing.T) {
	// Consecutive N (100) then N+1 (101) advances checkpoint cleanly.
	f := newFake(xdrtest.Chain(100, 101, nil))
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}
	in := newIngester(t, f.client(t), cp, sink, 100)
	if err := drain(in); err != nil {
		t.Fatalf("consecutive ingest: %v", err)
	}
	if got := last(t, cp); got != 101 {
		t.Fatalf("checkpoint = %d, want 101", got)
	}
	if got := fmt.Sprint(sink.seqs()); got != "[100 101]" {
		t.Fatalf("delivered %s, want [100 101]", got)
	}

	// Feeding N+2 (103) without N+1 (102) returns an explicit gap error and
	// halts without advancing checkpoint to 103.
	l103 := xdrtest.Ledger{Seq: 103, Prev: xdrtest.Hash(102)}
	f.put(l103.Seq, xdrtest.Hash(l103.Seq), l103.Bytes())

	err := drain(in)
	if !errors.Is(err, ingest.ErrGap) || !ingest.IsHalt(err) || ingest.HaltKind(err) != ingest.HaltGap {
		t.Fatalf("gap err = %v, want halt ErrGap", err)
	}
	if got := last(t, cp); got != 101 {
		t.Fatalf("checkpoint after gap = %d, want 101", got)
	}
	if got := fmt.Sprint(sink.seqs()); got != "[100 101]" {
		t.Fatalf("delivered after gap = %s, want [100 101]", got)
	}
}

func TestIngestIdempotentReplay(t *testing.T) {
	f := newFake(xdrtest.Chain(100, 102, lookalikeOps()))
	src := f.client(t)
	cp, sink := ingest.NewMemoryCheckpoint(), &recordSink{}

	first := newIngester(t, src, cp, sink, 100)
	if err := drain(first); err != nil {
		t.Fatalf("initial ingest: %v", err)
	}
	first.Close()
	if got := last(t, cp); got != 102 {
		t.Fatalf("checkpoint = %d, want 102", got)
	}

	// Restarting with StartLedger <= checkpoint (100 <= 102) is a clean no-op:
	// 0 duplicate writes and checkpoint does not regress.
	second := newIngester(t, src, cp, sink, 100)
	if n, err := second.Step(context.Background()); err != nil || n != 0 {
		t.Fatalf("replay step = %d, %v, want 0, nil", n, err)
	}
	if got := fmt.Sprint(sink.seqs()); got != "[100 101 102]" {
		t.Fatalf("delivered after replay = %s, want [100 101 102]", got)
	}
	if got := last(t, cp); got != 102 {
		t.Fatalf("checkpoint after replay = %d, want 102", got)
	}

	// Subsequent ledger 103 is ingested once without re-delivering <= 102.
	l103 := xdrtest.Ledger{Seq: 103, Prev: xdrtest.Hash(102)}
	f.put(l103.Seq, xdrtest.Hash(l103.Seq), l103.Bytes())
	if err := drain(second); err != nil {
		t.Fatalf("post-replay ingest: %v", err)
	}
	if got := fmt.Sprint(sink.seqs()); got != "[100 101 102 103]" {
		t.Fatalf("delivered = %s, want [100 101 102 103]", got)
	}
	if got := last(t, cp); got != 103 {
		t.Fatalf("checkpoint = %d, want 103", got)
	}
}

// logLines parses a JSON slog buffer into one map per line.
func logLines(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if l == "" {
			continue
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

func newLoggedIngester(t *testing.T, src ingest.Source, cp ingest.Checkpoint, sink ingest.Sink, start uint32, logs *bytes.Buffer) *ingest.Ingester {
	t.Helper()
	in, err := ingest.New(ingest.Config{Network: entity.Testnet, StartLedger: start, PageSize: 3,
		PollInterval: time.Millisecond, MaxRetries: 3, Logger: slog.New(slog.NewJSONHandler(logs, nil))}, src, cp, sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	return in
}

func TestIngestLagCalculation(t *testing.T) {
	t.Run("head minus checkpoint, never negative", func(t *testing.T) {
		for _, c := range []struct{ head, committed, want uint32 }{
			{100, 100, 0}, // caught up: the zero-lag case
			{100, 99, 1},
			{100, 40, 60},
			{100, 101, 0}, // a lagging node reports a head behind the checkpoint
			{0, 0, 0},
			{^uint32(0), 0, ^uint32(0)},
		} {
			if got := ingest.LedgerLag(c.head, c.committed); got != c.want {
				t.Errorf("LedgerLag(%d, %d) = %d, want %d", c.head, c.committed, got, c.want)
			}
		}
	})

	t.Run("logged after every commit and reaches zero at the head", func(t *testing.T) {
		f := newFake(xdrtest.Chain(100, 107, nil))
		var logs bytes.Buffer
		in := newLoggedIngester(t, f.client(t), ingest.NewMemoryCheckpoint(), &recordSink{}, 100, &logs)
		if err := drain(in); err != nil {
			t.Fatal(err)
		}
		lines := logLines(t, &logs)
		if len(lines) != 8 {
			t.Fatalf("%d lines for 8 ledgers: %s", len(lines), logs.String())
		}
		for i, m := range lines {
			seq := 100 + i
			wantLag := 107 - seq
			if m["msg"] != "ledger lag" || m["network"] != "testnet" ||
				int(m["ledger"].(float64)) != seq || int(m["head_ledger"].(float64)) != 107 || int(m["ledger_lag"].(float64)) != wantLag {
				t.Errorf("line %d = %v, want ledger %d with ledger_lag %d", i, m, seq, wantLag)
			}
			if _, alert := m["alert"]; alert {
				t.Errorf("line %d raised an alert at a lag of %d", i, wantLag)
			}
		}
	})

	t.Run("not logged when the checkpoint did not commit", func(t *testing.T) {
		f := newFake(xdrtest.Chain(100, 103, nil))
		var logs bytes.Buffer
		sink := &recordSink{fail: true}
		in := newLoggedIngester(t, f.client(t), ingest.NewMemoryCheckpoint(), sink, 100, &logs)
		if err := drain(in); err == nil {
			t.Fatal("a failing sink must stop ingestion")
		}
		if strings.TrimSpace(logs.String()) != "" {
			t.Errorf("a lag line was written for a ledger that was never checkpointed: %s", logs.String())
		}
	})

	t.Run("alert raised above the threshold, once per spacing", func(t *testing.T) {
		const head = 100 + 2*ingest.LagAlertThreshold
		src := &lagSource{head: head, ledgers: xdrtest.Chain(100, 205, nil)}
		var logs bytes.Buffer
		in := newLoggedIngester(t, src, ingest.NewMemoryCheckpoint(), &recordSink{}, 100, &logs)
		if err := drain(in); err != nil {
			t.Fatal(err)
		}
		var alerts []map[string]any
		for _, m := range logLines(t, &logs) {
			if m["alert"] == true {
				alerts = append(alerts, m)
			}
		}
		// 106 ledgers, 100..205: only 100 and 200 fall on the spacing.
		if len(alerts) != 2 {
			t.Fatalf("%d alert lines, want 2: %v", len(alerts), alerts)
		}
		for _, m := range alerts {
			if m["alert_id"] != "LEDGER_LAG_HIGH" || m["msg"] != "ingest lag above threshold" ||
				int(m["threshold"].(float64)) != int(ingest.LagAlertThreshold) {
				t.Errorf("alert line = %v", m)
			}
		}
	})

	t.Run("a lag exactly at the threshold is not an alert", func(t *testing.T) {
		src := &lagSource{head: 100 + ingest.LagAlertThreshold, ledgers: xdrtest.Chain(100, 100, nil)}
		var logs bytes.Buffer
		in := newLoggedIngester(t, src, ingest.NewMemoryCheckpoint(), &recordSink{}, 100, &logs)
		if err := drain(in); err != nil {
			t.Fatal(err)
		}
		for _, m := range logLines(t, &logs) {
			if m["alert"] == true {
				t.Errorf("alert at a lag equal to the threshold: %v", m)
			}
		}
	})
}

// lagSource serves a few real ledgers while reporting a head far ahead of them,
// which is what a worker that has fallen behind sees.
type lagSource struct {
	head    uint32
	ledgers []xdrtest.Ledger
}

func (s *lagSource) NetworkPassphrase(context.Context) (string, error) {
	return ingest.TestnetPassphrase, nil
}

func (s *lagSource) Range(context.Context) (ingest.Range, error) {
	return ingest.Range{Oldest: s.ledgers[0].Seq, Latest: s.head}, nil
}

func (s *lagSource) Ledgers(_ context.Context, start, limit uint32) ([]ingest.RawLedger, error) {
	var out []ingest.RawLedger
	for _, l := range s.ledgers {
		if l.Seq >= start && uint32(len(out)) < limit {
			h := xdrtest.Hash(l.Seq)
			out = append(out, ingest.RawLedger{Sequence: l.Seq, Hash: hex.EncodeToString(h[:]), Meta: l.Bytes()})
		}
	}
	return out, nil
}
