package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"strings"
	"testing"
	"time"
)

// serve starts a TLS server whose handler gets the decoded request and
// writes the raw response body. Requests use the server's own URL.
func serve(t *testing.T, cfg Config, h func(w http.ResponseWriter, req request, raw map[string]any)) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("method %s, content-type %q", r.Method, r.Header.Get("Content-Type"))
		}
		var raw map[string]any
		var req request
		body := json.NewDecoder(r.Body)
		if err := body.Decode(&raw); err != nil {
			t.Errorf("request: %v", err)
		}
		b, _ := json.Marshal(raw)
		json.Unmarshal(b, &req)
		h(w, req, raw)
	}))
	t.Cleanup(srv.Close)
	cfg.URL = srv.URL
	cfg.TLSConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func reply(w http.ResponseWriter, id uint64, result string) {
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, id, result)
}

func TestLedgersRequestAndResponse(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	c := serve(t, Config{}, func(w http.ResponseWriter, req request, raw map[string]any) {
		if req.Method != "getLedgers" || raw["jsonrpc"] != "2.0" {
			t.Errorf("request = %v", raw)
		}
		p, _ := json.Marshal(raw["params"])
		if string(p) != `{"pagination":{"limit":3},"startLedger":42,"xdrFormat":"base64"}` {
			t.Errorf("params = %s", p)
		}
		reply(w, req.ID, `{"ledgers":[{"hash":"`+hash+`","sequence":42,"ledgerCloseTime":"1","headerXdr":"AA==","metadataXdr":"AAECAw==","newField":true}],
			"latestLedger":50,"latestLedgerCloseTime":1,"oldestLedger":1,"oldestLedgerCloseTime":1,"cursor":"42"}`)
	})
	got, err := c.Ledgers(context.Background(), 42, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Sequence != 42 || got[0].Hash != hash || string(got[0].Meta) != "\x00\x01\x02\x03" {
		t.Fatalf("got %+v", got)
	}
}

func TestRangeAndNetwork(t *testing.T) {
	c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
		switch req.Method {
		case "getHealth":
			reply(w, req.ID, `{"status":"healthy","latestLedger":200,"latestLedgerCloseTime":"1","oldestLedger":80,"oldestLedgerCloseTime":"1","ledgerRetentionWindow":120960}`)
		case "getNetwork":
			reply(w, req.ID, `{"passphrase":"Test SDF Network ; September 2015","protocolVersion":29}`)
		}
	})
	r, err := c.Range(context.Background())
	if err != nil || r.Oldest != 80 || r.Latest != 200 {
		t.Fatalf("range = %+v, %v", r, err)
	}
	p, err := c.NetworkPassphrase(context.Background())
	if err != nil || p != "Test SDF Network ; September 2015" {
		t.Fatalf("passphrase = %q, %v", p, err)
	}
}

func TestHostileResponses(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		body func(id uint64) string
		want error
	}{
		{"malformed JSON", func(id uint64) string { return `{"jsonrpc":"2.0","id":` }, ErrBadResponse},
		{"trailing data", func(id uint64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[]}} {}`, id) }, ErrBadResponse},
		{"wrong id", func(id uint64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[]}}`, id+1) }, ErrBadResponse},
		{"wrong version", func(id uint64) string { return fmt.Sprintf(`{"jsonrpc":"1.0","id":%d,"result":{"ledgers":[]}}`, id) }, ErrBadResponse},
		{"null result", func(id uint64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":null}`, id) }, ErrBadResponse},
		{"missing ledgers", func(id uint64) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id) }, ErrBadResponse},
		{"missing metadataXdr", func(id uint64) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[{"hash":"%s","sequence":1}]}}`, id, hash)
		}, ErrBadResponse},
		{"negative sequence", func(id uint64) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[{"hash":"%s","sequence":-1,"metadataXdr":""}]}}`, id, hash)
		}, ErrBadResponse},
		{"short hash", func(id uint64) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[{"hash":"abcd","sequence":1,"metadataXdr":""}]}}`, id)
		}, ErrBadResponse},
		{"uppercase hash", func(id uint64) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[{"hash":"%s","sequence":1,"metadataXdr":""}]}}`, id, strings.ToUpper(hash))
		}, ErrBadResponse},
		{"bad base64", func(id uint64) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"ledgers":[{"hash":"%s","sequence":1,"metadataXdr":"!!"}]}}`, id, hash)
		}, ErrBadResponse},
		{"oversized body", func(id uint64) string { return strings.Repeat(" ", 2048) }, ErrTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := serve(t, Config{MaxBodyBytes: 1024}, func(w http.ResponseWriter, req request, _ map[string]any) {
				w.Write([]byte(tc.body(req.ID)))
			})
			if _, err := c.Ledgers(context.Background(), 1, 1); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestServerError(t *testing.T) {
	c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32600,"message":"start ledger must be between the oldest and latest ledger"}}`, req.ID)
	})
	_, err := c.Ledgers(context.Background(), 1, 1)
	var rpcErr *Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != -32600 {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPFailures(t *testing.T) {
	t.Run("status 503", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		c.sleep = func(context.Context, time.Duration) error { return nil }
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("redirect refused", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) {
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unhealthy", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			reply(w, req.ID, `{"status":"unhealthy","latestLedger":2,"oldestLedger":1}`)
		})
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		c := serve(t, Config{Timeout: 100 * time.Millisecond}, func(w http.ResponseWriter, req request, _ map[string]any) {
			<-release
		})
		defer close(release)
		start := time.Now()
		_, err := c.Range(context.Background())
		if err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("err = %v after %v", err, time.Since(start))
		}
	})
}

func TestNewRejectsNonHTTPS(t *testing.T) {
	for _, u := range []string{"http://rpc.example.com", "https://user:pw@rpc.example.com", "rpc.example.com", "https://"} {
		if _, err := New(Config{URL: u}); err == nil {
			t.Errorf("New(%q) accepted", u)
		}
	}
}

func TestLimitBounds(t *testing.T) {
	c, _ := New(Config{URL: DefaultTestnetURL})
	for _, l := range []uint32{0, 201} {
		if _, err := c.Ledgers(context.Background(), 1, l); err == nil {
			t.Errorf("limit %d accepted", l)
		}
	}
}

func TestRPCBackoffAndRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(429)
		case 2:
			w.Header().Set("Retry-After", now.Add(4*time.Second).Format(http.TimeFormat))
			w.WriteHeader(502)
		case 3:
			w.WriteHeader(503)
		default:
			reply(w, req.ID, `{"passphrase":"test"}`)
		}
	})
	c.now = func() time.Time { return now }
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	if got, err := c.NetworkPassphrase(t.Context()); err != nil || got != "test" {
		t.Fatalf("result %q: %v", got, err)
	}
	if len(waits) != 3 || waits[0] != 2*time.Second || waits[1] != 4*time.Second || waits[2] < 400*time.Millisecond || waits[2] >= 800*time.Millisecond {
		t.Fatalf("delays %v", waits)
	}
	for _, status := range []int{400, 401, 403, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) { w.WriteHeader(status) })
			retries := 0
			c.sleep = func(_ context.Context, d time.Duration) error {
				floor := 100 * time.Millisecond << retries
				if d < floor || d >= 2*floor {
					t.Fatalf("delay %v outside window %v", d, floor)
				}
				retries++
				return nil
			}
			_, err := c.NetworkPassphrase(t.Context())
			want := 0
			if status == 504 {
				want = 3
			}
			if status != 504 && !ingest.IsHalt(err) {
				t.Fatalf("worker would retry %d: %v", status, err)
			}
			if !errors.Is(err, ErrBadResponse) || retries != want {
				t.Fatalf("retries=%d err=%v", retries, err)
			}
		})
	}
}

func TestRPCErrorHandlingMatrix(t *testing.T) {
	t.Run("HTTP 429", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) {
			w.WriteHeader(http.StatusTooManyRequests)
		})
		c.sleep = func(context.Context, time.Duration) error { return nil }
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v, want %v", err, ErrBadResponse)
		}
	})

	t.Run("HTTP 503", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		c.sleep = func(context.Context, time.Duration) error { return nil }
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v, want %v", err, ErrBadResponse)
		}
	})

	t.Run("JSON-RPC -32603", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32603,"message":"internal error"}}`, req.ID)
		})
		_, err := c.Ledgers(context.Background(), 1, 1)
		var rpcErr *Error
		if !errors.As(err, &rpcErr) || rpcErr.Code != -32603 || rpcErr.Message != "internal error" {
			t.Fatalf("err = %v, want *rpc.Error(-32603)", err)
		}
	})

	t.Run("truncated JSON body", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"status":`, req.ID)
		})
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Fatalf("err = %v, want %v", err, ErrBadResponse)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		c := serve(t, Config{}, func(w http.ResponseWriter, _ request, _ map[string]any) {
			<-release
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := c.Range(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want %v", err, context.Canceled)
		}
	})

	t.Run("empty result fields", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			reply(w, req.ID, `{}`)
		})
		if _, err := c.NetworkPassphrase(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Errorf("NetworkPassphrase err = %v, want %v", err, ErrBadResponse)
		}
		if _, err := c.Range(context.Background()); !errors.Is(err, ErrBadResponse) {
			t.Errorf("Range err = %v, want %v", err, ErrBadResponse)
		}
		if _, err := c.Ledgers(context.Background(), 1, 1); !errors.Is(err, ErrBadResponse) {
			t.Errorf("Ledgers err = %v, want %v", err, ErrBadResponse)
		}
		// Valid G... account to exercise getLedgerEntries empty result.
		validAcct := "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
		if _, _, err := c.HomeDomain(context.Background(), validAcct); !errors.Is(err, ErrBadResponse) {
			t.Errorf("HomeDomain err = %v, want %v", err, ErrBadResponse)
		}
	})
}

// Stellar RPC keeps about seven days of ledgers. A request older than that must
// come back as a typed halt that names both ledgers, not as a plain server error
// that Run would retry until it gives up.
func TestRPCLedgerOutOfRetention(t *testing.T) {
	const outOfRange = `{"jsonrpc":"2.0","id":%d,"error":{"code":%d,"message":"start ledger must be between the oldest ledger: 120 and the latest ledger: 200 for this rpc instance."}}`
	// server rejects every getLedgers; getHealth reports the window 120..200.
	server := func(code int, health *atomic.Int32) func(http.ResponseWriter, request, map[string]any) {
		return func(w http.ResponseWriter, req request, _ map[string]any) {
			switch req.Method {
			case "getLedgers":
				fmt.Fprintf(w, outOfRange, req.ID, code)
			case "getHealth":
				health.Add(1)
				reply(w, req.ID, `{"status":"healthy","latestLedger":200,"oldestLedger":120}`)
			}
		}
	}

	t.Run("older than oldest", func(t *testing.T) {
		var health atomic.Int32
		c := serve(t, Config{}, server(codeInvalidRequest, &health))
		_, err := c.Ledgers(t.Context(), 100, 5)
		var oor *OutOfRetentionError
		if !errors.As(err, &oor) || oor.Requested != 100 || oor.Oldest != 120 {
			t.Fatalf("err = %v, want OutOfRetentionError{100, 120}", err)
		}
		if !errors.Is(err, ErrLedgerOutOfRetention) || !errors.Is(err, ingest.ErrGap) || !ingest.IsHalt(err) {
			t.Errorf("err = %v must match ErrLedgerOutOfRetention, ErrGap and halt", err)
		}
		if msg := err.Error(); !strings.Contains(msg, "100") || !strings.Contains(msg, "120") || !strings.Contains(msg, "backfill") {
			t.Errorf("message %q must name both ledgers and the backfill", msg)
		}
		if ingest.HaltKind(err) != ingest.HaltGap {
			t.Errorf("halt kind = %q, want %q", ingest.HaltKind(err), ingest.HaltGap)
		}
	})

	// Only a request older than the oldest ledger is out of retention. At the
	// boundary, and inside the window, the server's own error stays as it was.
	for _, start := range []uint32{120, 121, 200} {
		t.Run(fmt.Sprintf("ledger %d is inside the window", start), func(t *testing.T) {
			var health atomic.Int32
			c := serve(t, Config{}, server(codeInvalidRequest, &health))
			_, err := c.Ledgers(t.Context(), start, 5)
			var rpcErr *Error
			if !errors.As(err, &rpcErr) || errors.Is(err, ErrLedgerOutOfRetention) || ingest.IsHalt(err) {
				t.Fatalf("err = %v, want the plain server error", err)
			}
		})
	}
	t.Run("other error codes are not classified", func(t *testing.T) {
		var health atomic.Int32
		c := serve(t, Config{}, server(-32602, &health))
		if _, err := c.Ledgers(t.Context(), 100, 5); errors.Is(err, ErrLedgerOutOfRetention) || health.Load() != 0 {
			t.Fatalf("err = %v, getHealth calls = %d", err, health.Load())
		}
	})
	t.Run("unavailable health keeps the original error", func(t *testing.T) {
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			if req.Method == "getLedgers" {
				fmt.Fprintf(w, outOfRange, req.ID, codeInvalidRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		})
		_, err := c.Ledgers(t.Context(), 100, 5)
		var rpcErr *Error
		if !errors.As(err, &rpcErr) || errors.Is(err, ErrLedgerOutOfRetention) {
			t.Fatalf("err = %v, want the original server error", err)
		}
	})

	// The ledger rolls out of retention between the range check and the page
	// request: getHealth first still shows it retained, getLedgers refuses it.
	// Run must stop with the halt at once, not poll the same ledger forever.
	t.Run("run halts instead of retrying", func(t *testing.T) {
		var health atomic.Int32
		c := serve(t, Config{}, func(w http.ResponseWriter, req request, _ map[string]any) {
			switch req.Method {
			case "getNetwork":
				reply(w, req.ID, `{"passphrase":"`+ingest.TestnetPassphrase+`"}`)
			case "getHealth":
				oldest := 120
				if health.Add(1) == 1 {
					oldest = 50
				}
				reply(w, req.ID, fmt.Sprintf(`{"status":"healthy","latestLedger":200,"oldestLedger":%d}`, oldest))
			case "getLedgers":
				fmt.Fprintf(w, outOfRange, req.ID, codeInvalidRequest)
			}
		})
		cp := ingest.NewMemoryCheckpoint()
		in, err := ingest.New(ingest.Config{Network: "testnet", StartLedger: 100, PollInterval: time.Millisecond, MaxRetries: 3}, c, cp, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		err = in.Run(t.Context())
		if !errors.Is(err, ErrLedgerOutOfRetention) || errors.Is(err, ingest.ErrRetriesExhausted) || ingest.HaltKind(err) != ingest.HaltGap {
			t.Fatalf("Run = %v, want an immediate out-of-retention halt", err)
		}
		if _, ok, _ := cp.Last(t.Context(), "testnet"); ok {
			t.Error("checkpoint advanced past a ledger that was never ingested")
		}
	})
}
