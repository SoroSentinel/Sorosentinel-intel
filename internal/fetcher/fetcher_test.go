package fetcher

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newServer starts a TLS server and a Fetcher pinned to it. httptest's
// certificate is valid for example.com, so requests use that host name.
func newServer(t *testing.T, h http.HandlerFunc, allow func(netip.Addr) bool) *Fetcher {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
	return New(WithRootCAs(tlsCfg), WithTestServer(srv.Listener.Addr().String(), allow))
}

func loopbackOnly(a netip.Addr) bool { return a.IsLoopback() }

func TestGetFetchesStellarTOML(t *testing.T) {
	f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != userAgent || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected headers: %v", r.Header)
		}
		w.Write([]byte(`NETWORK_PASSPHRASE="Test SDF Network ; September 2015"`))
	}, loopbackOnly)
	u, err := StellarTOMLURL("Example.COM.")
	if err != nil || u != "https://example.com/.well-known/stellar.toml" {
		t.Fatalf("url = %q, %v", u, err)
	}
	res, err := f.Get(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || !strings.Contains(string(res.Body), "NETWORK_PASSPHRASE") {
		t.Fatalf("result = %+v", res)
	}
}

// With the production policy, a host that resolves to a private or loopback
// address (including DNS rebinding) is refused at connect time.
func TestProductionPolicyRefusesPrivateTarget(t *testing.T) {
	f := newServer(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("secret")) }, IsPublic)
	_, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
}

func TestURLPolicy(t *testing.T) {
	f := New()
	for _, u := range []string{
		"http://example.com/.well-known/stellar.toml",
		"https://user:pass@example.com/",
		"https://127.0.0.1/",
		"https://[::1]/",
		"https://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
		"gopher://example.com/",
		"https://example.com:notaport/",
		"",
	} {
		if _, err := f.Get(context.Background(), u); !errors.Is(err, ErrBlocked) {
			t.Errorf("%q: want ErrBlocked, got %v", u, err)
		}
	}
}

func TestRedirects(t *testing.T) {
	cases := map[string]string{
		"downgrade to http": "http://example.com/x",
		"to an IP literal":  "https://10.0.0.1/x",
		"to userinfo":       "https://a:b@example.com/x",
	}
	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusFound)
			}, loopbackOnly)
			if _, err := f.Get(context.Background(), "https://example.com/"); !errors.Is(err, ErrBlocked) {
				t.Fatalf("want ErrBlocked, got %v", err)
			}
		})
	}
	t.Run("loop", func(t *testing.T) {
		f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.com/again", http.StatusFound)
		}, loopbackOnly)
		if _, err := f.Get(context.Background(), "https://example.com/"); !errors.Is(err, ErrBlocked) {
			t.Fatalf("want ErrBlocked, got %v", err)
		}
	})
}

func TestBodyCap(t *testing.T) {
	f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("a", MaxBodyBytes+1)))
	}, loopbackOnly)
	if _, err := f.Get(context.Background(), "https://example.com/"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	g := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("a", MaxBodyBytes)))
	}, loopbackOnly)
	if res, err := g.Get(context.Background(), "https://example.com/"); err != nil || len(res.Body) != MaxBodyBytes {
		t.Fatalf("exactly at the cap: %d bytes, %v", len(res.Body), err)
	}
}

func TestSlowServerTimesOut(t *testing.T) {
	f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}, loopbackOnly)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := f.Get(ctx, "https://example.com/"); err == nil {
		t.Fatal("slow server did not time out")
	}
}

func TestIsPublic(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "0.1.2.3", "224.0.0.1", "192.0.2.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"::1", "::", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "64:ff9b::a00:1", "64:ff9b:1::a00:1", "2002:a00:1::",
		"::ffff:10.0.0.1",
	}
	for _, s := range blocked {
		if IsPublic(netip.MustParseAddr(s).Unmap()) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}

func TestStellarTOMLURLRejectsBadDomains(t *testing.T) {
	for _, d := range []string{"", "localhost", "exаmple.com", "a..b", "example.com/evil", "user@example.com"} {
		if _, err := StellarTOMLURL(d); !errors.Is(err, ErrBlocked) {
			t.Errorf("%q: want ErrBlocked, got %v", d, err)
		}
	}
}

func TestResultCarriesHeaders(t *testing.T) {
	f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Write([]byte("VERSION=\"2.0.0\"\n"))
	}, loopbackOnly)
	res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
	if err != nil {
		t.Fatal(err)
	}
	if res.Header.Get("Content-Type") != "text/plain" || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("headers = %v", res.Header)
	}
}

func TestRedirectAllowOption(t *testing.T) {
	sameSite := func(from, to *url.URL) error {
		if to.Hostname() != from.Hostname() && to.Hostname() != "www."+from.Hostname() {
			return errors.New("redirect off site")
		}
		return nil
	}
	cases := map[string]struct {
		target string
		block  bool
	}{
		"same host":     {"https://example.com/moved", false},
		"www subdomain": {"https://www.example.com/moved", false},
		"other host":    {"https://example.org/.well-known/stellar.toml", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved" {
					w.Write([]byte("ok"))
					return
				}
				http.Redirect(w, r, c.target, http.StatusFound)
			}))
			t.Cleanup(srv.Close)
			tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
			f := New(WithRootCAs(tlsCfg), WithTestServer(srv.Listener.Addr().String(), loopbackOnly), WithRedirectAllow(sameSite))
			_, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
			if c.block && !errors.Is(err, ErrBlocked) {
				t.Fatalf("want ErrBlocked, got %v", err)
			}
			if !c.block && err != nil {
				t.Fatalf("want the redirect followed, got %v", err)
			}
		})
	}
}

// TestFetcherBlocksIPv6AndMappedRanges checks that IPv6 loopback, unique-local,
// link-local and IPv4-mapped IPv6 targets are refused by the address policy,
// by the dialer hook before any TCP connect, and by the URL policy for literals.
func TestFetcherBlocksIPv6AndMappedRanges(t *testing.T) {
	targets := []string{
		"::1", "fe80::1", "fd00::1", "fc00::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			addr := netip.MustParseAddr(target)
			if IsPublic(addr) || IsPublic(addr.Unmap()) {
				t.Fatalf("IsPublic(%s) = true, want blocked", target)
			}

			// The test pin makes the dialer target the blocked address while
			// the request URL keeps a host name, exercising the same Control
			// hook as production. When the address is bindable locally, count
			// TCP accepts to show no connection is ever established.
			dialTo := net.JoinHostPort(target, "443")
			var accepts atomic.Int64
			if ln, err := net.Listen("tcp", net.JoinHostPort(target, "0")); err == nil {
				if strings.HasPrefix(ln.Addr().String(), "["+target+"]:") {
					dialTo = ln.Addr().String()
					go func() {
						for {
							c, err := ln.Accept()
							if err != nil {
								return
							}
							accepts.Add(1)
							c.Close()
						}
					}()
					t.Cleanup(func() { ln.Close() })
				} else {
					ln.Close()
				}
			}

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write([]byte("secret"))
			}))
			t.Cleanup(srv.Close)
			tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
			f := New(WithRootCAs(tlsCfg), WithTestServer(dialTo, IsPublic))
			if _, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml"); !errors.Is(err, ErrBlocked) {
				t.Fatalf("dial %s: want ErrBlocked, got %v", dialTo, err)
			}
			if n := accepts.Load(); n != 0 {
				t.Fatalf("%s accepted %d TCP connections, want 0", dialTo, n)
			}

			// Literal URL forms are refused by checkURL before the transport
			// is invoked.
			u := "https://[" + target + "]/.well-known/stellar.toml"
			if _, err := New().Get(context.Background(), u); !errors.Is(err, ErrBlocked) {
				t.Fatalf("%s: want ErrBlocked, got %v", u, err)
			}
		})
	}
}

// TestFetcherRedirectSSRFAndCaps checks every redirect status is re-validated:
// private IP literals, loopback, plain http, file URLs and loops are refused,
// the redirect cap is enforced, and errors never carry response bodies.
func TestFetcherRedirectSSRFAndCaps(t *testing.T) {
	const sentinel = "LEAK-SENTINEL-stellar-toml-body"
	statuses := []int{
		http.StatusMovedPermanently, http.StatusFound,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	}

	var privateHits atomic.Int64
	privateSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		privateHits.Add(1)
		w.Write([]byte(sentinel))
	}))
	t.Cleanup(privateSrv.Close)

	targets := map[string]string{
		"private IPv4 literal": "https://10.0.0.1/.well-known/stellar.toml",
		"loopback IPv4":        "https://127.0.0.1/.well-known/stellar.toml",
		"loopback IPv6":        "https://[::1]/.well-known/stellar.toml",
		"metadata mapped":      "https://[::ffff:169.254.169.254]/latest/meta-data/",
		"local test server":    "https://" + privateSrv.Listener.Addr().String() + "/private",
		"downgrade to http":    "http://example.com/.well-known/stellar.toml",
		"file scheme":          "file:///etc/passwd",
	}
	for _, code := range statuses {
		for name, target := range targets {
			t.Run(fmt.Sprintf("%d/%s", code, name), func(t *testing.T) {
				f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Location", target)
					w.WriteHeader(code)
					w.Write([]byte(sentinel))
				}, loopbackOnly)
				res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
				if !errors.Is(err, ErrBlocked) {
					t.Fatalf("want ErrBlocked, got %v", err)
				}
				if res.Body != nil || res.Status != 0 || res.FinalURL != "" {
					t.Fatalf("partial result returned: %+v", res)
				}
				if strings.Contains(err.Error(), sentinel) {
					t.Fatalf("error leaked response body: %v", err)
				}
			})
		}
	}
	if n := privateHits.Load(); n != 0 {
		t.Fatalf("redirect target server was contacted %d times, want 0", n)
	}

	for _, code := range statuses {
		t.Run(fmt.Sprintf("%d/allowed same-origin redirect", code), func(t *testing.T) {
			f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/final" {
					w.Write([]byte("ok"))
					return
				}
				http.Redirect(w, r, "https://example.com/final", code)
			}, loopbackOnly)
			res, err := f.Get(context.Background(), "https://example.com/start")
			if err != nil || res.Status != http.StatusOK || string(res.Body) != "ok" {
				t.Fatalf("got %+v, %v", res, err)
			}
		})
	}

	t.Run("redirect loop", func(t *testing.T) {
		var hits atomic.Int64
		f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, "https://example.com/.well-known/stellar.toml", http.StatusFound)
		}, loopbackOnly)
		_, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
		if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "too many redirects") {
			t.Fatalf("want ErrBlocked with too many redirects, got %v", err)
		}
		if got := hits.Load(); got != maxRedirects {
			t.Fatalf("loop made %d requests, want the cap %d", got, maxRedirects)
		}
	})

	t.Run("max redirect cap", func(t *testing.T) {
		var hits atomic.Int64
		f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			n := hits.Add(1)
			w.Header().Set("Location", fmt.Sprintf("https://example.com/hop/%d", n))
			w.WriteHeader(http.StatusFound)
			w.Write([]byte(sentinel))
		}, loopbackOnly)
		_, err := f.Get(context.Background(), "https://example.com/start")
		if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "too many redirects") {
			t.Fatalf("want ErrBlocked with too many redirects, got %v", err)
		}
		if got := hits.Load(); got != maxRedirects {
			t.Fatalf("chain made %d requests, want the cap %d", got, maxRedirects)
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatalf("error leaked response body: %v", err)
		}
	})
}

// TestFetcherSizeCapAndSlowlorisTimeout checks an oversized streaming body is
// cut off near MaxBodyBytes without buffering it, a slow-drip server hits the
// context deadline, and cancelling a fetch leaves no goroutines behind.
func TestFetcherSizeCapAndSlowlorisTimeout(t *testing.T) {
	t.Run("size cap aborts without buffering", func(t *testing.T) {
		const fullBody = 64 << 20
		chunk := bytes.Repeat([]byte("a"), 32<<10)
		var written atomic.Int64
		handlerDone := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			fl := w.(http.Flusher)
			for written.Load() < fullBody {
				select {
				case <-r.Context().Done():
					return
				default:
				}
				n, err := w.Write(chunk)
				written.Add(int64(n))
				fl.Flush()
				if err != nil {
					return
				}
			}
		}))
		t.Cleanup(srv.Close)
		tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
		f := New(WithRootCAs(tlsCfg), WithTestServer(srv.Listener.Addr().String(), loopbackOnly))
		res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("want ErrTooLarge, got %v", err)
		}
		if len(res.Body) != 0 {
			t.Fatalf("partial body returned: %d bytes", len(res.Body))
		}
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("server handler kept sending after the client aborted")
		}
		if got := written.Load(); got >= 16<<20 {
			t.Fatalf("server wrote %d bytes before abort, want a cutoff close to %d", got, MaxBodyBytes)
		}
	})

	t.Run("slow drip hits context timeout", func(t *testing.T) {
		stop := make(chan struct{})
		handlerDone := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			defer close(handlerDone)
			fl := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			fl.Flush()
			// The handler keeps dribbling until the write fails (the client
			// closed the connection on timeout) or the subtest cleans up, so
			// it can never terminate the response cleanly as the deadline
			// fires.
			ticker := time.NewTicker(40 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					if _, err := w.Write([]byte(".")); err != nil {
						return
					}
					fl.Flush()
				}
			}
		}))
		t.Cleanup(func() {
			close(stop)
			srv.Close()
		})
		tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
		f := New(WithRootCAs(tlsCfg), WithTestServer(srv.Listener.Addr().String(), loopbackOnly))
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		res, err := f.Get(ctx, "https://example.com/.well-known/stellar.toml")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("slow-drip server returned %+v, want a timeout", res)
		}
		var ne net.Error
		if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("want a timeout error, got %v", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("timeout took %v, want about 250ms", elapsed)
		}
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("server handler did not stop after the timeout")
		}
	})

	t.Run("no goroutine leak after cancellation", func(t *testing.T) {
		baseline := runtime.NumGoroutine()
		handlerDone := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
		f := New(WithRootCAs(tlsCfg), WithTestServer(srv.Listener.Addr().String(), loopbackOnly))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()
		if _, err := f.Get(ctx, "https://example.com/.well-known/stellar.toml"); !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("server handler still running after cancellation")
		}
		srv.Close()
		f.client.CloseIdleConnections()
		deadline := time.Now().Add(3 * time.Second)
		for {
			runtime.GC()
			if n := runtime.NumGoroutine(); n <= baseline {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("goroutines: baseline %d, after cancellation %d", baseline, runtime.NumGoroutine())
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestCanceledFetchNeverReportsSuccess pins the transport race where a
// canceled context surfaces as a clean EOF mid-body: Get must return the
// cancellation, not a successful empty result.
func TestCanceledFetchNeverReportsSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := New()
	f.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	res, err := f.Get(ctx, "https://example.com/.well-known/stellar.toml")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v (result %+v)", err, res)
	}
}

func TestFetcherEncodingAndStatusCodes(t *testing.T) {
	const sampleTOML = "VERSION=\"2.0.0\"\n"

	gzipBytes := func(t *testing.T, raw []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	t.Run("Content-Type variants and missing Content-Type", func(t *testing.T) {
		cases := []struct {
			name   string
			ct     string
			omitCT bool
		}{
			{name: "text/plain", ct: "text/plain; charset=utf-8"},
			{name: "application/toml", ct: "application/toml"},
			{name: "missing Content-Type", omitCT: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
					if tc.omitCT {
						w.Header()["Content-Type"] = nil
					} else {
						w.Header().Set("Content-Type", tc.ct)
					}
					w.Write([]byte(sampleTOML))
				}, loopbackOnly)
				res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				if res.Status != http.StatusOK || res.StatusClass() != StatusOK {
					t.Fatalf("status=%d class=%q", res.Status, res.StatusClass())
				}
				if string(res.Body) != sampleTOML {
					t.Fatalf("body = %q, want %q", string(res.Body), sampleTOML)
				}
				wantCT := tc.ct
				if tc.omitCT {
					wantCT = ""
				}
				if gotCT := res.Header.Get("Content-Type"); gotCT != wantCT {
					t.Fatalf("Content-Type = %q, want %q", gotCT, wantCT)
				}
			})
		}
	})

	t.Run("valid gzip response decompresses under cap", func(t *testing.T) {
		gzPayload := gzipBytes(t, []byte(sampleTOML))
		f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/toml")
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(gzPayload)
		}, loopbackOnly)
		res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
		if err != nil {
			t.Fatalf("Get gzip: %v", err)
		}
		if string(res.Body) != sampleTOML {
			t.Fatalf("body = %q, want %q", string(res.Body), sampleTOML)
		}
	})

	t.Run("gzip bomb bounded by decompressed byte cap", func(t *testing.T) {
		// 4 MiB of zeros compresses well below MaxBodyBytes on the wire,
		// so only a decompressed byte cap stops it with ErrTooLarge.
		bomb := gzipBytes(t, make([]byte, 4<<20))
		if len(bomb) >= MaxBodyBytes {
			t.Fatalf("test setup: compressed bomb is %d bytes, expected < %d", len(bomb), MaxBodyBytes)
		}
		f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(bomb)
		}, loopbackOnly)
		res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("gzip bomb err = %v, want ErrTooLarge", err)
		}
		if len(res.Body) != 0 {
			t.Fatalf("gzip bomb returned %d partial bytes", len(res.Body))
		}
	})

	t.Run("corrupt gzip fails loud", func(t *testing.T) {
		f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write([]byte("not-a-gzip-stream"))
		}, loopbackOnly)
		res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
		if err == nil || len(res.Body) != 0 {
			t.Fatalf("corrupt gzip = (%+v, %v), want error and empty body", res, err)
		}
	})

	t.Run("status codes map to retryable vs terminal", func(t *testing.T) {
		cases := []struct {
			code int
			want StatusClass
		}{
			{http.StatusOK, StatusOK},
			{http.StatusNotFound, StatusTerminal},
			{http.StatusForbidden, StatusTerminal},
			{http.StatusTooManyRequests, StatusRetryable},
			{http.StatusInternalServerError, StatusRetryable},
			{http.StatusServiceUnavailable, StatusRetryable},
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("status_%d", tc.code), func(t *testing.T) {
				f := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.code)
				}, loopbackOnly)
				res, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml")
				if err != nil {
					t.Fatalf("Get(%d): %v", tc.code, err)
				}
				if res.Status != tc.code {
					t.Fatalf("Status = %d, want %d", res.Status, tc.code)
				}
				if got := res.StatusClass(); got != tc.want {
					t.Fatalf("StatusClass(%d) = %q, want %q", tc.code, got, tc.want)
				}
			})
		}
	})

	t.Run("custom User-Agent sent without leaking secrets", func(t *testing.T) {
		var gotHeaders http.Header
		f := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotHeaders = r.Header.Clone()
			w.Write([]byte(sampleTOML))
		}, loopbackOnly)
		if _, err := f.Get(context.Background(), "https://example.com/.well-known/stellar.toml"); err != nil {
			t.Fatalf("Get: %v", err)
		}
		ua := gotHeaders.Get("User-Agent")
		if ua != userAgent {
			t.Fatalf("User-Agent = %q, want %q", ua, userAgent)
		}
		if strings.Contains(strings.ToLower(ua), "go-http-client") {
			t.Fatalf("User-Agent fell back to default Go client: %q", ua)
		}
		for _, forbidden := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"} {
			if got := gotHeaders.Get(forbidden); got != "" {
				t.Fatalf("unexpected sensitive header %s=%q", forbidden, got)
			}
		}
		for k, vals := range gotHeaders {
			joined := strings.ToLower(strings.Join(vals, " "))
			for _, secretMarker := range []string{"bearer ", "token", "secret", "password", "apikey"} {
				if strings.Contains(joined, secretMarker) {
					t.Fatalf("header %s leaked secret marker %q: %q", k, secretMarker, joined)
				}
			}
		}
	})
}
