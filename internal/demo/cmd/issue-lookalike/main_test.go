package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/source/rpc"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func fakeRPC(t *testing.T, body string) (*client, *atomic.Int32) {
	t.Helper()
	var friendbot atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			friendbot.Add(1)
			return
		}
		var req struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Method != "getNetwork" {
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not stubbed"}}`)) //nolint:errcheck // test server
			return
		}
		w.Write([]byte(body)) //nolint:errcheck // test server
	}))
	t.Cleanup(srv.Close)
	return &client{rpcURL: srv.URL, friendbot: srv.URL, http: srv.Client()}, &friendbot
}

func TestRunRefusesNonTestnet(t *testing.T) {
	c, friendbot := fakeRPC(t, `{"jsonrpc":"2.0","id":1,"result":{"passphrase":"`+network.PublicNetworkPassphrase+`"}}`)
	_, err := run(context.Background(), c, "USDC", "example.com", defaultReferenceIssuer)
	if err == nil || !strings.Contains(err.Error(), "testnet only") {
		t.Fatalf("want a testnet-only refusal, got %v", err)
	}
	if friendbot.Load() != 0 {
		t.Fatal("funded accounts before checking the network")
	}
}

func TestCallRejectsHostileResponses(t *testing.T) {
	for name, body := range map[string]string{
		"rpc error":       `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"<script>"}}`,
		"no result":       `{"jsonrpc":"2.0","id":1}`,
		"malformed":       `{"result":`,
		"wrong type":      `{"result":{"passphrase":7}}`,
		"too large":       `{"result":{"passphrase":"` + strings.Repeat("a", maxResponseBytes) + `"}}`,
		"not json at all": "\x00\xff",
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := fakeRPC(t, body)
			if _, err := c.passphrase(context.Background()); err == nil {
				t.Fatal("accepted a hostile response")
			}
		})
	}
}

func TestRunAcceptsTestnet(t *testing.T) {
	c, friendbot := fakeRPC(t, `{"jsonrpc":"2.0","id":1,"result":{"passphrase":"`+network.TestNetworkPassphrase+`"}}`)
	_, err := run(context.Background(), c, "USDC", "example.com", defaultReferenceIssuer)
	// The stubbed RPC only answers getNetwork, so run proceeds past the
	// network check, funds the accounts and fails at the next RPC call.
	if err == nil || strings.Contains(err.Error(), "testnet only") {
		t.Fatalf("testnet passphrase should be accepted, got: %v", err)
	}
	if friendbot.Load() == 0 {
		t.Fatal("refused testnet before funding accounts")
	}
}

func TestChangeTrustRejectsBadAssets(t *testing.T) {
	for _, code := range []string{"", "THIRTEENCHARS", "US DC"} {
		if _, err := changeTrust(code, defaultReferenceIssuer); err == nil {
			t.Errorf("accepted asset code %q", code)
		}
	}
	if _, err := changeTrust("USDC", "not-an-account"); err == nil {
		t.Error("accepted a bad issuer")
	}
	op, err := changeTrust("USDC", defaultReferenceIssuer)
	if err != nil || op.Type != xdr.OperationTypeChangeTrust || op.ChangeTrustOp.Limit != xdr.Int64(maxTrustlineLimit) {
		t.Fatalf("changeTrust: %+v %v", op, err)
	}
}

// The tool funds accounts and submits transactions, so it must never act on any
// network but testnet. Every other passphrase is refused before a single account
// is funded, not just the public network's: a near miss of the testnet value is
// still not testnet.
func TestRunRefusesEveryNonTestnetPassphrase(t *testing.T) {
	for name, pass := range map[string]string{
		"public network":     network.PublicNetworkPassphrase,
		"future network":     network.FutureNetworkPassphrase,
		"empty":              "",
		"testnet padded":     " " + network.TestNetworkPassphrase,
		"testnet lowercased": strings.ToLower(network.TestNetworkPassphrase),
		"standalone":         "Standalone Network ; February 2017",
	} {
		t.Run(name, func(t *testing.T) {
			c, friendbot := fakeRPC(t, `{"jsonrpc":"2.0","id":1,"result":{"passphrase":`+strconv.Quote(pass)+`}}`)
			out, err := run(context.Background(), c, "USDC", "example.com", defaultReferenceIssuer)
			if out != nil || err == nil || !strings.Contains(err.Error(), "testnet only") {
				t.Fatalf("want a testnet-only refusal, got output %v and error %v", out != nil, err)
			}
			if friendbot.Load() != 0 {
				t.Fatal("funded accounts before checking the network")
			}
		})
	}
}

// The testnet passphrase passes the gate: the run goes on to fund accounts. The
// mock RPC cannot play the rest of the transaction flow, so the run then fails
// for a different reason, which is the point: the failure is not the refusal.
func TestRunAcceptsTestnetPassphrase(t *testing.T) {
	c, friendbot := fakeRPC(t, `{"jsonrpc":"2.0","id":1,"result":{"passphrase":`+strconv.Quote(network.TestNetworkPassphrase)+`}}`)
	// Past the gate the tool polls the RPC for a transaction the mock never
	// confirms, so give it a short deadline instead of the whole run.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := run(ctx, c, "USDC", "example.com", defaultReferenceIssuer)
	if err != nil && strings.Contains(err.Error(), "testnet only") {
		t.Fatalf("the testnet passphrase was refused: %v", err)
	}
	if friendbot.Load() == 0 {
		t.Fatal("the run never got past the network check")
	}
}

// The defaults point at testnet, so running the tool with no flags cannot reach
// the public network.
func TestDefaultEndpointsAreTestnet(t *testing.T) {
	for name, u := range map[string]string{"rpc": rpc.DefaultTestnetURL, "friendbot": defaultFriendbot} {
		if !strings.HasPrefix(u, "https://") || strings.Contains(u, "mainnet") {
			t.Errorf("default %s endpoint %q is not a testnet HTTPS endpoint", name, u)
		}
	}
	if !strings.Contains(rpc.DefaultTestnetURL, "testnet") || !strings.Contains(defaultFriendbot, "friendbot") {
		t.Errorf("defaults %q and %q do not look like testnet endpoints", rpc.DefaultTestnetURL, defaultFriendbot)
	}
}

// TestHelperMain re-runs the tool's main in a child process so a test can see
// its exit status and output.
func TestHelperMain(t *testing.T) {
	if os.Getenv("LOOKALIKE_HELPER") != "1" {
		return
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{"issue-lookalike"}, os.Args[i+1:]...)
			break
		}
	}
	main()
	os.Exit(0)
}

func runMain(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestHelperMain$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "LOOKALIKE_HELPER=1")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	default:
		t.Fatal(err)
		return "", -1
	}
}

// Pointed at an endpoint that reports the public network, the tool exits
// non-zero having funded nothing. A `--network public` flag does not exist, so
// that spelling is a usage error and exits non-zero at once rather than being
// ignored.
func TestMainExitsNonZeroForPublicNetwork(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodGet {
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"passphrase":` + strconv.Quote(network.PublicNetworkPassphrase) + `}}`)) //nolint:errcheck // test server
	}))
	t.Cleanup(srv.Close)

	out, code := runMain(t, "-rpc-url", srv.URL, "-friendbot-url", srv.URL)
	if code == 0 || !strings.Contains(out, "testnet only") {
		t.Errorf("public-network endpoint: exit %d, output %q; want non-zero and a testnet-only refusal", code, out)
	}
	if hits.Load() != 1 {
		t.Errorf("the tool made %d requests, want only the one passphrase check", hits.Load())
	}

	hits.Store(0)
	if out, code := runMain(t, "--network", "public", "-rpc-url", srv.URL); code == 0 {
		t.Errorf("--network public exited 0, output %q", out)
	}
	if hits.Load() != 0 {
		t.Errorf("--network public still contacted the endpoint %d times", hits.Load())
	}
}
