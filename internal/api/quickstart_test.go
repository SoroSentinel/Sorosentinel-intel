package api

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
)

const quickstartPage = "../../docs/site/api-quickstart.md"

// quickstartExample is one `curl` request on the quickstart page and the JSON
// response printed right after it.
type quickstartExample struct {
	method, target, body, response string
}

var (
	fencedBlock = regexp.MustCompile("(?s)```(bash|json)\n(.*?)```")
	curlTarget  = regexp.MustCompile(`"\$INTEL_API(/[^"]+)"`)
	curlMethod  = regexp.MustCompile(`-X ([A-Z]+)`)
	curlBody    = regexp.MustCompile(`(?s)-d '([^']*)'`)
)

func quickstartExamples(t *testing.T, page string) []quickstartExample {
	t.Helper()
	var out []quickstartExample
	var pending *quickstartExample
	for _, m := range fencedBlock.FindAllStringSubmatch(page, -1) {
		lang, code := m[1], m[2]
		switch {
		case lang == "bash" && strings.Contains(code, "curl "):
			if pending != nil {
				t.Fatalf("curl example without a JSON response after it: %s", pending.target)
			}
			target := curlTarget.FindStringSubmatch(code)
			if target == nil {
				t.Fatalf("curl example does not request \"$INTEL_API/...\": %s", code)
			}
			ex := quickstartExample{method: "GET", target: target[1]}
			if method := curlMethod.FindStringSubmatch(code); method != nil {
				ex.method = method[1]
			}
			if body := curlBody.FindStringSubmatch(code); body != nil {
				ex.body = body[1]
			}
			pending = &ex
		case lang == "json" && pending != nil:
			pending.response = code
			out = append(out, *pending)
			pending = nil
		}
	}
	if pending != nil {
		t.Fatalf("curl example without a JSON response after it: %s", pending.target)
	}
	return out
}

// quickstartStore is the data behind every example on the page: the asset
// with a caution verdict from the shared fixtures, and one covered allowance page.
func quickstartStore(t *testing.T) *fakeStore {
	return &fakeStore{
		results: map[string]store.LookupResult{"testnet|asset|" + lookAsset: lookalikeResult(t)},
		allowance: map[string]store.AllowancePage{"testnet|" + gKey(9): {
			LatestLedger: 812400, HasLatest: true, CoveredFrom: 800000, CoveredTo: 812400, HasCoverage: true,
			Entries: []store.AllowanceEntry{{Token: cKey(5), Spender: gKey(3), Amount: "250000000", ExpirationLedger: 900000, LastEventLedger: 811000}},
		}},
	}
}

// TestSiteQuickstartExamplesMatchAPI replays every curl request on
// docs/site/api-quickstart.md against the real handler and requires the
// response printed under it to be exactly what the API returns (only the
// per-request request_id is allowed to differ).
func TestSiteQuickstartExamplesMatchAPI(t *testing.T) {
	raw, err := os.ReadFile(quickstartPage)
	if err != nil {
		t.Fatal(err)
	}
	examples := quickstartExamples(t, string(raw))
	h := newServer(t, quickstartStore(t), "", nil)
	covered := map[string]bool{}
	for _, ex := range examples {
		t.Run(ex.method+" "+ex.target, func(t *testing.T) {
			contentType := ""
			if ex.body != "" {
				contentType = "application/json"
			}
			rec := do(t, h, ex.method, ex.target, contentType, []byte(ex.body))
			var got, want any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("API response is not JSON: %v", err)
			}
			if err := json.Unmarshal([]byte(ex.response), &want); err != nil {
				t.Fatalf("documented response is not JSON: %v\n%s", err, ex.response)
			}
			if e, ok := got.(map[string]any)["error"].(map[string]any); ok {
				if id, _ := e["request_id"].(string); id != rec.Header().Get(requestIDHeader) {
					t.Errorf("request_id %q does not match X-Request-Id", id)
				}
				documented, _ := want.(map[string]any)["error"].(map[string]any)
				if documented == nil {
					t.Fatalf("API returned an error the page does not show: %s", rec.Body)
				}
				if id, _ := documented["request_id"].(string); !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) {
					t.Errorf("documented request_id %q is not 16 lowercase hex characters", id)
				}
				e["request_id"] = documented["request_id"]
			}
			if !reflect.DeepEqual(got, want) {
				pretty, _ := json.MarshalIndent(got, "", "  ")
				t.Errorf("documented response differs from the API (status %d); the API returns:\n%s", rec.Code, pretty)
			}
		})
		route := ex.method + " " + strings.SplitN(strings.TrimPrefix(ex.target, "/v1/"), "/", 2)[0]
		covered[route] = true
	}
	for _, route := range []string{"GET entities", "POST entities:batchGet", "GET allowances"} {
		if !covered[route] {
			t.Errorf("quickstart has no example for %s (covered: %v)", route, covered)
		}
	}
	text := string(raw)
	for _, must := range []string{`"signal_level": "no_signals"`, "is not an assurance", "attribution", `"error": {`} {
		if !strings.Contains(text, must) {
			t.Errorf("quickstart lacks %q", must)
		}
	}
}
