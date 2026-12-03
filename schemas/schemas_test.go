package schemas

import (
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const draft202012 = "https://json-schema.org/draft/2020-12/schema"

// Internal verdict vocabulary must never appear in a public contract.
var internalTerms = []string{`"benign"`, `"suspicious"`, `"malicious"`, `"safe"`}

func TestSchemasWellFormed(t *testing.T) {
	files, err := fs.Glob(FS, "jsonschema/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas found: %v", err)
	}
	for _, f := range files {
		raw, err := FS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("%s: invalid JSON: %v", f, err)
			continue
		}
		if doc["$schema"] != draft202012 {
			t.Errorf("%s: $schema must be %s", f, draft202012)
		}
		want := "urn:sorosentinel:schema:v1:" + strings.TrimSuffix(path.Base(f), ".json")
		if doc["$id"] != want {
			t.Errorf("%s: $id = %v, want %s", f, doc["$id"], want)
		}
		for _, term := range internalTerms {
			if strings.Contains(string(raw), term) {
				t.Errorf("%s: contains internal/forbidden term %s", f, term)
			}
		}
	}
}

// delta_max may be null (no upper bound); delta_min never may (ADR 0002 follow-up).
func TestSchemasEffectBounds(t *testing.T) {
	raw, err := FS.ReadFile("jsonschema/AnalysisResult.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Properties struct {
			Effects struct {
				Items struct {
					Required   []string                   `json:"required"`
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"items"`
			} `json:"effects"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	props := doc.Properties.Effects.Items.Properties
	if !strings.Contains(string(props["delta_max"]), `"type": "null"`) {
		t.Error("delta_max must allow null")
	}
	if strings.Contains(string(props["delta_min"]), "null") {
		t.Error("delta_min must not allow null")
	}
	required := strings.Join(doc.Properties.Effects.Items.Required, ",")
	if !strings.Contains(required, "delta_max") {
		t.Error("delta_max must stay required (null, not absent, means unbounded)")
	}
}

func TestSchemasOpenAPIWellFormed(t *testing.T) {
	raw, err := FS.ReadFile("openapi/intel.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI string         `yaml:"openapi"`
		Paths   map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid YAML: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Errorf("openapi = %q, want 3.1.x", doc.OpenAPI)
	}
	if len(doc.Paths) == 0 {
		t.Error("no paths defined")
	}
}

// The Guard client rejects an index it cannot parse in full, so Allowances.json
// must describe exactly what api.AllowancesResponse emits: nullable coverage
// ledgers and a canonical i128 amount (up to 39 digits, no sign, no leading 0).
func TestAllowancesContract(t *testing.T) {
	raw, err := FS.ReadFile("jsonschema/Allowances.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Type    any    `json:"type"`
			Pattern string `json:"pattern"`
			Items   struct {
				Required   []string `json:"required"`
				Properties map[string]struct {
					Type    any    `json:"type"`
					Pattern string `json:"pattern"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	required := strings.Join(doc.Required, ",")
	for _, field := range []string{"schema", "network", "account", "latest_ledger", "covered_from_ledger", "covered_to_ledger", "allowances"} {
		if !strings.Contains(required, field) {
			t.Errorf("required is missing %q: %s", field, required)
		}
	}
	for _, field := range []string{"latest_ledger", "covered_from_ledger", "covered_to_ledger"} {
		types, ok := doc.Properties[field].Type.([]any)
		if !ok || !slices.Contains(types, "null") {
			t.Errorf("%s must be nullable; got %v", field, doc.Properties[field].Type)
		}
	}
	item := doc.Properties["allowances"].Items
	itemRequired := strings.Join(item.Required, ",")
	for _, field := range []string{"token", "spender", "amount", "expiration_ledger", "expired", "last_event_ledger"} {
		if !strings.Contains(itemRequired, field) {
			t.Errorf("allowance item is missing required %q: %s", field, itemRequired)
		}
	}
	pattern, err := regexp.Compile(item.Properties["amount"].Pattern)
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"0", "42", "18446744073709551616", "170141183460469231731687303715884105727"} {
		if !pattern.MatchString(ok) {
			t.Errorf("amount pattern rejects %q", ok)
		}
	}
	for _, bad := range []string{"-1", "01", "1.5", "", "1701411834604692317316873037158841057280"} {
		if pattern.MatchString(bad) {
			t.Errorf("amount pattern accepts %q", bad)
		}
	}
}

func TestSchemasVectorsWellFormed(t *testing.T) {
	files, _ := fs.Glob(FS, "vectors/*.json")
	if len(files) == 0 {
		t.Fatal("no vector files found")
	}
	for _, f := range files {
		raw, _ := FS.ReadFile(f)
		if !json.Valid(raw) {
			t.Errorf("%s: invalid JSON", f)
		}
	}
}
