package scanevidence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/scanevidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

const sampleValidJSON = `{
  "wasm_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "ruleset_version": "2026.10.1",
  "indicators": [
    {
      "code": "S-UPGRADEABLE",
      "informational": true
    },
    {
      "code": "S-SEP41-DEVIATION",
      "informational": true,
      "facts": {
        "missing": "transfer"
      }
    }
  ],
  "not_checked": [
    "NC-AUTH-CHECKS",
    "NC-RUNTIME-BEHAVIOR"
  ],
  "claimed_meta": {
    "spec_present": true,
    "sdk_version": "21.0.0",
    "protocol_version": 21
  }
}`

func TestParse_Valid(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if rep.WasmSHA256 != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("wrong sha: %s", rep.WasmSHA256)
	}
	if len(rep.Indicators) != 2 {
		t.Errorf("expected 2 indicators, got %d", len(rep.Indicators))
	}
}

func TestParse_RejectsUnknownFields(t *testing.T) {
	badJSON := `{
		"wasm_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ruleset_version": "2026.10.1",
		"indicators": [],
		"not_checked": ["NC-AUTH"],
		"claimed_meta": {"spec_present": true},
		"unrecognized_field": 123
	}`
	if _, err := scanevidence.Parse([]byte(badJSON)); err == nil {
		t.Fatal("expected error for unknown fields")
	}
}

func TestParse_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		json string
	}{
		{"empty", ""},
		{"invalid sha256", strings.Replace(sampleValidJSON, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "bad-hash", 1)},
		{"invalid ruleset", strings.Replace(sampleValidJSON, "2026.10.1", "bad-version", 1)},
		{"empty not_checked", strings.Replace(sampleValidJSON, `"NC-AUTH-CHECKS",
    "NC-RUNTIME-BEHAVIOR"`, "", 1)},
		{"invalid indicator code syntax", strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "lowercase-code", 1)},
		{"unknown indicator code", strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "S-UNKNOWN-FEATURE", 1)},
		{"informational flag mismatch", strings.Replace(sampleValidJSON, `"code": "S-UPGRADEABLE",
      "informational": true`, `"code": "S-UPGRADEABLE",
      "informational": false`, 1)},
		{"trailing data after json", sampleValidJSON + " trailing-garbage"},
		{"trailing json after json", sampleValidJSON + " {}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := scanevidence.Parse([]byte(tt.json)); err == nil {
				t.Errorf("case %q: expected validation error", tt.name)
			}
		})
	}
}

// TestScanEvidenceRejectsMalformedReports covers issue #152: malformed JSON and
// schema-invalid ScanReport payloads are rejected with ErrInvalidReport, and a
// rejected report stores no partial evidence rows.
func TestScanEvidenceRejectsMalformedReports(t *testing.T) {
	const goodHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	withoutField := func(field, line string) string {
		out := strings.Replace(sampleValidJSON, line, "", 1)
		if out == sampleValidJSON {
			t.Fatalf("helper: line for %s not found in sampleValidJSON", field)
		}
		return out
	}

	cases := []struct {
		name    string
		payload string
		wantMsg string
	}{
		{"empty payload", "", "empty payload"},
		{"malformed JSON", `{"wasm_sha256":`, "JSON decode failed"},
		{"not a JSON object", `[]`, "JSON decode failed"},
		{
			"missing wasm_sha256",
			withoutField("wasm_sha256", `"wasm_sha256": "`+goodHash+`",`+"\n"),
			`missing required field "wasm_sha256"`,
		},
		{
			"non-64-hex wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, "not-a-64-hex-hash", 1),
			"invalid wasm_sha256",
		},
		{
			"short wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, goodHash[:63], 1),
			"invalid wasm_sha256",
		},
		{
			"upper-case wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, strings.ToUpper(goodHash), 1),
			"invalid wasm_sha256",
		},
		{
			"missing ruleset_version",
			withoutField("ruleset_version", `"ruleset_version": "2026.10.1",`+"\n"),
			`missing required field "ruleset_version"`,
		},
		{
			"invalid ruleset_version",
			strings.Replace(sampleValidJSON, "2026.10.1", "v2", 1),
			"invalid ruleset_version",
		},
		{
			"empty not_checked",
			strings.Replace(sampleValidJSON, `"not_checked": [`+"\n"+`    "NC-AUTH-CHECKS",`+"\n"+`    "NC-RUNTIME-BEHAVIOR"`+"\n"+`  ]`, `"not_checked": []`, 1),
			"not_checked must have at least one entry",
		},
		{
			"invalid not_checked code",
			strings.Replace(sampleValidJSON, "NC-AUTH-CHECKS", "auth-checks", 1),
			"invalid not_checked code",
		},
		{
			"missing indicators",
			strings.Replace(sampleValidJSON, `  "indicators": [
    {
      "code": "S-UPGRADEABLE",
      "informational": true
    },
    {
      "code": "S-SEP41-DEVIATION",
      "informational": true,
      "facts": {
        "missing": "transfer"
      }
    }
  ],
`, "", 1),
			`missing required field "indicators"`,
		},
		{
			"missing claimed_meta",
			strings.Replace(sampleValidJSON, `,
  "claimed_meta": {
    "spec_present": true,
    "sdk_version": "21.0.0",
    "protocol_version": 21
  }`, "", 1),
			`missing required field "claimed_meta"`,
		},
		{
			"unknown schema version field",
			strings.Replace(sampleValidJSON, `"wasm_sha256":`, `"schema_version": "v2",`+"\n"+`  "wasm_sha256":`, 1),
			"JSON decode failed",
		},
		{
			"unknown indicator code",
			strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "S-UNKNOWN", 1),
			"unknown code",
		},
		{"trailing data", sampleValidJSON + " junk", "trailing data"},
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := scanevidence.Parse([]byte(tc.payload))
			if !errors.Is(err, scanevidence.ErrInvalidReport) {
				t.Fatalf("Parse error = %v; want ErrInvalidReport", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("Parse error = %q; want it to contain %q", err.Error(), tc.wantMsg)
			}

			fs := newFakeStore()
			_, err = scanevidence.Ingest(context.Background(), fs, []byte(tc.payload), goodHash,
				entity.Public, asOf, 12345, verdict.V1)
			if !errors.Is(err, scanevidence.ErrInvalidReport) {
				t.Fatalf("Ingest error = %v; want ErrInvalidReport", err)
			}
			if len(fs.evidences) != 0 || len(fs.entities) != 0 || len(fs.sources) != 0 {
				t.Fatalf("invalid report wrote partial state: evidence=%d entities=%d sources=%d",
					len(fs.evidences), len(fs.entities), len(fs.sources))
			}
		})
	}
}

func TestTransform_InformationalCeiling(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatal(err)
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	ev, err := scanevidence.Transform(rep, entity.Testnet, asOf)
	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	// All indicators are informational, so level stays Unknown
	if ev.MaxLevel != signal.Unknown {
		t.Errorf("expected level %s, got %s", signal.Unknown, ev.MaxLevel)
	}
	if ev.Entity != "testnet|wasm_hash|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("wrong entity: %s", ev.Entity)
	}
}

func TestTransform_NonInformationalRaisesToSuspicious(t *testing.T) {
	withBadHash := strings.Replace(
		sampleValidJSON,
		`"code": "S-UPGRADEABLE",
      "informational": true`,
		`"code": "S-KNOWN-BAD-HASH",
      "informational": false`,
		1,
	)

	rep, err := scanevidence.Parse([]byte(withBadHash))
	if err != nil {
		t.Fatal(err)
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	ev, err := scanevidence.Transform(rep, entity.Public, asOf)
	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	// Automated indicator can support up to suspicious
	if ev.MaxLevel != signal.Suspicious {
		t.Errorf("expected level %s, got %s", signal.Suspicious, ev.MaxLevel)
	}
}

type fakeStore struct {
	sources   map[string]int16
	entities  map[string]int64
	evidences []evidence.New
	nextID    int64
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		sources:  make(map[string]int16),
		entities: make(map[string]int64),
	}
}

func (f *fakeStore) EnsureSource(_ context.Context, name string, _ evidence.SourceKind) (int16, error) {
	if id, ok := f.sources[name]; ok {
		return id, nil
	}
	id := int16(len(f.sources) + 1)
	f.sources[name] = id
	return id, nil
}

func (f *fakeStore) UpsertEntity(_ context.Context, network entity.Network, typ entity.Type, key string, _ json.RawMessage) (int64, error) {
	k := string(network) + ":" + string(typ) + ":" + key
	if id, ok := f.entities[k]; ok {
		return id, nil
	}
	f.nextID++
	f.entities[k] = f.nextID
	return f.nextID, nil
}

func (f *fakeStore) AppendEvidence(_ context.Context, n evidence.New) (int64, error) {
	f.nextID++
	f.evidences = append(f.evidences, n)
	return f.nextID, nil
}

func (f *fakeStore) Recompute(_ context.Context, entityID int64, asOf time.Time, _ verdict.Ruleset) (verdict.Verdict, bool, error) {
	return verdict.Verdict{
		EntityID: entityID,
		Level:    signal.Unknown,
		RuleID:   verdict.RuleInformationalAll,
		AsOf:     asOf,
	}, true, nil
}

func TestVerifyWasm(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatal(err)
	}

	// Verify with expected SHA256 hex string
	if err := rep.VerifyWasmSHA256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Errorf("expected matching sha to succeed: %v", err)
	}
	if err := rep.VerifyWasmSHA256("1111111111111111111111111111111111111111111111111111111111111111"); err == nil {
		t.Error("expected mismatching sha to fail")
	}

	// Verify with raw bytes
	testBytes := []byte("contract bytecode")
	rep.WasmSHA256 = "5ba85d87d5091881c8ec3c0d77576a4038a43fc2174bb23b2bdbbb3c1055b34f"
	if err := rep.VerifyWasmBytes(testBytes); err != nil {
		t.Errorf("expected matching bytes sha to succeed: %v", err)
	}
	if err := rep.VerifyWasmBytes([]byte("different bytecode")); err == nil {
		t.Error("expected mismatching bytes to fail")
	}
}

func TestIngest_EndToEnd(t *testing.T) {
	fs := newFakeStore()
	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	const expectedWasm = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Mismatched expected wasm fails
	_, err := scanevidence.Ingest(
		context.Background(),
		fs,
		[]byte(sampleValidJSON),
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		entity.Public,
		asOf,
		12345,
		verdict.V1,
	)
	if err == nil {
		t.Fatal("expected error on mismatched wasm_sha256")
	}

	// A missing expected hash is refused, never treated as "skip the check".
	for _, missing := range []string{"", "not-a-hash"} {
		if _, err := scanevidence.Ingest(context.Background(), fs, []byte(sampleValidJSON), missing,
			entity.Public, asOf, 12345, verdict.V1); !errors.Is(err, scanevidence.ErrInvalidReport) {
			t.Fatalf("expected wasm_sha256 %q: got %v, want ErrInvalidReport", missing, err)
		}
	}
	if len(fs.evidences) != 0 {
		t.Fatalf("a refused report must store nothing, got %d evidence rows", len(fs.evidences))
	}
	if info, known := scanevidence.IsInformational("S-KNOWN-BAD-HASH"); info || !known {
		t.Fatal("S-KNOWN-BAD-HASH must be a known, level-raising indicator")
	}
	if _, known := scanevidence.IsInformational("S-MADE-UP"); known {
		t.Fatal("unknown codes must not be known")
	}

	res, err := scanevidence.Ingest(
		context.Background(),
		fs,
		[]byte(sampleValidJSON),
		expectedWasm,
		entity.Public,
		asOf,
		12345,
		verdict.V1,
	)
	if err != nil {
		t.Fatalf("Ingest failed: %v", err)
	}

	if res.WasmEntityID <= 0 {
		t.Errorf("invalid entity id: %d", res.WasmEntityID)
	}
	if res.EvidenceID <= 0 {
		t.Errorf("invalid evidence id: %d", res.EvidenceID)
	}
	if len(fs.evidences) != 1 {
		t.Fatalf("expected 1 evidence appended, got %d", len(fs.evidences))
	}

	ev := fs.evidences[0]
	if ev.Detector != evidence.DetectorContractScan {
		t.Errorf("wrong detector: %s", ev.Detector)
	}
	if ev.Class != evidence.ClassScan {
		t.Errorf("wrong class: %s", ev.Class)
	}
	if ev.LedgerSeq != 12345 {
		t.Errorf("wrong ledger seq: %d", ev.LedgerSeq)
	}
}

type storedEvidence struct {
	id  int64
	row evidence.New
}

// upgradeStore is an in-memory scanevidence.Store that mirrors store.Postgres
// semantics for entity attr merging, append-only evidence immutability, and
// verdict.Decide/Apply recomputation.
type upgradeStore struct {
	sources     map[string]int16
	sourceKinds map[int16]evidence.SourceKind
	entities    map[string]int64
	entityAttrs map[int64]map[string]any
	evidences   []storedEvidence
	verdicts    map[int64]verdict.Verdict
	events      []verdict.Event
	nextID      int64
}

func newUpgradeStore() *upgradeStore {
	return &upgradeStore{
		sources:     make(map[string]int16),
		sourceKinds: make(map[int16]evidence.SourceKind),
		entities:    make(map[string]int64),
		entityAttrs: make(map[int64]map[string]any),
		verdicts:    make(map[int64]verdict.Verdict),
	}
}

func (s *upgradeStore) EnsureSource(_ context.Context, name string, kind evidence.SourceKind) (int16, error) {
	if id, ok := s.sources[name]; ok {
		return id, nil
	}
	id := int16(len(s.sources) + 1)
	s.sources[name] = id
	s.sourceKinds[id] = kind
	return id, nil
}

func (s *upgradeStore) UpsertEntity(_ context.Context, network entity.Network, typ entity.Type, key string, attrs json.RawMessage) (int64, error) {
	norm, err := entity.NormalizeKey(typ, key)
	if err != nil {
		return 0, err
	}
	k := string(network) + "|" + string(typ) + "|" + norm
	id, ok := s.entities[k]
	if !ok {
		s.nextID++
		id = s.nextID
		s.entities[k] = id
		s.entityAttrs[id] = make(map[string]any)
	}
	if len(attrs) > 0 {
		var patch map[string]any
		if err := json.Unmarshal(attrs, &patch); err != nil {
			return 0, err
		}
		for pk, pv := range patch {
			s.entityAttrs[id][pk] = pv
		}
	}
	return id, nil
}

func (s *upgradeStore) AppendEvidence(_ context.Context, n evidence.New) (int64, error) {
	if err := n.Validate(); err != nil {
		return 0, err
	}
	s.nextID++
	// Copy payload so callers cannot mutate stored evidence bytes.
	n.Payload = slices.Clone(n.Payload)
	s.evidences = append(s.evidences, storedEvidence{id: s.nextID, row: n})
	return s.nextID, nil
}

func (s *upgradeStore) Recompute(_ context.Context, entityID int64, asOf time.Time, rs verdict.Ruleset) (verdict.Verdict, bool, error) {
	var rows []evidence.Evidence
	for _, se := range s.evidences {
		if se.row.EntityID != entityID {
			continue
		}
		rows = append(rows, evidence.Evidence{
			ID:             se.id,
			EntityID:       se.row.EntityID,
			SourceKind:     s.sourceKinds[se.row.SourceID],
			Detector:       se.row.Detector,
			Class:          se.row.Class,
			Category:       se.row.Category,
			ObservedAt:     se.row.ObservedAt,
			ExpiresAt:      se.row.ExpiresAt,
			ConfirmedLevel: se.row.ConfirmedLevel,
			ConfirmedBy:    se.row.ConfirmedBy,
		})
	}
	d, err := verdict.Decide(rows, asOf, rs)
	if err != nil {
		return verdict.Verdict{}, false, err
	}
	var prev *verdict.Verdict
	if v, ok := s.verdicts[entityID]; ok {
		cp := v
		prev = &cp
	}
	next, ev, changed, err := verdict.Apply(prev, entityID, d, verdict.EngineActor)
	if err != nil {
		return verdict.Verdict{}, false, err
	}
	if changed {
		s.verdicts[entityID] = next
		s.events = append(s.events, ev)
	}
	return next, changed, nil
}

func (s *upgradeStore) contractEvidences(entityID int64) []storedEvidence {
	var out []storedEvidence
	for _, se := range s.evidences {
		if se.row.EntityID == entityID {
			out = append(out, se)
		}
	}
	return out
}

func TestContractUpgradeRecomputesVerdict(t *testing.T) {
	st := newUpgradeStore()
	contractAddr := strkey.MustEncode(strkey.VersionByteContract, bytes.Repeat([]byte{9}, 32))

	const (
		wasmV1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		wasmV2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	)
	reportV1 := sampleValidJSON
	reportV2 := strings.Replace(
		strings.Replace(
			sampleValidJSON,
			wasmV1,
			wasmV2,
			1,
		),
		`"code": "S-UPGRADEABLE",
      "informational": true`,
		`"code": "S-KNOWN-BAD-HASH",
      "informational": false`,
		1,
	)

	t1 := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(6 * time.Hour)

	// Hostile/invalid contract address is rejected loudly without storing anything.
	if _, err := scanevidence.IngestContract(
		context.Background(), st, "not-a-contract", []byte(reportV1), wasmV1,
		entity.Public, t1, 1000, verdict.V1,
	); !errors.Is(err, scanevidence.ErrInvalidReport) {
		t.Fatalf("bad contract address: got %v, want ErrInvalidReport", err)
	}
	if len(st.evidences) != 0 {
		t.Fatalf("rejected ingest stored %d evidence rows", len(st.evidences))
	}

	// 1. Initial scan of contract with wasmV1 at t1.
	res1, err := scanevidence.IngestContract(
		context.Background(), st, contractAddr, []byte(reportV1), wasmV1,
		entity.Public, t1, 1000, verdict.V1,
	)
	if err != nil {
		t.Fatalf("initial IngestContract failed: %v", err)
	}
	if !res1.ContractVerdictChanged {
		t.Fatal("initial contract verdict should be marked changed")
	}
	if res1.WasmSHA256 != wasmV1 {
		t.Fatalf("initial WasmSHA256 = %q, want %q", res1.WasmSHA256, wasmV1)
	}
	if got := st.entityAttrs[res1.ContractEntityID]["wasm_sha256"]; got != wasmV1 {
		t.Fatalf("contract attrs wasm_sha256 = %v, want %s", got, wasmV1)
	}
	if !res1.ContractVerdict.AsOf.Equal(t1) {
		t.Fatalf("initial verdict as_of = %v, want %v", res1.ContractVerdict.AsOf, t1)
	}

	// Capture snapshot of first evidence row to assert immutability after upgrade.
	evBefore := st.contractEvidences(res1.ContractEntityID)
	if len(evBefore) != 1 {
		t.Fatalf("expected 1 contract evidence row before upgrade, got %d", len(evBefore))
	}
	firstPayloadCopy := slices.Clone(evBefore[0].row.Payload)
	firstObservedAt := evBefore[0].row.ObservedAt
	firstLedgerSeq := evBefore[0].row.LedgerSeq

	// 2. Contract upgrades bytecode to wasmV2 at t2; submit new ScanReport.
	res2, err := scanevidence.IngestContract(
		context.Background(), st, contractAddr, []byte(reportV2), wasmV2,
		entity.Public, t2, 1250, verdict.V1,
	)
	if err != nil {
		t.Fatalf("upgraded IngestContract failed: %v", err)
	}

	// Same contract entity, distinct WASM hash entity, new evidence ID.
	if res2.ContractEntityID != res1.ContractEntityID {
		t.Fatalf("contract entity id changed on upgrade: %d != %d", res2.ContractEntityID, res1.ContractEntityID)
	}
	if res2.WasmEntityID == res1.WasmEntityID {
		t.Fatalf("expected distinct wasm entity id for upgraded hash, both %d", res2.WasmEntityID)
	}
	if res2.ContractEvidenceID == res1.ContractEvidenceID {
		t.Fatalf("expected new evidence id on upgrade, both %d", res2.ContractEvidenceID)
	}

	// Contract attrs now record the upgraded WASM hash and latest as_of.
	if got := st.entityAttrs[res2.ContractEntityID]["wasm_sha256"]; got != wasmV2 {
		t.Fatalf("upgraded contract attrs wasm_sha256 = %v, want %s", got, wasmV2)
	}
	if res2.WasmSHA256 != wasmV2 {
		t.Fatalf("upgraded result WasmSHA256 = %q, want %q", res2.WasmSHA256, wasmV2)
	}

	// Both evidence rows exist; previous evidence remains completely immutable.
	evAfter := st.contractEvidences(res1.ContractEntityID)
	if len(evAfter) != 2 {
		t.Fatalf("expected 2 contract evidence rows after upgrade, got %d", len(evAfter))
	}
	if evAfter[0].id != res1.ContractEvidenceID ||
		!bytes.Equal(evAfter[0].row.Payload, firstPayloadCopy) ||
		!evAfter[0].row.ObservedAt.Equal(firstObservedAt) ||
		evAfter[0].row.LedgerSeq != firstLedgerSeq {
		t.Fatalf("previous contract evidence was mutated across upgrade")
	}
	repAfter1, err := scanevidence.Parse(evAfter[0].row.Payload)
	if err != nil || repAfter1.WasmSHA256 != wasmV1 {
		t.Fatalf("first evidence payload wasm_sha256 = %q (err=%v), want %s", repAfter1.WasmSHA256, err, wasmV1)
	}
	repAfter2, err := scanevidence.Parse(evAfter[1].row.Payload)
	if err != nil || repAfter2.WasmSHA256 != wasmV2 {
		t.Fatalf("second evidence payload wasm_sha256 = %q (err=%v), want %s", repAfter2.WasmSHA256, err, wasmV2)
	}

	// Verdict recomputed using latest as_of and both evidence rows; verdict event appended.
	if !res2.ContractVerdictChanged {
		t.Fatal("contract verdict should recompute and change on WASM hash upgrade")
	}
	if !res2.ContractVerdict.AsOf.Equal(t2) {
		t.Fatalf("recomputed verdict as_of = %v, want %v", res2.ContractVerdict.AsOf, t2)
	}
	wantIDs := []int64{res1.ContractEvidenceID, res2.ContractEvidenceID}
	if !slices.Equal(res2.ContractVerdict.EvidenceIDs, wantIDs) {
		t.Fatalf("recomputed verdict evidence_ids = %v, want %v", res2.ContractVerdict.EvidenceIDs, wantIDs)
	}

	var contractEvents []verdict.Event
	for _, ev := range st.events {
		if ev.EntityID == res1.ContractEntityID {
			contractEvents = append(contractEvents, ev)
		}
	}
	if len(contractEvents) != 2 {
		t.Fatalf("expected 2 verdict events for contract (initial + upgrade), got %d", len(contractEvents))
	}
	if contractEvents[1].From == nil || !contractEvents[1].From.AsOf.Equal(t1) || !contractEvents[1].To.AsOf.Equal(t2) {
		t.Fatalf("upgrade verdict event did not transition from t1 to t2: %+v", contractEvents[1])
	}

	// Verify transformed evidence reflects upgraded report's non-informational indicator.
	tEv1, err := scanevidence.Transform(repAfter1, entity.Public, t1)
	if err != nil {
		t.Fatal(err)
	}
	tEv2, err := scanevidence.Transform(repAfter2, entity.Public, t2)
	if err != nil {
		t.Fatal(err)
	}
	if tEv1.MaxLevel != signal.Unknown || tEv2.MaxLevel != signal.Suspicious {
		t.Fatalf("unexpected MaxLevel transition: v1=%s v2=%s", tEv1.MaxLevel, tEv2.MaxLevel)
	}
	if tEv1.Fingerprint() == tEv2.Fingerprint() {
		t.Fatal("upgraded WASM scan evidence must have a distinct fingerprint")
	}
}

// TestInformationalIndicatorsNeverEscalate covers issue #150: every
// informational scan indicator alone or in any combination must keep the
// internal verdict at Unknown (public no_signals) while still storing evidence
// with wasm_sha256 and ruleset_version.
func TestInformationalIndicatorsNeverEscalate(t *testing.T) {
	const (
		wasmHash       = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
		rulesetVersion = "2026.10.1"
	)
	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

	combos := []struct {
		name  string
		codes []string
	}{
		{"upgradeable_only", []string{"S-UPGRADEABLE"}},
		{"cross_call_only", []string{"S-CROSS-CALL"}},
		{"creates_contracts_only", []string{"S-CREATES-CONTRACTS"}},
		{"old_sdk_only", []string{"S-OLD-SDK"}},
		{"no_spec_only", []string{"S-NO-SPEC"}},
		{"sep41_deviation_only", []string{"S-SEP41-DEVIATION"}},
		{"upgradeable_and_cross_call", []string{"S-UPGRADEABLE", "S-CROSS-CALL"}},
		{"all_informational_combined", []string{
			"S-UPGRADEABLE",
			"S-CREATES-CONTRACTS",
			"S-CROSS-CALL",
			"S-NO-SPEC",
			"S-OLD-SDK",
			"S-SEP41-DEVIATION",
		}},
	}

	for _, tc := range combos {
		t.Run(tc.name, func(t *testing.T) {
			inds := make([]scanevidence.Indicator, 0, len(tc.codes))
			for _, code := range tc.codes {
				inds = append(inds, scanevidence.Indicator{
					Code:          code,
					Informational: true,
				})
			}
			rep := scanevidence.ScanReport{
				WasmSHA256:     wasmHash,
				RulesetVersion: rulesetVersion,
				Indicators:     inds,
				NotChecked:     []string{"NC-AUTH-CHECKS"},
				ClaimedMeta:    scanevidence.ClaimedMeta{SpecPresent: true, SDKVersion: "21.0.0"},
			}
			raw, err := json.Marshal(rep)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			parsed, err := scanevidence.Parse(raw)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			ev, err := scanevidence.Transform(parsed, entity.Public, asOf)
			if err != nil {
				t.Fatalf("Transform failed: %v", err)
			}
			if ev.MaxLevel != signal.Unknown {
				t.Fatalf("MaxLevel = %s, want %s", ev.MaxLevel, signal.Unknown)
			}
			pub, err := signal.ToPublic(ev.MaxLevel)
			if err != nil || pub != signal.NoSignals {
				t.Fatalf("ToPublic(%s) = %s, %v; want %s", ev.MaxLevel, pub, err, signal.NoSignals)
			}

			gotHash, ok := ev.Fact("wasm_sha256")
			if !ok || gotHash != wasmHash {
				t.Errorf("wasm_sha256 fact = %q (%v), want %q", gotHash, ok, wasmHash)
			}
			gotRuleset, ok := ev.Fact("ruleset_version")
			if !ok || gotRuleset != rulesetVersion {
				t.Errorf("ruleset_version fact = %q (%v), want %q", gotRuleset, ok, rulesetVersion)
			}

			st := newUpgradeStore()
			res, err := scanevidence.Ingest(context.Background(), st, raw, wasmHash, entity.Public, asOf, 100, verdict.V1)
			if err != nil {
				t.Fatalf("Ingest failed: %v", err)
			}
			if len(st.evidences) != 1 {
				t.Fatalf("stored evidence count = %d, want 1", len(st.evidences))
			}
			if res.Verdict.Level != signal.Unknown {
				t.Fatalf("Verdict.Level = %s, want %s", res.Verdict.Level, signal.Unknown)
			}
			pubVerdict, err := signal.ToPublic(res.Verdict.Level)
			if err != nil || pubVerdict != signal.NoSignals {
				t.Fatalf("public verdict = %s, %v; want %s", pubVerdict, err, signal.NoSignals)
			}
		})
	}
}
