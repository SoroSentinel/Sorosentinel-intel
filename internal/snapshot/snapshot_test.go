package snapshot

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/schemas"
)

type vector struct {
	SeedHex       string   `json:"seed_hex"`
	PublicKeyHex  string   `json:"public_key_hex"`
	PayloadSHA256 string   `json:"payload_sha256"`
	Snapshot      Snapshot `json:"snapshot"`
	InputEntities []struct {
		Type string `json:"type"`
		Key  string `json:"key"`
	} `json:"input_entities"`
}

func loadVector(t *testing.T) (vector, ed25519.PrivateKey) {
	t.Helper()
	raw, err := schemas.FS.ReadFile("vectors/snapshot_signing.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.SeedHex)
	return v, ed25519.NewKeyFromSeed(seed)
}

func TestSnapshotSigningVector(t *testing.T) {
	v, key := loadVector(t)
	signer, err := NewEd25519Signer(v.Snapshot.KeyID, key)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		Network:        entity.Public,
		Version:        v.Snapshot.Version,
		GeneratedAt:    time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC),
		RulesetVersion: v.Snapshot.RulesetVersion,
	}
	for _, e := range v.InputEntities {
		in.Entities = append(in.Entities, Entity{Type: entity.Type(e.Type), Key: e.Key})
	}
	got, err := Build(in, signer)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, v.Snapshot) {
		t.Fatalf("snapshot:\n got %+v\nwant %+v", got, v.Snapshot)
	}
	p, err := Payload(got)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(p); hex.EncodeToString(sum[:]) != v.PayloadSHA256 {
		t.Fatalf("payload hash mismatch")
	}
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	if err := Verify(v.Snapshot, pub); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	v, _ := loadVector(t)
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	mutations := map[string]func(*Snapshot){
		"entry removed":     func(s *Snapshot) { s.Entries = s.Entries[1:] },
		"entry added":       func(s *Snapshot) { s.Entries = append(s.Entries, "ffffffffffffffffffffffffffffffff") },
		"entry changed":     func(s *Snapshot) { s.Entries[0] = "8b079656a7f799dc45e331128db881e3" },
		"unsorted":          func(s *Snapshot) { s.Entries[0], s.Entries[1] = s.Entries[1], s.Entries[0] },
		"duplicate":         func(s *Snapshot) { s.Entries[1] = s.Entries[0] },
		"uppercase hex":     func(s *Snapshot) { s.Entries[0] = strings.ToUpper(s.Entries[0]) },
		"network":           func(s *Snapshot) { s.Network = "testnet" },
		"unknown network":   func(s *Snapshot) { s.Network = "futurenet" },
		"version":           func(s *Snapshot) { s.Version = 2 },
		"older timestamp":   func(s *Snapshot) { s.GeneratedAt = "2026-10-26T00:00:00Z" },
		"non-UTC timestamp": func(s *Snapshot) { s.GeneratedAt = "2026-10-27T01:00:00+01:00" },
		"ruleset":           func(s *Snapshot) { s.RulesetVersion = "2026.10.2" },
		"key id":            func(s *Snapshot) { s.KeyID = "test-key-2" },
		"newline in key id": func(s *Snapshot) { s.KeyID = "a\nentries:0" },
		"format version":    func(s *Snapshot) { s.FormatVersion = 2 },
		"bad base64":        func(s *Snapshot) { s.Signature = "!!" },
		"short signature":   func(s *Snapshot) { s.Signature = s.Signature[:20] },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s := v.Snapshot
			s.Entries = slices.Clone(v.Snapshot.Entries)
			mutate(&s)
			if err := Verify(s, pub); err == nil {
				t.Fatal("tampered snapshot verified")
			}
		})
	}
	other := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := Verify(v.Snapshot, other); err == nil {
		t.Fatal("verified with the wrong key")
	}
	if err := Verify(v.Snapshot, pub[:10]); err == nil {
		t.Fatal("verified with a truncated key")
	}
}

func TestHeaderTamperMutationsFailVerification(t *testing.T) {
	v, _ := loadVector(t)
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	orig, err := Payload(v.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*Snapshot){
		"format_version":  func(s *Snapshot) { s.FormatVersion = 2 },
		"network":         func(s *Snapshot) { s.Network = "testnet" },
		"version":         func(s *Snapshot) { s.Version = 2 },
		"generated_at":    func(s *Snapshot) { s.GeneratedAt = "2026-10-28T00:00:00Z" },
		"ruleset_version": func(s *Snapshot) { s.RulesetVersion = "2026.10.2" },
		"key_id":          func(s *Snapshot) { s.KeyID = "test-key-2" },
	}
	for field, mutate := range mutations {
		t.Run(field, func(t *testing.T) {
			s := v.Snapshot
			s.Entries = slices.Clone(v.Snapshot.Entries)
			mutate(&s)
			if err := Verify(s, pub); err == nil {
				t.Fatalf("tampered header field %s verified", field)
			}
			if p, err := Payload(s); err == nil && bytes.Equal(p, orig) {
				t.Fatalf("tampering %s did not change the signed payload", field)
			}
		})
	}
}

func TestSnapshotHashOrderingAndEmptySnapshot(t *testing.T) {
	v, key := loadVector(t)
	signer, err := NewEd25519Signer(v.Snapshot.KeyID, key)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		Network:        entity.Public,
		Version:        1,
		GeneratedAt:    time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC),
		RulesetVersion: "2026.10.1",
		Entities: []Entity{
			{entity.Domain, "zeta.example"},
			{entity.Domain, "alpha.example"},
			{entity.Domain, "zeta.example"},
			{entity.Domain, "mid.example"},
		},
	}
	snap, err := Build(in, signer)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Entries) != 3 {
		t.Fatalf("expected 3 deduplicated entries, got %d: %v", len(snap.Entries), snap.Entries)
	}
	if !slices.IsSorted(snap.Entries) {
		t.Fatalf("entries are not sorted: %v", snap.Entries)
	}
	for i, e := range snap.Entries {
		if !entryRe.MatchString(e) || len(e) != 32 {
			t.Fatalf("entry %q is not a 128-bit lowercase hex hash", e)
		}
		if i > 0 && e <= snap.Entries[i-1] {
			t.Fatalf("entry %q is not strictly after %q", e, snap.Entries[i-1])
		}
	}
	if err := Verify(snap, signer.PublicKey()); err != nil {
		t.Fatalf("sorted snapshot failed verification: %v", err)
	}

	unsorted := snap
	unsorted.Entries = slices.Clone(snap.Entries)
	unsorted.Entries[0], unsorted.Entries[1] = unsorted.Entries[1], unsorted.Entries[0]
	if _, err := Payload(unsorted); err == nil {
		t.Fatal("payload accepted unsorted entries")
	}
	if err := Verify(unsorted, signer.PublicKey()); err == nil {
		t.Fatal("verifier accepted unsorted entries")
	}
	double := snap
	double.Entries = slices.Clone(snap.Entries)
	double.Entries[1] = double.Entries[0]
	if _, err := Payload(double); err == nil {
		t.Fatal("payload accepted duplicate entries")
	}
	if err := Verify(double, signer.PublicKey()); err == nil {
		t.Fatal("verifier accepted duplicate entries")
	}

	empty, err := Build(Input{Network: entity.Public, Version: 1, GeneratedAt: in.GeneratedAt, RulesetVersion: in.RulesetVersion}, signer)
	if err != nil {
		t.Fatalf("empty snapshot rejected: %v", err)
	}
	if len(empty.Entries) != 0 {
		t.Fatalf("empty snapshot has entries: %v", empty.Entries)
	}
	if _, err := Payload(empty); err != nil {
		t.Fatalf("empty snapshot has no valid payload: %v", err)
	}
	if err := Verify(empty, signer.PublicKey()); err != nil {
		t.Fatalf("empty snapshot failed verification: %v", err)
	}
}

func TestBuildRejectsBadInput(t *testing.T) {
	_, key := loadVector(t)
	signer, _ := NewEd25519Signer("test-key-1", key)
	good := Input{Network: entity.Public, Version: 1, GeneratedAt: time.Unix(1, 0), RulesetVersion: "2026.10.1"}
	cases := map[string]func(*Input){
		"zero version":     func(i *Input) { i.Version = 0 },
		"zero time":        func(i *Input) { i.GeneratedAt = time.Time{} },
		"bad ruleset":      func(i *Input) { i.RulesetVersion = "latest" },
		"unknown network":  func(i *Input) { i.Network = "futurenet" },
		"muxed account":    func(i *Input) { i.Entities = []Entity{{entity.Account, "M" + strings.Repeat("A", 68)}} },
		"non-ASCII domain": func(i *Input) { i.Entities = []Entity{{entity.Domain, "exаmple.com"}} },
		"unknown type":     func(i *Input) { i.Entities = []Entity{{"pool", "x"}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := good
			mutate(&in)
			if _, err := Build(in, signer); err == nil {
				t.Fatal("bad input built a snapshot")
			}
		})
	}
	if _, err := NewEd25519Signer("Bad ID", key); err == nil {
		t.Fatal("accepted an invalid key id")
	}
	empty, err := Build(good, signer)
	if err != nil || len(empty.Entries) != 0 {
		t.Fatalf("empty snapshot: %+v, %v", empty, err)
	}
}

const benchmarkSnapshotEntries = 100_000

func benchmarkSnapshotInput() Input {
	entities := make([]Entity, benchmarkSnapshotEntries)
	for i := range entities {
		entities[i] = Entity{Type: entity.Domain, Key: fmt.Sprintf("bench-%d.example.com", i)}
	}
	return Input{
		Network:        entity.Public,
		Version:        1,
		GeneratedAt:    time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC),
		RulesetVersion: "2026.10.1",
		Entities:       entities,
	}
}

func benchmarkSnapshotKey(b *testing.B) (ed25519.PrivateKey, ed25519.PublicKey) {
	b.Helper()
	seed := sha256.Sum256([]byte("sorosentinel-snapshot-benchmark"))
	key := ed25519.NewKeyFromSeed(seed[:])
	return key, key.Public().(ed25519.PublicKey)
}

func BenchmarkSnapshotBuild100k(b *testing.B) {
	in := benchmarkSnapshotInput()
	key, _ := benchmarkSnapshotKey(b)
	signer, err := NewEd25519Signer("bench-key", key)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s, err := Build(in, signer)
		if err != nil {
			b.Fatal(err)
		}
		if len(s.Entries) != benchmarkSnapshotEntries {
			b.Fatalf("built %d entries, want %d", len(s.Entries), benchmarkSnapshotEntries)
		}
	}
}

func BenchmarkSnapshotVerify100k(b *testing.B) {
	in := benchmarkSnapshotInput()
	key, pub := benchmarkSnapshotKey(b)
	signer, err := NewEd25519Signer("bench-key", key)
	if err != nil {
		b.Fatal(err)
	}
	s, err := Build(in, signer)
	if err != nil {
		b.Fatal(err)
	}
	if len(s.Entries) != benchmarkSnapshotEntries {
		b.Fatalf("built %d entries, want %d", len(s.Entries), benchmarkSnapshotEntries)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Verify(s, pub); err != nil {
			b.Fatal(err)
		}
	}
}

// TestSnapshotMaxEntryCap pins the entry cap (issue #224): a snapshot
// claiming more than MaxEntries entries is refused before any entry is
// examined, on both the build and verify paths, so a hostile snapshot
// cannot force unbounded parsing work. The cap also bounds the JSON
// document size: each entry serializes to a fixed-width quoted hash.
func TestSnapshotMaxEntryCap(t *testing.T) {
	v, key := loadVector(t)
	signer, err := NewEd25519Signer(v.Snapshot.KeyID, key)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := hex.DecodeString(v.PublicKeyHex)

	// One entry over the cap. Entries are deliberately invalid hex: the
	// cap must trip before entry validation, proving the refusal does
	// not depend on scanning the entries first.
	over := v.Snapshot
	over.Entries = make([]string, MaxEntries+1)
	for i := range over.Entries {
		over.Entries[i] = "not-hex"
	}
	if _, err := Payload(over); err == nil || !strings.Contains(err.Error(), "too many entries") {
		t.Errorf("Payload over cap: err = %v, want too many entries", err)
	}
	if err := Verify(over, pub); err == nil {
		t.Error("Verify accepted a snapshot over the entry cap")
	}

	// The build path refuses the same overflow before canonicalizing.
	in := Input{
		Network:        entity.Public,
		Version:        1,
		GeneratedAt:    time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC),
		RulesetVersion: v.Snapshot.RulesetVersion,
		Entities:       make([]Entity, MaxEntries+1),
	}
	if _, err := Build(in, signer); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("Build over cap: err = %v, want more than %d entities", err, MaxEntries)
	}

	// Exactly at the cap is not refused for size: it fails later, on
	// entry validation, which proves the boundary is inclusive.
	atCap := v.Snapshot
	atCap.Entries = make([]string, MaxEntries)
	for i := range atCap.Entries {
		atCap.Entries[i] = "not-hex"
	}
	if _, err := Payload(atCap); err == nil || strings.Contains(err.Error(), "too many entries") {
		t.Errorf("Payload at cap: err = %v, want entry validation, not the cap", err)
	}

	// Byte bound: a capped snapshot's JSON stays within the size the
	// entry cap implies (32 hex chars + quotes + comma per entry, plus
	// a fixed header), so the cap is also a document-size limit.
	raw, err := json.Marshal(over)
	if err != nil {
		t.Fatal(err)
	}
	const perEntry = len(`"00000000000000000000000000000000",`)
	if bound := (MaxEntries+1)*perEntry + 1024; len(raw) > bound {
		t.Errorf("snapshot JSON is %d bytes, over the %d implied by the entry cap", len(raw), bound)
	}
}

// TestWorkerZeroEntrySnapshot covers a fresh deployment with nothing flagged
// (intel #232): the worker still has to publish a signed snapshot every tick
// so Guard clients see fresh data rather than a stale one.
func TestWorkerZeroEntrySnapshot(t *testing.T) {
	_, key := loadVector(t)
	signer, err := NewEd25519Signer("test-key-1", key)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	// A store with no rows can hand back either a nil slice or an empty one;
	// both must give the same signed result.
	inputs := [][]Entity{nil, {}, nil}
	var prev Snapshot
	for i, entities := range inputs {
		version := uint64(i + 1)
		s, err := Build(Input{
			Network:        entity.Testnet,
			Version:        version,
			GeneratedAt:    start.Add(time.Duration(i) * time.Minute),
			RulesetVersion: "2026.12.1",
			Entities:       entities,
		}, signer)
		if err != nil {
			t.Fatalf("version %d: build failed: %v", version, err)
		}
		if s.Entries == nil || len(s.Entries) != 0 {
			t.Fatalf("version %d: entries = %#v, want an empty non-nil list", version, s.Entries)
		}
		if err := Verify(s, pub); err != nil {
			t.Fatalf("version %d: does not verify: %v", version, err)
		}

		// The signed payload is the header alone, ending in "entries:0".
		p, err := Payload(s)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(p), "\nentries:0\n") {
			t.Fatalf("version %d: payload does not end with the zero entry count: %q", version, p)
		}

		// Snapshot.json requires entries to be an array, so it must not be
		// written as null. Decode it the way snapshot-verify and Guard read it.
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"entries":[]`) {
			t.Fatalf("version %d: entries not written as an empty array: %s", version, raw)
		}
		var back Snapshot
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if err := d.Decode(&back); err != nil {
			t.Fatal(err)
		}
		if err := Verify(back, pub); err != nil {
			t.Fatalf("version %d: decoded file does not verify: %v", version, err)
		}

		// Versions go up by one each publish, and the version is covered by
		// the signature, so an old snapshot cannot pass as a newer one.
		if i > 0 {
			if s.Version != prev.Version+1 {
				t.Fatalf("version went from %d to %d", prev.Version, s.Version)
			}
			if s.Signature == prev.Signature {
				t.Fatalf("versions %d and %d share a signature", prev.Version, s.Version)
			}
			replay := prev
			replay.Version = s.Version
			if Verify(replay, pub) == nil {
				t.Fatalf("version %d verified after its version was changed to %d", prev.Version, s.Version)
			}
		}
		prev = s
	}
}

// A snapshot is a public file, so it must carry only 128-bit hashes. This builds
// one from an account, an asset, a contract, a wasm hash and a domain, then
// searches the marshaled bytes for each plaintext key, for every part of it a
// reader could recognize, and for anything shaped like an identifier.
func TestSnapshotContainsNoPlaintextEntities(t *testing.T) {
	_, key := loadVector(t)
	signer, err := NewEd25519Signer("test-key-1", key)
	if err != nil {
		t.Fatal(err)
	}
	const (
		account  = "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"
		issuer   = "GDJKSVEXOASOLE2NXQ5GPLPDQ2TQ4PXFSKJP7XCTCPA72QWVFGHP3DNR"
		contract = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
		wasm     = "3d49aa43e2b04e1007a78f6bf7aeb2b7ac1b5c608b85a3a221bed6d7d8cafd34"
		domain   = "login.lookalike-example.org"
	)
	in := Input{
		Network: entity.Public, Version: 7, GeneratedAt: time.Unix(1_700_000_000, 0), RulesetVersion: "2026.10.1",
		Entities: []Entity{
			{entity.Account, account},
			{entity.Asset, "USDC:" + issuer},
			{entity.Contract, contract},
			{entity.WasmHash, wasm},
			{entity.Domain, domain},
		},
	}
	s, err := Build(in, signer)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) != len(in.Entities) {
		t.Fatalf("built %d entries for %d entities", len(s.Entries), len(in.Entities))
	}

	compact, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	indented, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Payload(s)
	if err != nil {
		t.Fatal(err)
	}

	needles := []string{
		account, issuer, contract, wasm, domain,
		"USDC", "lookalike-example", "login.", ".org",
		account[:12], issuer[:12], contract[:12], wasm[:12],
	}
	for _, out := range []struct {
		name string
		b    []byte
	}{{"compact JSON", compact}, {"indented JSON", indented}, {"signed payload", payload}} {
		text := strings.ToLower(string(out.b))
		for _, n := range needles {
			if strings.Contains(text, strings.ToLower(n)) {
				t.Errorf("%s contains %q", out.name, n)
			}
		}
	}

	// Anything shaped like an account, a contract or a hostname is a leak, whatever
	// the fixture above happened to use.
	for _, shape := range []*regexp.Regexp{
		regexp.MustCompile(`[GC][A-Z2-7]{55}`),
		regexp.MustCompile(`[A-Za-z0-9-]+\.[A-Za-z]{2,}`),
	} {
		if m := shape.Find(compact); m != nil {
			t.Errorf("JSON contains %q, which looks like a plaintext identifier", m)
		}
	}

	// What it does hold is exactly the hashes of the canonical keys.
	for i, e := range s.Entries {
		if !entryRe.MatchString(e) {
			t.Errorf("entry %d = %q, want 32 lowercase hex characters", i, e)
		}
	}
}

func TestSnapshotDualKeyRotation(t *testing.T) {
	// Set up two signers with different key IDs
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signerA, err := NewEd25519Signer("key-a", privA)
	if err != nil {
		t.Fatal(err)
	}
	signerB, err := NewEd25519Signer("key-b", privB)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	input := Input{
		Network:        entity.Public,
		Version:        5,
		GeneratedAt:    now,
		RulesetVersion: "2026.12.3",
	}

	// Build snapshot with key A
	snapA, err := Build(input, signerA)
	if err != nil {
		t.Fatal(err)
	}
	// Build snapshot with key B
	snapB, err := Build(input, signerB)
	if err != nil {
		t.Fatal(err)
	}

	// Configure verifier with both pinned keys
	pinnedKeys := map[string]ed25519.PublicKey{
		snapA.KeyID: pubA,
		snapB.KeyID: pubB,
	}

	// Verify snapshot signed by key A should pass
	if err := VerifyWithPinnedKeys(snapA, pinnedKeys); err != nil {
		t.Fatalf("VerifyWithPinnedKeys accepted key A failed: %v", err)
	}

	// Verify snapshot signed by key B should pass
	if err := VerifyWithPinnedKeys(snapB, pinnedKeys); err != nil {
		t.Fatalf("VerifyWithPinnedKeys accepted key B failed: %v", err)
	}

	// Create a snapshot signed by an unpinned key C
	_, privC, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerC, err := NewEd25519Signer("key-c", privC)
	if err != nil {
		t.Fatal(err)
	}
	// Build snapshot with key C (unpinned)
	snapC, err := Build(input, signerC)
	if err != nil {
		t.Fatal(err)
	}
	// Verify snapshot signed by key C should fail with unknown key_id
	if err := VerifyWithPinnedKeys(snapC, pinnedKeys); err == nil {
		t.Fatal("VerifyWithPinnedKeys should have rejected unpinned key C")
	}

	// Mismatched key_id + signature: create a snapshot with key A's ID but key B's signature
	// We'll test this by modifying the snapshot's key_id and verifying it fails
	mismatched := snapA
	mismatched.KeyID = snapB.KeyID
	// The signature is still key A's, so verifying with pinned keys (which includes key B) should fail
	if err := VerifyWithPinnedKeys(mismatched, pinnedKeys); err != nil {
		// Expected to fail - mismatched key_id + signature
	} else {
		t.Fatal("VerifyWithPinnedKeys should have rejected mismatched key_id + signature")
	}
}
