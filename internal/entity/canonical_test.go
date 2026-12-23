package entity

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/schemas"
)

type keyVectors struct {
	Cases []struct {
		Name  string `json:"name"`
		Input struct {
			Network string `json:"network"`
			Type    string `json:"type"`
			Key     string `json:"key"`
		} `json:"input"`
		Canonical string `json:"canonical"`
		Hash128   string `json:"hash128"`
		Error     string `json:"error"`
	} `json:"cases"`
}

func TestCanonicalKeyVectors(t *testing.T) {
	raw, err := schemas.FS.ReadFile("vectors/canonical_keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var v keyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := Canonical(Network(c.Input.Network), Type(c.Input.Type), c.Input.Key)
			if c.Error != "" {
				var e *Error
				if !errors.As(err, &e) || string(e.Code) != c.Error {
					t.Fatalf("want error %q, got %q, %v", c.Error, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.Canonical {
				t.Errorf("canonical = %q, want %q", got, c.Canonical)
			}
			if h := SnapshotHash(got); h != c.Hash128 {
				t.Errorf("hash = %s, want %s", h, c.Hash128)
			}
		})
	}
}

func TestCanonicalKeyVectorsCoverAllEntityTypes(t *testing.T) {
	raw, err := schemas.FS.ReadFile("vectors/canonical_keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var v keyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	positive := map[Type]bool{}
	negative := 0
	for _, c := range v.Cases {
		typ := Type(c.Input.Type)
		if c.Error == "" {
			positive[typ] = true
		} else {
			negative++
		}
	}
	for _, typ := range []Type{Account, Asset, Contract, WasmHash, Domain} {
		if !positive[typ] {
			t.Errorf("no positive vector for %s", typ)
		}
	}
	if negative == 0 {
		t.Error("no negative vectors executed")
	}
}

func TestCanonicalKeyEdgeCasesForAllEntityTypes(t *testing.T) {
	const (
		account  = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
		contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
		issuer   = account
	)
	muxed := muxedAccount(t, account, 42)
	cases := []struct {
		name    string
		network Network
		typ     Type
		key     string
		want    string
		wantErr ErrorCode
	}{
		{name: "account valid", network: Public, typ: Account, key: account, want: "public|account|" + account},
		{name: "account muxed is rejected", network: Public, typ: Account, key: muxed, wantErr: ErrMuxedNotNormalized},
		{name: "account secret seed is rejected", network: Public, typ: Account, key: "S" + account[1:], wantErr: ErrInvalidKey},
		{name: "account with bad base32 character", network: Public, typ: Account, key: account[:55] + "0", wantErr: ErrInvalidKey},
		{name: "asset native", network: Testnet, typ: Asset, key: "native", want: "testnet|asset|native"},
		{name: "asset code case preserved", network: Public, typ: Asset, key: "usdc:" + issuer, want: "public|asset|usdc:" + issuer},
		{name: "asset missing issuer", network: Public, typ: Asset, key: "USDC", wantErr: ErrInvalidKey},
		{name: "asset empty code", network: Public, typ: Asset, key: ":" + issuer, wantErr: ErrInvalidKey},
		{name: "asset code too long", network: Public, typ: Asset, key: "ABCDEFGHIJKLM:" + issuer, wantErr: ErrInvalidKey},
		{name: "asset code punctuation", network: Public, typ: Asset, key: "US-D:" + issuer, wantErr: ErrInvalidKey},
		{name: "asset muxed issuer", network: Public, typ: Asset, key: "USDC:" + muxed, wantErr: ErrMuxedNotNormalized},
		{name: "asset malformed issuer", network: Public, typ: Asset, key: "USDC:" + issuer[:55] + "0", wantErr: ErrInvalidKey},
		{name: "contract valid", network: Public, typ: Contract, key: contract, want: "public|contract|" + contract},
		{name: "contract wrong prefix", network: Public, typ: Contract, key: "G" + contract[1:], wantErr: ErrInvalidKey},
		{name: "contract lowercase rejected", network: Public, typ: Contract, key: strings.ToLower(contract), wantErr: ErrInvalidKey},
		{name: "wasm hash uppercase lowercased", network: Public, typ: WasmHash, key: strings.Repeat("AB", 32), want: "public|wasm_hash|" + strings.Repeat("ab", 32)},
		{name: "wasm hash non-hex", network: Public, typ: WasmHash, key: strings.Repeat("zz", 32), wantErr: ErrInvalidKey},
		{name: "wasm hash too short", network: Public, typ: WasmHash, key: strings.Repeat("a", 63), wantErr: ErrInvalidKey},
		{name: "wasm hash too long", network: Public, typ: WasmHash, key: strings.Repeat("a", 65), wantErr: ErrInvalidKey},
		{name: "domain lowercased and trailing dot removed", network: Public, typ: Domain, key: "Example.COM.", want: "public|domain|example.com"},
		{name: "domain leading dot", network: Public, typ: Domain, key: ".example.com", wantErr: ErrInvalidKey},
		{name: "domain double trailing dot", network: Public, typ: Domain, key: "example.com..", wantErr: ErrInvalidKey},
		{name: "domain leading hyphen label", network: Public, typ: Domain, key: "-example.com", wantErr: ErrInvalidKey},
		{name: "domain trailing hyphen label", network: Public, typ: Domain, key: "example-.com", wantErr: ErrInvalidKey},
		{name: "domain underscore", network: Public, typ: Domain, key: "bad_label.com", wantErr: ErrInvalidKey},
		{name: "domain single label", network: Public, typ: Domain, key: "localhost", wantErr: ErrInvalidKey},
		{name: "domain label longer than 63", network: Public, typ: Domain, key: strings.Repeat("a", 64) + ".com", wantErr: ErrInvalidKey},
		{name: "domain total longer than 253", network: Public, typ: Domain, key: strings.Repeat(strings.Repeat("a", 63)+".", 4) + "com", wantErr: ErrInvalidKey},
		{name: "domain non-ascii", network: Public, typ: Domain, key: "ex\u0430mple.com", wantErr: ErrNonASCII},
		{name: "domain bidi control", network: Public, typ: Domain, key: "example\u202e.com", wantErr: ErrNonASCII},
		{name: "unknown network", network: "futurenet", typ: Account, key: account, wantErr: ErrUnknownNetwork},
		{name: "unknown type", network: Public, typ: "liquidity_pool", key: account, wantErr: ErrUnknownType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonical(tc.network, tc.typ, tc.key)
			if tc.wantErr != "" {
				var e *Error
				if !errors.As(err, &e) || e.Code != tc.wantErr {
					t.Fatalf("Canonical(%v, %v, %q) = %q, err %v; want %q", tc.network, tc.typ, tc.key, got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Canonical(%v, %v, %q): unexpected error %v", tc.network, tc.typ, tc.key, err)
			}
			if got != tc.want {
				t.Fatalf("Canonical(%v, %v, %q) = %q, want %q", tc.network, tc.typ, tc.key, got, tc.want)
			}
		})
	}
}

func muxedAccount(t *testing.T, account string, id uint64) string {
	t.Helper()
	raw, err := strkey.Decode(strkey.VersionByteAccountID, account)
	if err != nil {
		t.Fatal(err)
	}
	var key xdr.Uint256
	copy(key[:], raw)
	m := xdr.MuxedAccount{
		Type: xdr.CryptoKeyTypeKeyTypeMuxedEd25519,
		Med25519: &xdr.MuxedAccountMed25519{
			Id:      xdr.Uint64(id),
			Ed25519: key,
		},
	}
	return m.Address()
}

func TestNormalizeAccountInput(t *testing.T) {
	const account = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	muxed := muxedAccount(t, account, 7)
	if got, err := NormalizeAccountInput(account); err != nil || got != account {
		t.Fatalf("NormalizeAccountInput(G) = %q, %v", got, err)
	}
	if got, err := NormalizeAccountInput(muxed); err != nil || got != account {
		t.Fatalf("NormalizeAccountInput(M) = %q, %v; want %q", got, err, account)
	}
	corruptMuxed := muxed[:len(muxed)-1] + string(flipBase32(muxed[len(muxed)-1]))
	seed := strkey.MustEncode(strkey.VersionByteSeed, bytes.Repeat([]byte{1}, 32))
	for name, key := range map[string]string{
		"empty":              "",
		"oversized":          strings.Repeat("A", maxKeyLen+1),
		"corrupt G checksum": account[:len(account)-1] + "A",
		"corrupt M checksum": corruptMuxed,
		"secret seed":        seed,
		"contract":           "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
		"lowercase":          strings.ToLower(account),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := NormalizeAccountInput(key); err == nil {
				t.Fatalf("NormalizeAccountInput(%q) = %q, want error", key, got)
			} else {
				var e *Error
				if !errors.As(err, &e) || e.Code != ErrInvalidKey {
					t.Fatalf("error = %v, want %q", err, ErrInvalidKey)
				}
			}
		})
	}
}

func flipBase32(b byte) byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	i := strings.IndexByte(alphabet, b)
	if i < 0 {
		return 'A'
	}
	return alphabet[(i+1)%len(alphabet)]
}

func TestNormalizeAssetInput(t *testing.T) {
	const (
		account = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	)
	other := strkey.MustEncode(strkey.VersionByteAccountID, bytes.Repeat([]byte{2}, 32))
	muxed := muxedAccount(t, other, 99)
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "native", raw: "native", want: "native"},
		{name: "credit asset", raw: "USDC:" + account, want: "USDC:" + account},
		{name: "muxed issuer normalized", raw: "USDC:" + muxed, want: "USDC:" + other},
		{name: "empty", raw: "", wantErr: true},
		{name: "missing colon", raw: "USDC", wantErr: true},
		{name: "empty code", raw: ":" + account, wantErr: true},
		{name: "code too long", raw: "ABCDEFGHIJKLM:" + account, wantErr: true},
		{name: "code punctuation", raw: "US-D:" + account, wantErr: true},
		{name: "bad issuer", raw: "USDC:" + strings.ToLower(account), wantErr: true},
		{name: "oversized", raw: strings.Repeat("A", maxKeyLen+1), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeAssetInput(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeAssetInput(%q) = %q, want error", tc.raw, got)
				}
				var e *Error
				if !errors.As(err, &e) || e.Code != ErrInvalidKey {
					t.Fatalf("error = %v, want %q", err, ErrInvalidKey)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("NormalizeAssetInput(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
			}
		})
	}
}

func TestCanonicalRejectsOversizedInput(t *testing.T) {
	huge := strings.Repeat("a", 10_000) + ".com"
	if _, err := Canonical(Public, Domain, huge); err == nil {
		t.Fatal("oversized key accepted")
	}
}

func TestCanonicalRejectsEmptyKey(t *testing.T) {
	for _, typ := range []Type{Account, Asset, Contract, WasmHash, Domain} {
		if _, err := Canonical(Public, typ, ""); err == nil {
			t.Errorf("%s: empty key accepted", typ)
		}
	}
}

// Edge cases beyond the shared vectors, one group per entity type.
func TestCanonicalEntityTypeEdges(t *testing.T) {
	g := "G" + strings.Repeat("A", 55)
	c := "C" + strings.Repeat("B", 55)
	d253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	d254 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 62)
	cases := []struct {
		name    string
		typ     Type
		key     string
		want    string
		wantErr ErrorCode
	}{
		// account
		{"account one char short", Account, "G" + strings.Repeat("A", 54), "", ErrInvalidKey},
		{"account one char long", Account, "G" + strings.Repeat("A", 56), "", ErrInvalidKey},
		{"account seed prefix S", Account, "S" + strings.Repeat("A", 55), "", ErrInvalidKey},
		{"account mixed case", Account, "Ga" + strings.Repeat("A", 54), "", ErrInvalidKey},
		{"account muxed not normalized", Account, "M" + strings.Repeat("A", 68), "", ErrMuxedNotNormalized},
		// asset
		{"native is case sensitive", Asset, "NATIVE", "", ErrInvalidKey},
		{"asset missing issuer", Asset, "USDC", "", ErrInvalidKey},
		{"asset empty issuer", Asset, "USDC:", "", ErrInvalidKey},
		{"asset empty code", Asset, ":" + g, "", ErrInvalidKey},
		{"asset extra colon", Asset, "USDC:" + g + ":extra", "", ErrInvalidKey},
		{"asset issuer lowercase", Asset, "USDC:" + strings.ToLower(g), "", ErrInvalidKey},
		{"asset one char code", Asset, "X:" + g, "testnet|asset|X:" + g, ""},
		{"asset max code", Asset, "ABCDEFGHIJKL:" + g, "testnet|asset|ABCDEFGHIJKL:" + g, ""},
		// contract
		{"contract", Contract, c, "testnet|contract|" + c, ""},
		{"contract account prefix", Contract, g, "", ErrInvalidKey},
		{"contract lowercase", Contract, strings.ToLower(c), "", ErrInvalidKey},
		// wasm_hash
		{"wasm uppercase hex", WasmHash, strings.Repeat("F", 64), "testnet|wasm_hash|" + strings.Repeat("f", 64), ""},
		{"wasm non-hex", WasmHash, strings.Repeat("g", 64), "", ErrInvalidKey},
		{"wasm 63 chars", WasmHash, strings.Repeat("a", 63), "", ErrInvalidKey},
		{"wasm 65 chars", WasmHash, strings.Repeat("a", 65), "", ErrInvalidKey},
		// domain
		{"domain uppercased", Domain, "EXAMPLE.COM", "testnet|domain|example.com", ""},
		{"domain minimal", Domain, "a.b", "testnet|domain|a.b", ""},
		{"domain empty label", Domain, "a..com", "", ErrInvalidKey},
		{"domain leading hyphen", Domain, "-bad.com", "", ErrInvalidKey},
		{"domain trailing hyphen", Domain, "bad-.com", "", ErrInvalidKey},
		{"domain label 63", Domain, strings.Repeat("a", 63) + ".com", "testnet|domain|" + strings.Repeat("a", 63) + ".com", ""},
		{"domain label 64", Domain, strings.Repeat("a", 64) + ".com", "", ErrInvalidKey},
		{"domain double trailing dot", Domain, "example.com..", "", ErrInvalidKey},
		{"domain control char", Domain, "exa\tmple.com", "", ErrInvalidKey},
		{"domain space", Domain, "ex ample.com", "", ErrInvalidKey},
		{"domain max 253", Domain, d253, "testnet|domain|" + d253, ""},
		{"domain over 253", Domain, d254, "", ErrInvalidKey},
		{"domain idn not alabel", Domain, "exämple.com", "", ErrNonASCII},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonical(Testnet, tc.typ, tc.key)
			if tc.wantErr != "" {
				var e *Error
				if !errors.As(err, &e) || e.Code != tc.wantErr {
					t.Fatalf("want %s, got %q, %v", tc.wantErr, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// Muxed M... addresses are a valid input form: the input layer verifies the
// StrKey checksum and reduces them to the underlying G... account before
// canonical encoding. Canonical() itself still refuses them (see vectors).
func TestNormalizeAccountInputMuxedToG(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = 0x07
	}
	g, err := strkey.Encode(strkey.VersionByteAccountID, k[:])
	if err != nil {
		t.Fatal(err)
	}
	m := xdr.MuxedAccount{
		Type:     xdr.CryptoKeyTypeKeyTypeMuxedEd25519,
		Med25519: &xdr.MuxedAccountMed25519{Id: 42, Ed25519: xdr.Uint256(k)},
	}
	muxed := m.Address()
	if !strings.HasPrefix(muxed, "M") {
		t.Fatalf("fixture is not muxed: %q", muxed)
	}
	got, err := NormalizeAccountInput(muxed)
	if err != nil || got != g {
		t.Fatalf("muxed = %q, %v; want %q", got, err, g)
	}
	if got, err := NormalizeAccountInput(g); err != nil || got != g {
		t.Fatalf("plain G... = %q, %v", got, err)
	}
	for _, bad := range []string{
		"",
		strings.ToLower(g),               // lowercase fails the checksum
		g[:len(g)-1] + "A",               // corrupted checksum
		"S" + g[1:],                      // seed prefix
		"C" + g[1:],                      // contract prefix
		"M" + strings.Repeat("A", 68),    // shape-only muxed, bad checksum
		strings.Repeat("x", maxKeyLen+1), // oversized
	} {
		if _, err := NormalizeAccountInput(bad); err == nil {
			t.Errorf("accepted %q", bad)
			continue
		} else {
			var e *Error
			if !errors.As(err, &e) || e.Code != ErrInvalidKey {
				t.Errorf("%q: err = %v, want invalid_key", bad, err)
			}
		}
	}
}

// An asset issued by a muxed M... account normalizes the issuer the same way.
func TestNormalizeAssetInputMuxedIssuer(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = 0x09
	}
	g, err := strkey.Encode(strkey.VersionByteAccountID, k[:])
	if err != nil {
		t.Fatal(err)
	}
	m := xdr.MuxedAccount{
		Type:     xdr.CryptoKeyTypeKeyTypeMuxedEd25519,
		Med25519: &xdr.MuxedAccountMed25519{Id: 7, Ed25519: xdr.Uint256(k)},
	}
	got, err := NormalizeAssetInput("USDC:" + m.Address())
	if err != nil || got != "USDC:"+g {
		t.Fatalf("muxed issuer = %q, %v; want USDC:%s", got, err, g)
	}
	if got, err := NormalizeAssetInput("native"); err != nil || got != "native" {
		t.Fatalf("native = %q, %v", got, err)
	}
	for _, bad := range []string{"USDC", "USDC:", ":ABC", "BAD CODE:" + g, "ABCDEFGHIJKLM:" + g} {
		if _, err := NormalizeAssetInput(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
