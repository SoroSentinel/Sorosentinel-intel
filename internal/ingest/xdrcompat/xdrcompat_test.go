package xdrcompat_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

func TestDecodeExtractsAssetsAndHomeDomains(t *testing.T) {
	l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Ops: []xdr.LedgerEntryChanges{
		// Two trustlines to USDC:issuer3 and one to a 12-char code: deduped.
		{xdrtest.Created(xdrtest.Trustline(1, "USDC", 3))},
		{xdrtest.Created(xdrtest.Trustline(2, "USDC", 3)), xdrtest.Created(xdrtest.Trustline(2, "LONGCODE1234", 4))},
		// Home domain changed, unchanged, newly created, cleared.
		{xdrtest.State(xdrtest.Account(3, "old.example")), xdrtest.Updated(xdrtest.Account(3, "new.example"))},
		{xdrtest.State(xdrtest.Account(5, "same.example")), xdrtest.Updated(xdrtest.Account(5, "same.example"))},
		{xdrtest.Created(xdrtest.Account(6, "fresh.example")), xdrtest.Created(xdrtest.Account(7, ""))},
		{xdrtest.State(xdrtest.Account(8, "gone.example")), xdrtest.Updated(xdrtest.Account(8, ""))},
		// Updated trustlines and pool shares are not asset sightings.
		{xdrtest.Updated(xdrtest.Trustline(1, "EURC", 3)), xdrtest.Created(xdrtest.PoolShareTrustline(1))},
	}}
	got, err := xdrcompat.Decode(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if got.Sequence != 100 || got.Hash != xdrtest.Hash(100) || got.PreviousHash != xdrtest.Hash(99) || got.Protocol != 29 {
		t.Fatalf("header = %+v", got)
	}
	wantAssets := []xdrcompat.Asset{
		{Code: "USDC", Issuer: xdrtest.Address(3)},
		{Code: "LONGCODE1234", Issuer: xdrtest.Address(4)},
	}
	if !reflect.DeepEqual(got.Facts.Assets, wantAssets) {
		t.Errorf("assets = %+v", got.Facts.Assets)
	}
	wantDomains := []xdrcompat.HomeDomain{
		{Account: xdrtest.Address(3), Domain: "new.example"},
		{Account: xdrtest.Address(6), Domain: "fresh.example"},
		{Account: xdrtest.Address(8), Domain: ""},
	}
	if !reflect.DeepEqual(got.Facts.HomeDomains, wantDomains) {
		t.Errorf("home domains = %+v", got.Facts.HomeDomains)
	}
}

func TestDecodeExtractsApprovals(t *testing.T) {
	// Ledger 100: a vec-form approve, a map-form approve with extra topics,
	// a muxed spender, a zero-amount revocation, and two non-allowance
	// approvals (contract spender, wrong topic name) that are skipped.
	l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Events: [][]xdr.ContractEvent{
		{xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
			Amount: xdrtest.I128(1, 0), Expiration: xdrtest.U32(500)}.Event()},
		{xdrtest.Approve{Token: 4, Owner: xdrtest.AccountAddress(5), Spender: xdrtest.MuxedScAddress(6, 42),
			Amount: xdrtest.SmallI128(1_000_000), Expiration: xdrtest.U32(0), AsMap: true}.
			Event(xdrtest.Symbol("extra"))},
		{xdrtest.Approve{Token: 7, Owner: xdrtest.AccountAddress(8), Spender: xdrtest.AccountAddress(9),
			Amount: xdrtest.SmallI128(0), Expiration: xdrtest.U32(0)}.Event()},
		{
			// Contract spender: not an account allowance.
			xdrtest.Event(10, []xdr.ScVal{xdrtest.Symbol("approve"), xdrtest.AccountAddress(11), xdrtest.ContractAddress(12)},
				xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1))),
			// Different topic name.
			xdrtest.Event(13, []xdr.ScVal{xdrtest.Symbol("transfer"), xdrtest.AccountAddress(14), xdrtest.AccountAddress(15)},
				xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1))),
		},
	}}
	got, err := xdrcompat.Decode(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want := []xdrcompat.Approval{
		{Token: xdrtest.Contract(1), Owner: xdrtest.Address(2), Spender: xdrtest.Address(3),
			Amount: "18446744073709551616", ExpirationLedger: 500},
		{Token: xdrtest.Contract(4), Owner: xdrtest.Address(5), Spender: xdrtest.Address(6),
			Amount: "1000000", ExpirationLedger: 0},
		{Token: xdrtest.Contract(7), Owner: xdrtest.Address(8), Spender: xdrtest.Address(9),
			Amount: "0", ExpirationLedger: 0},
	}
	if !reflect.DeepEqual(got.Facts.Approvals, want) {
		t.Errorf("approvals =\n%+v\nwant\n%+v", got.Facts.Approvals, want)
	}
}

func TestDecodeExtractsApprovalsV3(t *testing.T) {
	l := xdrtest.Ledger{Seq: 101, Prev: xdrtest.Hash(100), Events: [][]xdr.ContractEvent{
		{xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
			Amount: xdrtest.SmallI128(7), Expiration: xdrtest.U32(9)}.Event()},
	}}
	got, err := xdrcompat.Decode(l.BytesV3())
	if err != nil {
		t.Fatal(err)
	}
	want := []xdrcompat.Approval{{Token: xdrtest.Contract(1), Owner: xdrtest.Address(2),
		Spender: xdrtest.Address(3), Amount: "7", ExpirationLedger: 9}}
	if !reflect.DeepEqual(got.Facts.Approvals, want) {
		t.Errorf("approvals = %+v", got.Facts.Approvals)
	}
}

func TestDecodeSkipsNonAllowanceApprovals(t *testing.T) {
	topics := []xdr.ScVal{xdrtest.Symbol("approve"), xdrtest.AccountAddress(2), xdrtest.AccountAddress(3)}
	cases := []struct {
		name  string
		event xdr.ContractEvent
	}{
		{"contract owner", xdrtest.Approve{Token: 1, Owner: xdrtest.ContractAddress(2),
			Spender: xdrtest.AccountAddress(3), Amount: xdrtest.SmallI128(5), Expiration: xdrtest.U32(500)}.Event()},
		{"two topics only", xdrtest.Event(1, topics[:2], xdrtest.SmallI128(5))},
		{"detail topic is not a symbol", xdrtest.Event(1,
			[]xdr.ScVal{xdrtest.SmallI128(1), xdrtest.AccountAddress(2), xdrtest.AccountAddress(3)},
			xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1)))},
		{"vec with one element", xdrtest.Event(1, topics, xdrtest.Vec(xdrtest.SmallI128(5)))},
		{"vec with wrong element types", xdrtest.Event(1, topics,
			xdrtest.Vec(xdrtest.U32(1), xdrtest.SmallI128(5)))},
		{"map missing expiration", xdrtest.Event(1, topics,
			xdrtest.MapVal([]string{"amount"}, []xdr.ScVal{xdrtest.SmallI128(5)}))},
		{"map with non-symbol key", xdrtest.Event(1, topics, xdrtest.RawMap(
			xdr.ScMapEntry{Key: xdrtest.SmallI128(1), Val: xdrtest.SmallI128(5)}))},
		{"negative amount", xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2),
			Spender: xdrtest.AccountAddress(3), Amount: xdrtest.I128(-1, 0), Expiration: xdrtest.U32(1)}.Event()},
		{"system event", xdr.ContractEvent{Type: xdr.ContractEventTypeSystem,
			Body: xdr.ContractEventBody{V: 0, V0: &xdr.ContractEventV0{Data: xdrtest.Void()}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Events: [][]xdr.ContractEvent{{c.event}}}
			got, err := xdrcompat.Decode(l.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Facts.Approvals) != 0 {
				t.Fatalf("approvals = %+v", got.Facts.Approvals)
			}
		})
	}
}

func TestDecodeHalts(t *testing.T) {
	good := xdrtest.Ledger{Seq: 7, Prev: xdrtest.Hash(6)}.Bytes()

	unknownMeta := append([]byte{}, good...)
	unknownMeta[3] = 9 // LedgerCloseMeta v9

	unknownTxMeta := xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{{}}}.Meta()
	unknownTxMeta.V2.TxProcessing[0].TxApplyProcessing.V = 5
	unknownTxMetaBytes := encodeLoosely(t, unknownTxMeta)

	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, xdrcompat.ErrUnknownXDR},
		{"truncated", good[:len(good)-4], xdrcompat.ErrUnknownXDR},
		{"trailing bytes", append(append([]byte{}, good...), 0, 0, 0, 0), xdrcompat.ErrUnknownXDR},
		{"unknown LedgerCloseMeta version", unknownMeta, xdrcompat.ErrUnknownXDR},
		{"unknown TransactionMeta version", unknownTxMetaBytes, xdrcompat.ErrUnknownXDR},
		{"protocol 31", xdrtest.Ledger{Seq: 7, Protocol: 31}.Bytes(), xdrcompat.ErrUnsupportedProtocol},
		{"contract event without contract id", xdrtest.Ledger{Seq: 7, Events: [][]xdr.ContractEvent{{
			{Type: xdr.ContractEventTypeContract, Body: xdr.ContractEventBody{V: 0, V0: &xdr.ContractEventV0{Data: xdrtest.Void()}}}}}}.Bytes(),
			xdrcompat.ErrInvalidData},
		{"asset code with embedded NUL", xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{
			{xdrtest.Created(xdrtest.Trustline(1, "U\x00SD", 3))}}}.Bytes(), xdrcompat.ErrInvalidData},
		{"asset code with non-alphanumeric", xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{
			{xdrtest.Created(xdrtest.Trustline(1, "US-D", 3))}}}.Bytes(), xdrcompat.ErrInvalidData},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := xdrcompat.Decode(c.raw)
			t.Log(err)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// encodeLoosely encodes meta with its TransactionMeta version patched after
// encoding, since the encoder refuses unknown union arms.
func encodeLoosely(t *testing.T, meta xdr.LedgerCloseMeta) []byte {
	t.Helper()
	tm := &meta.V2.TxProcessing[0].TxApplyProcessing
	bad := tm.V
	tm.V = 4
	b, err := meta.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Find the encoded TransactionMeta and patch its discriminant.
	inner, _ := tm.MarshalBinary()
	for i := 0; i+len(inner) <= len(b); i++ {
		if string(b[i:i+len(inner)]) == string(inner) {
			b[i+3] = byte(bad)
			return b
		}
	}
	t.Fatal("TransactionMeta not found in encoding")
	return nil
}

func TestIssuerFlagExtraction(t *testing.T) {
	issuer := xdrtest.Address(1)
	other := xdrtest.Address(2)

	for mask := uint32(0); mask < 16; mask++ {
		wantReq := mask&uint32(xdr.AccountFlagsAuthRequiredFlag) != 0
		wantRev := mask&uint32(xdr.AccountFlagsAuthRevocableFlag) != 0
		wantImm := mask&uint32(xdr.AccountFlagsAuthImmutableFlag) != 0
		wantClaw := mask&uint32(xdr.AccountFlagsAuthClawbackEnabledFlag) != 0

		got := xdrcompat.ExtractAccountFlags(mask)
		if got.Raw != mask ||
			got.AuthRequired != wantReq ||
			got.AuthRevocable != wantRev ||
			got.AuthImmutable != wantImm ||
			got.AuthClawbackEnabled != wantClaw {
			t.Fatalf("ExtractAccountFlags(0x%x) = %+v", mask, got)
		}

		// Verify round-trip decoding from a serialized LedgerEntryData account entry.
		acctEntry := xdrtest.Account(1, "")
		acctEntry.Data.Account.Flags = xdr.Uint32(mask)
		b64, err := xdr.MarshalBase64(acctEntry.Data)
		if err != nil {
			t.Fatalf("MarshalBase64(0x%x): %v", mask, err)
		}
		fromXDR, err := xdrcompat.AccountFlags(issuer, b64)
		if err != nil {
			t.Fatalf("AccountFlags(0x%x): %v", mask, err)
		}
		if fromXDR != got {
			t.Fatalf("AccountFlags(0x%x) = %+v, want %+v", mask, fromXDR, got)
		}
	}

	// Hostile / mismatched inputs must fail loudly.
	acctEntry := xdrtest.Account(1, "")
	b64, err := xdr.MarshalBase64(acctEntry.Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xdrcompat.AccountFlags(other, b64); !errors.Is(err, xdrcompat.ErrInvalidData) {
		t.Fatalf("mismatched account err = %v, want ErrInvalidData", err)
	}
	if _, err := xdrcompat.AccountFlags(issuer, "not-valid-base64!"); !errors.Is(err, xdrcompat.ErrUnknownXDR) {
		t.Fatalf("corrupt XDR err = %v, want ErrUnknownXDR", err)
	}
	tl := xdrtest.Trustline(1, "USDC", 2)
	tlB64, err := xdr.MarshalBase64(tl.Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xdrcompat.AccountFlags(issuer, tlB64); !errors.Is(err, xdrcompat.ErrInvalidData) {
		t.Fatalf("non-account entry err = %v, want ErrInvalidData", err)
	}
}
