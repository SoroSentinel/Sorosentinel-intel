package xdrcompat_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

func entryData(t *testing.T, e xdr.LedgerEntry) string {
	t.Helper()
	s, err := xdr.MarshalBase64(e.Data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAccountKeyRoundTrips(t *testing.T) {
	k, err := xdrcompat.AccountKey(xdrtest.Address(7))
	if err != nil {
		t.Fatal(err)
	}
	var key xdr.LedgerKey
	if err := xdr.SafeUnmarshalBase64(k, &key); err != nil || key.Type != xdr.LedgerEntryTypeAccount {
		t.Fatalf("key = %v, %v", key, err)
	}
	if got := key.MustAccount().AccountId.Address(); got != xdrtest.Address(7) {
		t.Errorf("key account = %s", got)
	}
	for _, bad := range []string{"", "M" + xdrtest.Address(7)[1:], "CAAAA", xdrtest.Address(7)[:55] + "A"} {
		if _, err := xdrcompat.AccountKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAccountHomeDomain(t *testing.T) {
	d, err := xdrcompat.AccountHomeDomain(xdrtest.Address(7), entryData(t, xdrtest.Account(7, "example.org")))
	if err != nil || d != "example.org" {
		t.Fatalf("domain = %q, %v", d, err)
	}
	if d, err := xdrcompat.AccountHomeDomain(xdrtest.Address(7), entryData(t, xdrtest.Account(7, ""))); err != nil || d != "" {
		t.Errorf("unset domain = %q, %v", d, err)
	}
	cases := map[string]struct {
		data string
		want error
	}{
		"other account": {entryData(t, xdrtest.Account(8, "example.org")), xdrcompat.ErrInvalidData},
		"trustline":     {entryData(t, xdrtest.Trustline(7, "USDC", 1)), xdrcompat.ErrInvalidData},
		"garbage":       {"AAAA", xdrcompat.ErrUnknownXDR},
		"not base64":    {"%%%", xdrcompat.ErrUnknownXDR},
		"trailing":      {entryData(t, xdrtest.Account(7, "")) + "AAAA", xdrcompat.ErrUnknownXDR},
	}
	for name, c := range cases {
		if _, err := xdrcompat.AccountHomeDomain(xdrtest.Address(7), c.data); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestMuxedAddressNormalizationAcrossOps(t *testing.T) {
	baseG := xdrtest.Address(7)
	wantCanonical, err := entity.Canonical(entity.Public, entity.Account, baseG)
	if err != nil {
		t.Fatalf("Canonical(%s): %v", baseG, err)
	}

	mustMuxed := func(addr string) xdr.MuxedAccount {
		var m xdr.MuxedAccount
		if err := m.SetAddress(addr); err != nil {
			t.Fatalf("SetAddress(%s): %v", addr, err)
		}
		return m
	}

	srcMux := mustMuxed(xdrtest.MuxedAddress(7, 101))
	payOp := xdr.Operation{
		SourceAccount: &srcMux,
		Body: xdr.OperationBody{
			Type:      xdr.OperationTypePayment,
			PaymentOp: &xdr.PaymentOp{Destination: mustMuxed(xdrtest.MuxedAddress(7, 202))},
		},
	}
	pathRecvOp := xdr.Operation{
		Body: xdr.OperationBody{
			Type:                       xdr.OperationTypePathPaymentStrictReceive,
			PathPaymentStrictReceiveOp: &xdr.PathPaymentStrictReceiveOp{Destination: mustMuxed(xdrtest.MuxedAddress(7, 303))},
		},
	}
	pathSendOp := xdr.Operation{
		Body: xdr.OperationBody{
			Type:                    xdr.OperationTypePathPaymentStrictSend,
			PathPaymentStrictSendOp: &xdr.PathPaymentStrictSendOp{Destination: mustMuxed(xdrtest.MuxedAddress(7, 404))},
		},
	}
	mergeDst := mustMuxed(xdrtest.MuxedAddress(7, 505))
	mergeOp := xdr.Operation{
		Body: xdr.OperationBody{
			Type:        xdr.OperationTypeAccountMerge,
			Destination: &mergeDst,
		},
	}

	cases := []struct {
		name     string
		muxed    xdr.MuxedAccount
		wantMemo bool
		memoID   uint64
	}{
		{"SourceAccount", *payOp.SourceAccount, true, 101},
		{"Payment", payOp.Body.MustPaymentOp().Destination, true, 202},
		{"PathPaymentStrictReceive", pathRecvOp.Body.MustPathPaymentStrictReceiveOp().Destination, true, 303},
		{"PathPaymentStrictSend", pathSendOp.Body.MustPathPaymentStrictSendOp().Destination, true, 404},
		{"AccountMerge", mergeOp.Body.MustDestination(), true, 505},
		{"PlainAccount", mustMuxed(baseG), false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.muxed.Address()
			if tc.wantMemo {
				if !strings.HasPrefix(raw, "M") {
					t.Fatalf("raw address = %q, want M...", raw)
				}
				// Unnormalized M... must be rejected by entity.Canonical.
				var entErr *entity.Error
				if _, err := entity.Canonical(entity.Public, entity.Account, raw); !errors.As(err, &entErr) || entErr.Code != entity.ErrMuxedNotNormalized {
					t.Fatalf("entity.Canonical(%q) = %v, want %s", raw, err, entity.ErrMuxedNotNormalized)
				}
			}
			gotAcc, gotMemoID, gotHasMemo, err := xdrcompat.NormalizeMuxedAccount(tc.muxed)
			if err != nil {
				t.Fatalf("NormalizeMuxedAccount: %v", err)
			}
			if gotAcc != baseG {
				t.Errorf("account = %q, want %q", gotAcc, baseG)
			}
			if gotHasMemo != tc.wantMemo || gotMemoID != tc.memoID {
				t.Errorf("memo = (%v, %d), want (%v, %d)", gotHasMemo, gotMemoID, tc.wantMemo, tc.memoID)
			}
			gotCanonical, err := entity.Canonical(entity.Public, entity.Account, gotAcc)
			if err != nil {
				t.Fatalf("Canonical(%q): %v", gotAcc, err)
			}
			if gotCanonical != wantCanonical {
				t.Errorf("canonical = %q, want %q", gotCanonical, wantCanonical)
			}
		})
	}
}
