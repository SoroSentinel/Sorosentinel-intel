package api

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// AllowancesResponse mirrors Allowances.json (schemas/jsonschema). The ledger
// fields are nullable: null means the projection has not covered anything yet,
// which is reported as such, never as "no allowances exist".
type AllowancesResponse struct {
	Schema       string      `json:"schema"`
	Network      string      `json:"network"`
	Account      string      `json:"account"`
	LatestLedger *uint32     `json:"latest_ledger"`
	CoveredFrom  *uint32     `json:"covered_from_ledger"`
	CoveredTo    *uint32     `json:"covered_to_ledger"`
	Allowances   []Allowance `json:"allowances"`
}

// Allowance mirrors Allowances.json's allowance item. Amount is the exact
// SEP-41 i128 base-unit value as a decimal string, never a float.
type Allowance struct {
	Token            string `json:"token"`
	Spender          string `json:"spender"`
	Amount           string `json:"amount"`
	ExpirationLedger uint32 `json:"expiration_ledger"`
	Expired          bool   `json:"expired"`
	LastEventLedger  uint32 `json:"last_event_ledger"`
}

// allowancesSchema is the response schema id (Allowances.json $id).
const allowancesSchema = "sorosentinel.allowances/1"

// getAllowances serves GET /v1/allowances/{account}. `expired` compares the
// allowance's live_until_ledger with covered_to_ledger, the last ledger the
// projection fully applied: the same DB state always yields the same answer,
// with no wall clock involved. expiration_ledger 0 means no expiration in
// SEP-41 and is never reported as expired.
func (s *Server) getAllowances(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["network"]) > 1 {
		writeError(w, http.StatusBadRequest, codeInvalidQuery)
		return
	}
	network := q.Get("network")
	if network == "" {
		network = string(entity.Public)
	}
	key, code := lookupKey(network, string(entity.Account), r.PathValue("account"))
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	page, err := s.cfg.Store.Allowances(r.Context(), key.Network, key.Key)
	if err != nil {
		s.storeFailed(w, r, err)
		return
	}
	if len(page.Entries) > 0 && !page.HasCoverage {
		// Rows without coverage cannot be produced by the projection; fail
		// loud rather than emit allowances of unknown freshness.
		s.cfg.Log.Error("allowances without projection coverage", "network", key.Network, "route", r.Pattern)
		writeError(w, http.StatusInternalServerError, codeInternal)
		return
	}
	out := AllowancesResponse{
		Schema:     allowancesSchema,
		Network:    string(key.Network),
		Account:    key.Key,
		Allowances: []Allowance{},
	}
	if page.HasLatest {
		v := page.LatestLedger
		out.LatestLedger = &v
	}
	if page.HasCoverage {
		from, to := page.CoveredFrom, page.CoveredTo
		out.CoveredFrom, out.CoveredTo = &from, &to
	}
	for _, e := range page.Entries {
		if isZeroAmount(e.Amount) {
			// A zero amount is a revocation. The store already filters it;
			// filtering again keeps the endpoint's contract explicit.
			continue
		}
		out.Allowances = append(out.Allowances, Allowance{
			Token: e.Token, Spender: e.Spender, Amount: e.Amount,
			ExpirationLedger: e.ExpirationLedger,
			Expired:          e.ExpirationLedger != 0 && e.ExpirationLedger < page.CoveredTo,
			LastEventLedger:  e.LastEventLedger,
		})
	}
	// The store orders by (token, spender); sorting again keeps the contract
	// even if a future Store implementation forgets to.
	slices.SortFunc(out.Allowances, func(a, b Allowance) int {
		if c := strings.Compare(a.Token, b.Token); c != 0 {
			return c
		}
		return strings.Compare(a.Spender, b.Spender)
	})
	writeJSON(w, http.StatusOK, out)
}

// isZeroAmount reports whether a canonical non-negative decimal string is 0.
func isZeroAmount(s string) bool { return strings.TrimLeft(s, "0") == "" }
