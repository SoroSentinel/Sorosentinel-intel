package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

func valid() New {
	return New{EntityID: 1, SourceID: 1, Detector: DetectorAssetLookalike, Class: ClassOnchainPattern,
		Category: "impersonation_asset", Payload: json.RawMessage(`{"code":"USDC"}`),
		ObservedAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
}

func TestValidate(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	past := valid().ObservedAt.Add(-time.Hour)
	cases := map[string]func(*New){
		"no entity":          func(n *New) { n.EntityID = 0 },
		"bad detector":       func(n *New) { n.Detector = "lookalike" },
		"bad class":          func(n *New) { n.Class = "Human" },
		"bad category":       func(n *New) { n.Category = "Scam!" },
		"payload array":      func(n *New) { n.Payload = json.RawMessage(`[1]`) },
		"payload null":       func(n *New) { n.Payload = json.RawMessage(`null`) },
		"payload too big":    func(n *New) { n.Payload = json.RawMessage(`{"a":"` + strings.Repeat("x", MaxPayloadBytes) + `"}`) },
		"no observed_at":     func(n *New) { n.ObservedAt = time.Time{} },
		"expires first":      func(n *New) { n.ExpiresAt = &past },
		"half confirmation":  func(n *New) { n.ConfirmedLevel = signal.Malicious },
		"auto confirmation":  func(n *New) { n.ConfirmedLevel, n.ConfirmedBy = signal.Malicious, "a" },
		"empty artifact ref": func(n *New) { n.ArtifactRefs = []string{""} },
		"bad level": func(n *New) {
			n.Detector, n.Class, n.ConfirmedLevel, n.ConfirmedBy = DetectorCurated, ClassHuman, "safe", "a"
		},
	}
	for name, mut := range cases {
		n := valid()
		mut(&n)
		if n.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestActiveAt(t *testing.T) {
	obs := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	exp := obs.Add(time.Hour)
	e := Evidence{ObservedAt: obs, ExpiresAt: &exp}
	if e.ActiveAt(obs.Add(-time.Second)) || !e.ActiveAt(obs) || e.ActiveAt(exp) {
		t.Fatal("ActiveAt boundaries wrong")
	}
}

func TestEvidenceValidationInvariants(t *testing.T) {
	obs := time.Date(2026, 10, 27, 14, 30, 45, 0, time.UTC)
	exp := obs.Add(24 * time.Hour)

	baseNew := valid()
	baseNew.ObservedAt = obs
	baseNew.ExpiresAt = &exp
	baseNew.PayloadSHA256 = baseNew.PayloadHash()
	if err := baseNew.Validate(); err != nil {
		t.Fatalf("valid New with payload hash rejected: %v", err)
	}

	baseStored := Evidence{
		ID:            42,
		EntityID:      1,
		SourceKind:    Heuristic,
		Detector:      DetectorAssetLookalike,
		Class:         ClassOnchainPattern,
		Category:      "impersonation_asset",
		PayloadSHA256: baseNew.PayloadHash(),
		ObservedAt:    obs,
		ExpiresAt:     &exp,
	}
	if err := baseStored.Validate(); err != nil {
		t.Fatalf("valid Evidence rejected: %v", err)
	}

	t.Run("missing required fields fail validation", func(t *testing.T) {
		newCases := map[string]func(*New){
			"missing as_of (observed_at)": func(n *New) { n.ObservedAt = time.Time{} },
			"missing source":              func(n *New) { n.SourceID = 0 },
			"negative source":             func(n *New) { n.SourceID = -1 },
			"missing payload":             func(n *New) { n.Payload = nil; n.PayloadSHA256 = "" },
			"mismatched payload hash":     func(n *New) { n.PayloadSHA256 = strings.Repeat("0", 64) },
			"short payload hash":          func(n *New) { n.PayloadSHA256 = "abcd" },
			"uppercase payload hash":      func(n *New) { n.PayloadSHA256 = strings.ToUpper(n.PayloadHash()) },
		}
		for name, mut := range newCases {
			n := baseNew
			mut(&n)
			if err := n.Validate(); err == nil {
				t.Errorf("New(%s): expected validation failure", name)
			}
		}

		storedCases := map[string]func(*Evidence){
			"missing as_of (observed_at)": func(e *Evidence) { e.ObservedAt = time.Time{} },
			"missing source_kind":         func(e *Evidence) { e.SourceKind = "" },
			"unknown source_kind":         func(e *Evidence) { e.SourceKind = "unknown" },
			"missing payload_sha256":      func(e *Evidence) { e.PayloadSHA256 = "" },
			"malformed payload_sha256":    func(e *Evidence) { e.PayloadSHA256 = "not-a-sha256" },
		}
		for name, mut := range storedCases {
			e := baseStored
			mut(&e)
			if err := e.Validate(); err == nil {
				t.Errorf("Evidence(%s): expected validation failure", name)
			}
		}
	})

	t.Run("serialization round-trip preserves RFC3339 UTC timestamps and payload hash", func(t *testing.T) {
		raw, err := json.Marshal(baseStored)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		wantObs := obs.UTC().Format(time.RFC3339)
		wantExp := exp.UTC().Format(time.RFC3339)
		if !strings.Contains(string(raw), `"observed_at":"`+wantObs+`"`) {
			t.Errorf("JSON missing exact RFC3339 UTC observed_at %q: %s", wantObs, raw)
		}
		if !strings.Contains(string(raw), `"expires_at":"`+wantExp+`"`) {
			t.Errorf("JSON missing exact RFC3339 UTC expires_at %q: %s", wantExp, raw)
		}
		if !strings.Contains(string(raw), `"payload_sha256":"`+baseStored.PayloadSHA256+`"`) {
			t.Errorf("JSON missing payload_sha256: %s", raw)
		}

		var got Evidence
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("round-tripped Evidence invalid: %v", err)
		}
		if !got.ObservedAt.Equal(obs) || got.ObservedAt.Location() != time.UTC {
			t.Errorf("observed_at = %v (%v), want %v UTC", got.ObservedAt, got.ObservedAt.Location(), obs)
		}
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) || got.ExpiresAt.Location() != time.UTC {
			t.Errorf("expires_at = %v, want %v UTC", got.ExpiresAt, exp)
		}
		if got.PayloadSHA256 != baseStored.PayloadSHA256 {
			t.Errorf("payload_sha256 = %q, want %q", got.PayloadSHA256, baseStored.PayloadSHA256)
		}
	})

	t.Run("PII fields rejected in public evidence payloads", func(t *testing.T) {
		piiPayloads := map[string]string{
			"email":            `{"code":"USDC","email":"reporter@example.com"}`,
			"reporter_email":   `{"reporter_email":"user@example.com"}`,
			"uppercase Email":  `{"Email":"user@example.com"}`,
			"phone_number":     `{"phone_number":"+15551234567"}`,
			"ip_address":       `{"ip_address":"203.0.113.10"}`,
			"reporter_ip":      `{"reporter_ip":"203.0.113.10"}`,
			"user_agent":       `{"user_agent":"Mozilla/5.0"}`,
			"reporter_name":    `{"reporter_name":"Jane Doe"}`,
			"nested object":    `{"meta":{"contact_email":"a@b.example"}}`,
			"array nested":     `{"items":[{"ssn":"000-00-0000"}]}`,
			"reporter_pii key": `{"reporter_pii":"redacted"}`,
		}
		for name, body := range piiPayloads {
			n := valid()
			n.Payload = json.RawMessage(body)
			n.PayloadSHA256 = n.PayloadHash()
			if err := n.Validate(); err == nil {
				t.Errorf("PII payload %s (%s) was accepted", name, body)
			}
		}
	})
}
