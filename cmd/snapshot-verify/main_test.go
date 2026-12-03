package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
)

func buildSigned(t *testing.T) (snapshot.Snapshot, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := snapshot.NewEd25519Signer("snapshot-verify-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Build(snapshot.Input{
		Network:        entity.Public,
		Version:        7,
		GeneratedAt:    time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		RulesetVersion: "2026.12.1",
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func writeSnapshot(t *testing.T, s snapshot.Snapshot) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunVerified(t *testing.T) {
	s, pub := buildSigned(t)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-file", path,
		"-public-key", hex.EncodeToString(pub),
		"-key-id", s.KeyID,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr.String())
	}
	if got, want := stdout.String(), "network=public version=7 key_id=snapshot-verify-test\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestRunTamperedSignature(t *testing.T) {
	s, pub := buildSigned(t)
	// Flip a raw signature byte: changing the last base64 character can touch
	// only padding bits, which decodes to the same signature.
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	s.Signature = base64.StdEncoding.EncodeToString(sig)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(pub)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, stderr.String())
	}
}

func TestRunWrongKey(t *testing.T) {
	s, _ := buildSigned(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(other)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestRunKeyIDMismatch(t *testing.T) {
	s, pub := buildSigned(t)
	path := writeSnapshot(t, s)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", hex.EncodeToString(pub), "-key-id", "some-other-key"}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestRunOversized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-file", path, "-public-key", strings.Repeat("0", 64)}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "cap") {
		t.Fatalf("stderr = %q, want a size-cap message", stderr.String())
	}
}

func TestRunUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
