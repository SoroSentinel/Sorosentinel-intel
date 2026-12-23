package main

import (
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
)

func TestRunWritesKeyTheWorkerLoads(t *testing.T) {
	dir := t.TempDir()
	pub, kept, err := run(dir)
	if err != nil || kept {
		t.Fatalf("run: kept=%v err=%v", kept, err)
	}
	if b, err := hex.DecodeString(pub); err != nil || len(b) != 32 {
		t.Fatalf("public key %q is not 32 hex bytes", pub)
	}
	fi, err := os.Stat(filepath.Join(dir, "signing-key.pem"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi, err)
	}
	if _, err := snapshot.LoadEd25519KeyFile(filepath.Join(dir, "signing-key.pem"), "demo-test-key"); err != nil {
		t.Fatalf("worker cannot load the key: %v", err)
	}

	again, kept, err := run(dir)
	if err != nil || !kept || again != pub {
		t.Fatalf("second run must keep the key: kept=%v same=%v err=%v", kept, again == pub, err)
	}
}

func TestRunNeverOverwritesAnOrphanKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing-key.pem")
	if err := os.WriteFile(keyPath, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(dir); err == nil {
		t.Fatal("run overwrote a key file without its public key")
	}
	if b, _ := os.ReadFile(keyPath); string(b) != "not ours" {
		t.Fatal("existing key file was changed")
	}
}

// TestHelperMain re-runs the tool's main in a child process so a test can see
// its exit status.
func TestHelperMain(t *testing.T) {
	if os.Getenv("GEN_TEST_KEY_HELPER") != "1" {
		return
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{"gen-test-key"}, os.Args[i+1:]...)
			break
		}
	}
	main()
	os.Exit(0)
}

// gen-test-key writes a throwaway key to a directory and has no notion of a
// network, so there is no flag that could aim it at the public one. The spelling
// that would is a usage error: it exits non-zero at once and writes nothing.
func TestMainRefusesANetworkFlag(t *testing.T) {
	for _, network := range []string{"public", "mainnet", "testnet"} {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperMain$", "--", "--network", network, "-dir", dir)
		cmd.Env = append(os.Environ(), "GEN_TEST_KEY_HELPER=1")
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Errorf("--network %s: err %v, output %q; want a non-zero exit", network, err, out)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("--network %s still wrote %d files (%v)", network, len(entries), err)
		}
	}
}
