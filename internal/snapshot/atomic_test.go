package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// A snapshot file is read by intel-api and scripts/publish-snapshot.sh while the
// worker replaces it. The writer swaps in a synced temporary file with a rename,
// so a reader sees the whole old file or the whole new one. The bodies differ in
// size by three orders of magnitude, so a write that was visible half way would
// be cut mid-document and fail to parse.
func TestSnapshotAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	const name = "snapshot-public-latest.json"
	body := func(version, entries int) []byte {
		hashes := make([]string, entries)
		for i := range hashes {
			hashes[i] = fmt.Sprintf("%032x", i)
		}
		b, err := json.Marshal(map[string]any{"version": version, "entries": hashes})
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	if err := WriteFileAtomic(dir, name, body(1, 1)); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	readerErr := make(chan error, 1)
	var reads int
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if errors.Is(err, os.ErrNotExist) {
				readerErr <- fmt.Errorf("the destination went missing during a replace: %w", err)
				return
			}
			if err != nil {
				// Windows refuses to open a file in the instant it is replaced.
				if runtime.GOOS == "windows" {
					continue
				}
				readerErr <- fmt.Errorf("the destination was unreadable: %w", err)
				return
			}
			var doc struct {
				Version int      `json:"version"`
				Entries []string `json:"entries"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				readerErr <- fmt.Errorf("reader saw partial JSON (%d bytes): %w", len(raw), err)
				return
			}
			reads++
		}
	}()

	for i := 2; i < 60; i++ {
		entries := 1
		if i%2 == 0 {
			entries = 5000
		}
		// Windows refuses to replace a file another handle has open, which is
		// the reader here; the rename succeeds as soon as it closes it.
		var err error
		for attempt := 0; attempt < 50; attempt++ {
			if err = WriteFileAtomic(dir, name, body(i, entries)); err == nil || runtime.GOOS != "windows" {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("write %d: %v", i, err)
		}
		select {
		case err := <-readerErr:
			close(stop)
			wg.Wait()
			t.Fatal(err)
		default:
		}
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-readerErr:
		t.Fatal(err)
	default:
	}
	if reads == 0 {
		t.Fatal("the reader never ran, so the test proved nothing")
	}

	// Only the destination remains: no temporary file is left after the swaps.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Errorf("directory holds %v, want only %s", names(entries), name)
	}
	if info, err := os.Stat(filepath.Join(dir, name)); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o644) {
		t.Errorf("destination mode = %v (%v), want 0644", info.Mode().Perm(), err)
	}
}

// A write that fails must leave the existing file untouched and remove its
// temporary file. Renaming onto a directory is a failure every platform shares.
func TestSnapshotAtomicWriteCleansUpOnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "latest.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(dir, "latest.json", []byte("{}\n")); err == nil {
		t.Fatal("renaming over a directory succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "latest.json" || !entries[0].IsDir() {
		t.Errorf("directory holds %v, want only the original latest.json", names(entries))
	}

	if err := WriteFileAtomic(filepath.Join(dir, "missing"), "latest.json", []byte("{}")); err == nil {
		t.Fatal("writing into a missing directory succeeded")
	}
}

func names(entries []os.DirEntry) string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return strings.Join(out, ", ")
}
