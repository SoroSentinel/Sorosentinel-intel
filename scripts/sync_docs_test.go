// Package scripts holds tests for the shell scripts in this directory; it has
// no Go code of its own.
package scripts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// syncFixture is a throwaway copy of this repo's doc sources and script, plus
// two sibling "repos", so sync-docs.sh can run without touching the checkout.
type syncFixture struct {
	root, guard, scan string
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newSyncFixture(t *testing.T) syncFixture {
	t.Helper()
	base := t.TempDir()
	f := syncFixture{
		root:  filepath.Join(base, "Sorosentinel-intel"),
		guard: filepath.Join(base, "guard"),
		scan:  filepath.Join(base, "scan"),
	}
	copyFile(t, "sync-docs.sh", filepath.Join(f.root, "scripts", "sync-docs.sh"))
	var sources []string
	for _, pattern := range []string{"../docs/agents/*.md", "../docs/adr/*.md", "../docs/*.md"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, matches...)
	}
	if len(sources) < 8 {
		t.Fatalf("found only %d doc sources", len(sources))
	}
	for _, src := range sources {
		rel, err := filepath.Rel("..", src)
		if err != nil {
			t.Fatal(err)
		}
		copyFile(t, src, filepath.Join(f.root, rel))
	}
	// guard is a normal clone; scan is a worktree, whose .git is a file.
	if err := os.MkdirAll(filepath.Join(f.guard, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.scan, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.scan, ".git"), []byte("gitdir: /elsewhere\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := f.run(t, nil); code != 0 {
		t.Fatalf("initial sync exited %d: %s", code, out)
	}
	return f
}

// run executes the fixture's sync-docs.sh with args and returns its combined
// output and exit code. env entries override GUARD_REPO/SCAN_REPO.
func (f syncFixture) run(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(f.root, "scripts", "sync-docs.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "GUARD_REPO="+f.guard, "SCAN_REPO="+f.scan)
	cmd.Env = append(cmd.Env, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); ok {
		return out.String(), exit.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), 0
}

// tree records every file under the fixture with its content hash, mode and
// modification time, so a write of identical bytes is caught too.
func (f syncFixture) tree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{f.root, f.guard, f.scan} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			entry := info.Mode().String() + " " + info.ModTime().String()
			if !d.IsDir() {
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(b)
				entry += " " + hex.EncodeToString(sum[:])
			}
			out[path] = entry
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func assertUnchanged(t *testing.T, before, after map[string]string) {
	t.Helper()
	for path, was := range before {
		if now, ok := after[path]; !ok {
			t.Errorf("--check removed %s", path)
		} else if now != was {
			t.Errorf("--check modified %s", path)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("--check created %s", path)
		}
	}
}

func TestSyncDocsCheckPassesWhenInSync(t *testing.T) {
	f := newSyncFixture(t)
	before := f.tree(t)
	out, code := f.run(t, nil, "--check")
	if code != 0 {
		t.Fatalf("--check on synced copies exited %d: %s", code, out)
	}
	if !strings.Contains(out, "docs in sync") || strings.Contains(out, "out of date") {
		t.Errorf("unexpected output: %s", out)
	}
	assertUnchanged(t, before, f.tree(t))
}

func TestSyncDocsCheckReportsDriftWithoutWriting(t *testing.T) {
	f := newSyncFixture(t)
	prd := filepath.Join(f.guard, "docs", "PRD.md")
	b, err := os.ReadFile(prd)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	lines[3] = "a line someone edited in the copy"
	lines = append(lines, "+++ a line that looks like a diff header", "")
	if err := os.WriteFile(prd, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	adrs, err := filepath.Glob(filepath.Join(f.scan, "docs", "adr", "*.md"))
	if err != nil || len(adrs) == 0 {
		t.Fatalf("no ADR copies in scan: %v", err)
	}
	if err := os.Remove(adrs[0]); err != nil {
		t.Fatal(err)
	}
	agents := filepath.Join(f.root, "AGENTS.md")
	if err := os.WriteFile(agents, []byte("hand-edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	before := f.tree(t)
	out, code := f.run(t, nil, "--check")
	if code == 0 {
		t.Fatalf("--check on drifted copies exited 0: %s", out)
	}
	assertUnchanged(t, before, f.tree(t))

	for _, want := range []string{
		"out of date: " + prd + " (+1 -3 lines)",
		"    -a line someone edited in the copy",
		"    -+++ a line that looks like a diff header",
		"out of date: " + adrs[0] + " (missing; ",
		"out of date: " + agents + " (+",
		"3 file(s) out of date; run scripts/sync-docs.sh to regenerate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "docs in sync") {
		t.Errorf("drifted run claims sync:\n%s", out)
	}

	// Regenerating clears the drift, which shows --check compared the real targets.
	if out, code := f.run(t, nil); code != 0 {
		t.Fatalf("resync exited %d: %s", code, out)
	}
	if out, code := f.run(t, nil, "--check"); code != 0 {
		t.Fatalf("--check after resync exited %d: %s", code, out)
	}
}

func TestSyncDocsCheckTruncatesLongDiffs(t *testing.T) {
	f := newSyncFixture(t)
	arch := filepath.Join(f.guard, "docs", "ARCHITECTURE.md")
	if err := os.WriteFile(arch, []byte(strings.Repeat("replaced\n", 50)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code := f.run(t, []string{"SYNC_DOCS_DIFF_LINES=5"}, "--check")
	if code != 1 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, " more diff lines") {
		t.Errorf("long diff not truncated:\n%s", out)
	}
	shown := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "    ...") {
			shown++
		}
	}
	if shown != 5 {
		t.Errorf("showed %d diff lines, want 5:\n%s", shown, out)
	}
}

func TestSyncDocsCheckSkipsMissingSiblings(t *testing.T) {
	f := newSyncFixture(t)
	gone := filepath.Join(t.TempDir(), "not-cloned")
	before := f.tree(t)
	out, code := f.run(t, []string{"GUARD_REPO=" + gone, "SCAN_REPO=" + gone}, "--check")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, "skip: guard repo not found") || !strings.Contains(out, "skip: scan repo not found") {
		t.Errorf("missing siblings not reported:\n%s", out)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Errorf("--check created the missing sibling %s", gone)
	}
	assertUnchanged(t, before, f.tree(t))

	// Write mode refuses instead of skipping, naming the override variable.
	out, code = f.run(t, []string{"GUARD_REPO=" + gone})
	if code != 1 || !strings.Contains(out, "(set GUARD_REPO)") {
		t.Errorf("write mode with a missing sibling: exit %d: %s", code, out)
	}
}

func TestSyncDocsRejectsUnknownFlags(t *testing.T) {
	f := newSyncFixture(t)
	before := f.tree(t)
	for _, arg := range []string{"--chek", "-c", "check"} {
		out, code := f.run(t, nil, arg)
		if code != 2 || !strings.Contains(out, "usage:") {
			t.Errorf("%s: exit %d: %s", arg, code, out)
		}
	}
	assertUnchanged(t, before, f.tree(t))
}

func TestSyncDocsShellcheck(t *testing.T) {
	path, err := exec.LookPath("shellcheck")
	if err != nil {
		t.Skip("shellcheck not installed")
	}
	if out, err := exec.Command(path, "sync-docs.sh").CombinedOutput(); err != nil {
		t.Fatalf("shellcheck sync-docs.sh: %v\n%s", err, out)
	}
}
