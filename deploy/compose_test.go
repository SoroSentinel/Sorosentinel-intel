// Package deploy holds tests for the deployment files in this directory; it
// has no Go code of its own.
//
// TestCompose* check that docker-compose.yml, the reference local/VM stack,
// takes every credential from the environment, carries no key, secret or
// mainnet setting, and is documented in docs/runbooks/local-demo.md.
package deploy

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const composePath = "docker-compose.yml"

type composeService struct {
	Image       string         `yaml:"image"`
	Build       any            `yaml:"build"`
	Command     []string       `yaml:"command"`
	Entrypoint  []string       `yaml:"entrypoint"`
	Environment map[string]any `yaml:"environment"`
	Ports       []string       `yaml:"ports"`
	Profiles    []string       `yaml:"profiles"`
}

type composeFile struct {
	Name     string                    `yaml:"name"`
	Services map[string]composeService `yaml:"services"`
	Volumes  map[string]any            `yaml:"volumes"`
}

func readCompose(t *testing.T) ([]byte, composeFile) {
	t.Helper()
	raw, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	var c composeFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("%s does not parse: %v", composePath, err)
	}
	return raw, c
}

// fullSubstitution matches a value that is exactly one ${VAR:?message} placeholder.
var fullSubstitution = regexp.MustCompile(`^\$\{[A-Z][A-Z0-9_]*:\?[^}]+\}$`)

// variableRef matches every ${VAR...} reference.
var variableRef = regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*)(:?[-?])?[^}]*\}`)

func TestComposeParsesWithExpectedServices(t *testing.T) {
	_, c := readCompose(t)
	var names []string
	for name := range c.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	want := []string{"demo-tools", "intel-api", "intel-worker", "keygen", "migrate", "postgres"}
	if !slices.Equal(names, want) {
		t.Errorf("services = %v, want %v", names, want)
	}
	for _, volume := range []string{"pgdata", "snapshots", "keys"} {
		if _, ok := c.Volumes[volume]; !ok {
			t.Errorf("volume %q missing", volume)
		}
	}
}

func TestComposeCredentialsComeFromEnvironment(t *testing.T) {
	raw, c := readCompose(t)
	pg := c.Services["postgres"]
	if got, _ := pg.Environment["POSTGRES_PASSWORD"].(string); !fullSubstitution.MatchString(got) {
		t.Errorf("POSTGRES_PASSWORD = %q, want only a required ${VAR:?...} placeholder", got)
	}
	// The database URL is anchored once (x-db-url) and shared; its password must be the placeholder.
	dbURL := regexp.MustCompile(`INTEL_DATABASE_URL: postgres://intel:(\$\{[^}]+\})@postgres:5432/`)
	m := dbURL.FindAllSubmatch(raw, -1)
	if len(m) != 1 || !fullSubstitution.Match(m[0][1]) {
		t.Errorf("INTEL_DATABASE_URL must appear once with a ${VAR:?...} password, got %q", m)
	}
	for name, svc := range c.Services {
		for key, value := range svc.Environment {
			if !regexp.MustCompile(`(?i)pass|secret|token|key|credential`).MatchString(key) {
				continue
			}
			text, _ := value.(string)
			if key == "INTEL_DATABASE_URL" {
				continue // checked above
			}
			if !fullSubstitution.MatchString(text) {
				t.Errorf("%s: %s = %q is not an env-var placeholder", name, key, text)
			}
		}
	}
}

func TestComposeRequiredVariablesFailClosed(t *testing.T) {
	raw, _ := readCompose(t)
	for _, required := range []string{"INTEL_DB_PASSWORD", "INTEL_START_LEDGER"} {
		for _, ref := range variableRef.FindAllSubmatch(raw, -1) {
			if string(ref[1]) == required && string(ref[2]) != ":?" {
				t.Errorf("%s must always be ${%s:?...}, found %s", required, required, ref[0])
			}
		}
	}
}

func TestComposeHasNoSecretsOrMainnetSettings(t *testing.T) {
	raw, _ := readCompose(t)
	// Comments are checked too: a secret in a comment is still committed.
	text := string(raw)
	// Placeholders are what the file should contain; the literal checks look at what is left.
	literal := variableRef.ReplaceAllString(text, "")
	patterns := map[string]*regexp.Regexp{
		"Stellar secret seed":  regexp.MustCompile(`\bS[A-Z2-7]{55}\b`),
		"PEM private key":      regexp.MustCompile("-----BEGIN [A-Z ]*PRIVATE " + "KEY-----"), // split so scanners do not read the pattern as a key
		"32-byte hex value":    regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`),
		"literal password":     regexp.MustCompile(`(?i)password\s*[:=][ \t]*["']?[^"'\s#]`),
		"URL with credentials": regexp.MustCompile(`://[^/\s:@]+:[^$/\s@][^/\s@]*@`),
		"AWS access key":       regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		"GitHub token":         regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`),
		"mainnet network":      regexp.MustCompile(`(?i)-network=(public|pubnet|mainnet)|mainnet\.stellar|horizon\.stellar\.org`),
	}
	// Image digests are 64 hex characters by design; drop them before the hex check.
	withoutDigests := regexp.MustCompile(`@sha256:[0-9a-f]{64}`).ReplaceAllString(text, "@sha256:<digest>")
	for what, re := range patterns {
		subject := text
		switch what {
		case "32-byte hex value":
			subject = withoutDigests
		case "literal password", "URL with credentials":
			subject = literal
		}
		if found := re.FindString(subject); found != "" {
			t.Errorf("%s found in %s: %q", what, composePath, found)
		}
	}
	if !strings.Contains(text, "-network=testnet") {
		t.Error("intel-worker must run with -network=testnet")
	}
}

func TestComposeNetworkIsFixedToTestnet(t *testing.T) {
	_, c := readCompose(t)
	worker := c.Services["intel-worker"]
	var network []string
	for _, arg := range worker.Command {
		if strings.HasPrefix(arg, "-network=") {
			network = append(network, arg)
		}
		if strings.HasPrefix(arg, "-rpc-url=") && !strings.Contains(arg, ":-https://soroban-testnet.stellar.org}") {
			t.Errorf("worker RPC default is not the testnet endpoint: %s", arg)
		}
	}
	if !slices.Equal(network, []string{"-network=testnet"}) {
		t.Errorf("worker network flags = %v, want exactly -network=testnet (not configurable)", network)
	}
}

func TestComposePortsAndImages(t *testing.T) {
	_, c := readCompose(t)
	loopback := regexp.MustCompile(`^127\.0\.0\.1:\$\{INTEL_API_PORT:-[0-9]+\}:8080$`)
	digest := regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	for name, svc := range c.Services {
		for _, port := range svc.Ports {
			if name != "intel-api" || !loopback.MatchString(port) {
				t.Errorf("%s publishes %q; only intel-api may publish, and only on 127.0.0.1", name, port)
			}
		}
		switch {
		case svc.Image == "":
			t.Errorf("%s has no image", name)
		case strings.HasSuffix(svc.Image, ":local"):
			// Built from deploy/docker/ by this file, or by a service that is.
			if svc.Build == nil && !builtElsewhere(c, svc.Image) {
				t.Errorf("%s uses %s, which no service builds", name, svc.Image)
			}
		case !digest.MatchString(svc.Image):
			t.Errorf("%s image %q is not pinned by digest", name, svc.Image)
		}
	}
	if len(c.Services["intel-api"].Ports) != 1 {
		t.Error("intel-api must publish exactly one port")
	}
}

func builtElsewhere(c composeFile, image string) bool {
	for _, svc := range c.Services {
		if svc.Image == image && svc.Build != nil {
			return true
		}
	}
	return false
}

// TestComposeVariablesDocumentedInRunbook keeps docs/runbooks/local-demo.md's
// variable table and the compose file's header in step with what the file reads.
func TestComposeVariablesDocumentedInRunbook(t *testing.T) {
	raw, _ := readCompose(t)
	runbook, err := os.ReadFile("../docs/runbooks/local-demo.md")
	if err != nil {
		t.Fatal(err)
	}
	header := strings.SplitN(string(raw), "\nname:", 2)[0]
	seen := map[string]bool{}
	for _, ref := range variableRef.FindAllSubmatch(raw, -1) {
		name := string(ref[1])
		if seen[name] {
			continue
		}
		seen[name] = true
		if !bytes.Contains(runbook, []byte("| `"+name+"` |")) {
			t.Errorf("%s is read by %s but has no row in local-demo.md's configuration table", name, composePath)
		}
		if !strings.Contains(header, name) {
			t.Errorf("%s is read by %s but not listed in its header comment", name, composePath)
		}
	}
	if len(seen) < 8 {
		t.Errorf("found only %d variables; the reference regexp is broken", len(seen))
	}
}

// composeCommand returns a working `docker compose` or `docker-compose`, or nil.
func composeCommand() []string {
	if path, err := exec.LookPath("docker"); err == nil {
		if exec.Command(path, "compose", "version").Run() == nil {
			return []string{path, "compose"}
		}
	}
	if path, err := exec.LookPath("docker-compose"); err == nil {
		if exec.Command(path, "version").Run() == nil {
			return []string{path}
		}
	}
	return nil
}

// TestComposeConfigValidates runs Compose's own validation when it is
// installed: the file must resolve with the required variables set, and
// refuse to resolve without INTEL_DB_PASSWORD.
func TestComposeConfigValidates(t *testing.T) {
	compose := composeCommand()
	if compose == nil {
		t.Skip("docker compose / docker-compose not installed")
	}
	run := func(env ...string) (string, error) {
		args := append(slices.Clone(compose[1:]), "-f", composePath, "--profile", "tools", "config", "--quiet")
		cmd := exec.Command(compose[0], args...)
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
			return strings.HasPrefix(kv, "INTEL_")
		}), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("INTEL_DB_PASSWORD=test-only-not-a-secret", "INTEL_START_LEDGER=1"); err != nil {
		t.Fatalf("compose config failed with the required variables set: %v\n%s", err, out)
	}
	out, err := run("INTEL_START_LEDGER=1")
	if err == nil {
		t.Fatal("compose config succeeded without INTEL_DB_PASSWORD")
	}
	if !strings.Contains(out, "set INTEL_DB_PASSWORD") {
		t.Errorf("missing-password error does not name the variable:\n%s", out)
	}
	if _, err := run("INTEL_DB_PASSWORD=test-only-not-a-secret"); err == nil {
		t.Error("compose config succeeded without INTEL_START_LEDGER")
	}
}
