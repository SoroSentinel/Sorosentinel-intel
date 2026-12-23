package store

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ValidateDatabaseURL verifies that the database connection string adheres to
// security rules: non-local and non-container hosts must use TLS that verifies
// the server certificate (sslmode=verify-full or verify-ca). Plaintext modes
// (disable, allow, prefer), require (which encrypts but accepts any
// certificate, so a man in the middle still reads the traffic) and an omitted
// sslmode are refused for remote hosts. Unix sockets, including the Cloud SQL
// connector's /cloudsql/<instance> path, never leave the machine and are local.
func ValidateDatabaseURL(rawURL string) error {
	if strings.TrimSpace(rawURL) == "" {
		return errors.New("database URL is empty")
	}

	cfg, err := pgxpool.ParseConfig(rawURL)
	if err != nil {
		return errors.New("database configuration is invalid")
	}

	sslmode, err := parseSSLMode(rawURL)
	if err != nil {
		return err
	}

	// Judge the hosts pgx will really dial. A ?host= parameter or PGHOST can
	// differ from the host part of the URL, so the raw string is not enough.
	allLocal := isLocalOrComposeHost(cfg.ConnConfig.Host)
	for _, f := range cfg.ConnConfig.Fallbacks {
		allLocal = allLocal && isLocalOrComposeHost(f.Host)
	}
	if allLocal {
		return nil
	}

	switch sslmode {
	case "verify-full", "verify-ca":
		return nil
	case "disable", "allow", "prefer", "require", "":
		return errors.New("remote database host requires verified TLS (sslmode=verify-full or verify-ca; disable, allow, prefer and require are refused for non-local hosts)")
	default:
		return fmt.Errorf("unknown sslmode %q for remote database host", sslmode)
	}
}

func isLocalOrComposeHost(host string) bool {
	if strings.HasPrefix(strings.TrimSpace(host), "/") {
		return true // a Unix socket directory, e.g. /cloudsql/<project>:<region>:<instance>
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1", "postgres", "db":
		return true
	default:
		return false
	}
}

// parseSSLMode returns the sslmode written in the connection string itself, or
// "" when it has none.
func parseSSLMode(rawURL string) (string, error) {
	if strings.HasPrefix(rawURL, "postgres://") || strings.HasPrefix(rawURL, "postgresql://") {
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", errors.New("invalid database URL")
		}
		return strings.ToLower(strings.TrimSpace(u.Query().Get("sslmode"))), nil
	}

	var sslmode string
	for _, f := range strings.Fields(rawURL) {
		k, v, ok := strings.Cut(f, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "sslmode") {
			sslmode = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
	return sslmode, nil
}
