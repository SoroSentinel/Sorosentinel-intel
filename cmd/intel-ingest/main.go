// Command intel-ingest tails one network from Stellar RPC and extracts the
// Phase 1 detector inputs (ADR 0004). Run exactly one per network.
//
// This is a facts-only debugging tool: the checkpoint is in memory (pass
// -start-ledger on every start) and facts are only counted in the log. The
// production path, with the Postgres checkpoint, detectors and snapshot
// publishing, is cmd/intel-worker. It exits non-zero on any halting condition.
package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/source/rpc"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/monitoring"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	sink := logSink{slog.New(slog.NewJSONHandler(os.Stderr, nil))}
	code := run(ctx, os.Args[1:], os.Stderr, ingest.NewMemoryCheckpoint(), sink, func(url string) (ingest.Source, error) {
		return rpc.New(rpc.Config{URL: url})
	})
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer, cp ingest.Checkpoint, sink ingest.Sink, source func(string) (ingest.Source, error)) int {
	flags := flag.NewFlagSet("intel-ingest", flag.ContinueOnError)
	flags.SetOutput(stderr)
	network := flags.String("network", "", "testnet or public")
	rpcURL := flags.String("rpc-url", "", "Stellar RPC endpoint (https)")
	start := flags.Uint("start-ledger", 0, "first ledger when there is no checkpoint")
	page := flags.Uint("page-size", 10, "ledgers per getLedgers call (1-200)")
	poll := flags.Duration("poll", 5*time.Second, "wait between polls when caught up")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *network == "" || *rpcURL == "" || flags.NArg() != 0 || *start > 1<<32-1 || *page < 1 || *page > 200 {
		flags.Usage()
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	n := entity.Network(*network)
	src, err := source(*rpcURL)
	if err != nil {
		log.Error("ingest: bad config", "err", err)
		return 2
	}
	in, err := ingest.New(ingest.Config{
		Network: n, StartLedger: uint32(*start), PageSize: uint32(*page), PollInterval: *poll,
		Logger: log,
	}, src, cp, sink)
	if err != nil {
		log.Error("ingest: bad config", "err", err)
		return 2
	}
	defer in.Close()

	err = in.Run(ctx)
	if ctx.Err() != nil {
		return 0
	}
	// "alert" is the field the log-based alerting matches on; alert_id and
	// halt_kind say which rule it is (internal/monitoring, intel #54). The
	// production worker logs the same id, so one rule covers both commands.
	log.Error("ingest halted", append(monitoring.AlertFields(monitoring.IngestHalt),
		"network", *network, "halt", ingest.IsHalt(err), "halt_kind", haltKind(err), "err", err)...)
	return 1
}

// haltKind names the stop condition, falling back to a label that still alerts.
func haltKind(err error) string {
	if k := ingest.HaltKind(err); k != "" {
		return k
	}
	return "unclassified"
}

// logSink logs counts only: no addresses or untrusted strings in logs.
type logSink struct{ log *slog.Logger }

func (s logSink) Ledger(_ context.Context, f ingest.LedgerFacts) error {
	s.log.Info("ledger", "network", f.Network, "seq", f.Sequence,
		"assets", len(f.Facts.Assets), "home_domains", len(f.Facts.HomeDomains))
	return nil
}
