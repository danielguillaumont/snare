package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/danielguillaumont/snare/internal/relay"
)

// relayCmd runs, writes or rotates a relay (docs/M25-relay.md).
func relayCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: snare relay deploy -name N [-dir D] | rotate [-dir D] | serve -url-path P -poll-path P [-addr A] [-db F]")
	}
	switch args[0] {
	case "deploy":
		return relayDeploy(args[1:], os.Stdout)
	case "rotate":
		return relayRotate(args[1:], os.Stdout)
	case "serve":
		return relayServe(args[1:])
	}
	return fmt.Errorf("snare relay %s: want deploy, rotate or serve", args[0])
}

func relayDeploy(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("relay deploy", flag.ExitOnError)
	name := fs.String("name", "", "Worker name: an ordinary service name (it is in every honey URL)")
	dir := fs.String("dir", "relay-worker", "directory to write the Worker into")
	_ = fs.Parse(args)
	if *name == "" {
		return errors.New("relay deploy needs -name, for example -name orders-edge")
	}
	cfg := relay.NewConfig()
	if err := relay.WriteWorker(*dir, *name, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, `Wrote a relay Worker to %s (URL path %s). Deploy it in your own Cloudflare account:

  cd %s
  npx wrangler deploy
  npx wrangler secret put RELAY_KEY < %s

wrangler prints the Worker's address, such as https://%s.<your-subdomain>.workers.dev. Then,
from this directory:

  snare up -relay https://%s.<your-subdomain>.workers.dev%s < %s

The key stays in %s (owner-only): it never goes on a command line. Keep the directory; snare
relay rotate needs it. A custom domain on the Worker makes honey URLs less recognisable than
workers.dev; use it in -relay instead if you add one.
`, *dir, cfg.URLPath, *dir, relay.KeyFile, *name, *name, cfg.PollPath, relay.KeyFile, relay.KeyFile)
	return nil
}

func relayRotate(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("relay rotate", flag.ExitOnError)
	dir := fs.String("dir", "relay-worker", "the directory snare relay deploy wrote")
	_ = fs.Parse(args)
	pp, err := relay.PollPathOf(*dir)
	if err != nil {
		return err
	}
	cfg := relay.NewConfig()
	if err := relay.WriteKey(*dir, cfg.Key); err != nil {
		return err
	}
	fmt.Fprintf(out, `New key written to %[1]s/%[2]s. Put it on the relay, then on this machine:

  cd %[1]s
  npx wrangler secret put RELAY_KEY < %[2]s
  snare up -relay https://<the Worker's address>%[3]s < %[2]s

Until both are done, polls fail and snare status says so.
`, *dir, relay.KeyFile, pp)
	return nil
}

func relayServe(args []string) error {
	fs := flag.NewFlagSet("relay serve", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "listen address")
	db := fs.String("db", "relay.db", "SQLite file for envelopes")
	urlPath := fs.String("url-path", "", "the path honey URLs start with, e.g. /api/v2/")
	pollPath := fs.String("poll-path", "", "/ and 32 hex characters")
	trust := fs.Bool("trust-proxy", false, "take the client address from the last X-Forwarded-For entry (only behind your own proxy)")
	_ = fs.Parse(args)
	cfg := relay.Config{URLPath: *urlPath, PollPath: *pollPath, Key: os.Getenv("SNARE_RELAY_KEY"), TrustProxy: *trust}
	st, err := relay.OpenStore(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	h, err := relay.NewServer(cfg, st, log)
	if err != nil {
		return fmt.Errorf("%w (the key comes from SNARE_RELAY_KEY)", err)
	}
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("relay listening", "addr", *addr, "url_path", cfg.URLPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// readRelayKey takes the relay key from SNARE_RELAY_KEY, else the first line of in.
func readRelayKey(in io.Reader) string {
	if k := strings.TrimSpace(os.Getenv("SNARE_RELAY_KEY")); k != "" {
		return k
	}
	if in == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(in, 4096))
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line)
}
