package main

// artex-honeypot: a research honeypot that imitates an exposed ARTEX
// (AI-driven offensive agent platform) web console and logs what visitors do.
// It never executes anything a visitor sends: "commands" go to a pure-Go
// shell emulator (shell_*.go) that only manipulates strings in memory.

import (
	"context"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetOutput(os.Stderr)
	cfg := loadConfig()
	st := loadState(cfg.StateDir)
	hp := newHoneypot(cfg, st, newEventLog(cfg))
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           hp.capture(hp.handler()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen %s: %v", cfg.Listen, err)
		}
	}()
	log.Printf("artex-honeypot listening on %s (auth=%s, version=%s, loot=%v, log=%s)",
		cfg.Listen, cfg.AuthMode, cfg.Version, hp.loot.enabled(), cfg.LogFile)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	hp.log.Close()
}
