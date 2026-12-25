package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/ca"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/proxy"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/vault"
)

func main() {
	var (
		configPath = flag.String("config", "config.yaml", "path to YAML configuration file")
		initCA     = flag.Bool("init-ca", false, "generate a new local CA certificate and key, then exit")
		caCertPath = flag.String("ca-cert", "./certs/ca.crt", "CA certificate output path (used with -init-ca)")
		caKeyPath  = flag.String("ca-key", "./certs/ca.key", "CA private key output path (used with -init-ca)")
		caCN       = flag.String("ca-cn", "Vault MITM Proxy Local CA", "CA Common Name (used with -init-ca)")
		caValid    = flag.Duration("ca-valid", 365*24*time.Hour, "CA validity duration (used with -init-ca)")
		logLevel   = flag.String("log-level", "info", "log level: debug, info, warn, error")
		noRenew    = flag.Bool("no-renew", false, "disable background Vault token renewal")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLogLevel(*logLevel),
	}))

	if *initCA {
		if err := ca.Generate(*caCertPath, *caKeyPath, *caCN, *caValid); err != nil {
			logger.Error("failed to generate CA", "err", err)
			os.Exit(1)
		}
		logger.Info("generated local CA", "cert", *caCertPath, "key", *caKeyPath)
		return
	}

	if err := run(*configPath, *noRenew, logger); err != nil {
		logger.Error("proxy exited with error", "err", err)
		os.Exit(1)
	}
}

func run(configPath string, noRenew bool, logger *slog.Logger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	rules, err := config.NewRuleSet(cfg.Rules)
	if err != nil {
		return err
	}

	authority, err := ca.Load(cfg.CA.CertPath, cfg.CA.KeyPath)
	if err != nil {
		return fmt.Errorf("load CA (run with -init-ca to generate one): %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	vc, err := vault.New(cfg.Vault, logger)
	if err != nil {
		return err
	}
	if err := vc.Authenticate(ctx, cfg.Vault); err != nil {
		return err
	}
	if !noRenew {
		if err := vc.StartTokenRenewer(ctx); err != nil {
			logger.Warn("could not start Vault token renewer", "err", err)
		}
	}

	p, err := proxy.New(proxy.Options{
		CA:              authority,
		Rules:           rules,
		Secrets:         vc,
		UnmatchedPolicy: cfg.UnmatchedPolicy,
		Logger:          logger,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting vault-mitm-proxy",
			"listen", cfg.ListenAddr,
			"rules", len(cfg.Rules),
			"unmatched_policy", cfg.UnmatchedPolicy,
			"ca_cert", cfg.CA.CertPath,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func parseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
