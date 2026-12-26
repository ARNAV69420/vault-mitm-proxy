package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/ca"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/proxy"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/ptyrun"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/vault"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "x" || os.Args[1] == "exec") {
		code := runExecCLI(os.Args[2:])
		os.Exit(code)
	}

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

func runExecCLI(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	configPath := fs.String("config", "config.yaml", "path to YAML configuration file")
	listenAddr := fs.String("listen", "127.0.0.1:0", "address to bind the ephemeral proxy listener")
	logLevel := fs.String("log-level", "error", "log level: debug, info, warn, error")
	logFile := fs.String("log-file", "", "optional file path for proxy logs (keeps PTY output clean)")
	noRenew := fs.Bool("no-renew", false, "disable background Vault token renewal")
	keepVaultEnv := fs.Bool("keep-vault-env", false, "forward VAULT_TOKEN and AppRole credential env vars to the child process")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s x [flags] -- <command> [args...]\n", os.Args[0])
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "error: missing command after '--'")
		fs.Usage()
		return 2
	}

	logOut := os.Stderr
	var closeLog func() error
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: open log file %q: %v\n", *logFile, err)
			return 1
		}
		logOut = f
		closeLog = f.Close
	}
	if closeLog != nil {
		defer func() { _ = closeLog() }()
	}

	logger := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{
		Level: parseLogLevel(*logLevel),
	}))

	code, err := runExec(*configPath, *listenAddr, *noRenew, *keepVaultEnv, cmdArgs, logger)
	if err != nil {
		logger.Error("exec failed", "err", err)
		if *logFile != "" {
			fmt.Fprintf(os.Stderr, "vault-mitm-proxy: %v\n", err)
		}
		return 1
	}
	return code
}

func run(configPath string, noRenew bool, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, srv, err := setupServer(ctx, configPath, "", noRenew, logger)
	if err != nil {
		return err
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

func runExec(configPath, listenOverride string, noRenew, keepVaultEnv bool, cmdArgs []string, logger *slog.Logger) (int, error) {
	// Cancel proxy background tasks (e.g., Vault token renewal) when the child exits.
	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	defer cancelProxy()

	cfg, srv, err := setupServer(proxyCtx, configPath, listenOverride, noRenew, logger)
	if err != nil {
		return 1, err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return 1, fmt.Errorf("listen on %q: %w", cfg.ListenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	proxyURL, err := ptyrun.ProxyURLFromListenAddr(ln.Addr().String())
	if err != nil {
		return 1, err
	}

	absCACert, err := filepath.Abs(cfg.CA.CertPath)
	if err != nil {
		return 1, fmt.Errorf("resolve CA cert path %q: %w", cfg.CA.CertPath, err)
	}

	serveErrCh := make(chan error, 1)
	go func() {
		logger.Info("starting ephemeral proxy for PTY command",
			"listen", ln.Addr().String(),
			"proxy_url", proxyURL,
			"command", cmdArgs[0],
		)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()

	var stripKeys []string
	if !keepVaultEnv {
		stripKeys = []string{"VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID"}
		if cfg.Vault.AppRole != nil {
			if cfg.Vault.AppRole.RoleIDEnv != "" {
				stripKeys = append(stripKeys, cfg.Vault.AppRole.RoleIDEnv)
			}
			if cfg.Vault.AppRole.SecretIDEnv != "" {
				stripKeys = append(stripKeys, cfg.Vault.AppRole.SecretIDEnv)
			}
		}
	}

	childEnv := ptyrun.BuildEnv(ptyrun.EnvOptions{
		ParentEnv:  os.Environ(),
		ProxyURL:   proxyURL,
		CACertPath: absCACert,
		StripKeys:  stripKeys,
	})

	exitCode, runErr := ptyrun.Run(context.Background(), ptyrun.Options{
		Args:   cmdArgs,
		Env:    childEnv,
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
	})

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)
	<-serveErrCh

	return exitCode, runErr
}

func setupServer(ctx context.Context, configPath, listenOverride string, noRenew bool, logger *slog.Logger) (*config.Config, *http.Server, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, err
	}
	if listenOverride != "" {
		cfg.ListenAddr = listenOverride
	}

	rules, err := config.NewRuleSet(cfg.Rules)
	if err != nil {
		return nil, nil, err
	}

	authority, err := ca.Load(cfg.CA.CertPath, cfg.CA.KeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA (run with -init-ca to generate one): %w", err)
	}

	vc, err := vault.New(cfg.Vault, logger)
	if err != nil {
		return nil, nil, err
	}
	if err := vc.Authenticate(ctx, cfg.Vault); err != nil {
		return nil, nil, err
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
		return nil, nil, err
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return cfg, srv, nil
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
