package ptyrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// Options configures launching a command inside a PTY.
type Options struct {
	Args   []string
	Env    []string
	Stdin  *os.File
	Stdout *os.File
}

// EnvOptions configures child environment construction from the parent environment.
type EnvOptions struct {
	ParentEnv  []string
	ProxyURL   string
	CACertPath string
	StripKeys  []string
}

// BuildEnv returns a copy of ParentEnv with proxy and CA variables set and
// any keys in StripKeys removed. Duplicate entries for overridden keys are removed.
func BuildEnv(opts EnvOptions) []string {
	strip := make(map[string]struct{}, len(opts.StripKeys))
	for _, k := range opts.StripKeys {
		if k != "" {
			strip[k] = struct{}{}
		}
	}

	overrides := map[string]string{
		"HTTPS_PROXY": opts.ProxyURL,
		"https_proxy": opts.ProxyURL,
		"HTTP_PROXY":  opts.ProxyURL,
		"http_proxy":  opts.ProxyURL,
	}
	if opts.CACertPath != "" {
		overrides["SSL_CERT_FILE"] = opts.CACertPath
		overrides["REQUESTS_CA_BUNDLE"] = opts.CACertPath
		overrides["CURL_CA_BUNDLE"] = opts.CACertPath
		overrides["NODE_EXTRA_CA_CERTS"] = opts.CACertPath
		overrides["GIT_SSL_CAINFO"] = opts.CACertPath
	}

	out := make([]string, 0, len(opts.ParentEnv)+len(overrides))
	for _, entry := range opts.ParentEnv {
		key, _, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			out = append(out, entry)
			continue
		}
		if _, drop := strip[key]; drop {
			continue
		}
		if _, replace := overrides[key]; replace {
			continue
		}
		out = append(out, entry)
	}

	// Append overrides in deterministic order so tests and logs stay predictable.
	overrideOrder := []string{
		"HTTPS_PROXY",
		"https_proxy",
		"HTTP_PROXY",
		"http_proxy",
		"SSL_CERT_FILE",
		"REQUESTS_CA_BUNDLE",
		"CURL_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS",
		"GIT_SSL_CAINFO",
	}
	for _, k := range overrideOrder {
		if v, ok := overrides[k]; ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// ProxyURLFromListenAddr converts a bound TCP listener address into a client-usable
// HTTP proxy URL (mapping wildcard bind addresses like 0.0.0.0 or :: to loopback).
func ProxyURLFromListenAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("parse listen address %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::", "[::]":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

// Run executes opts.Args inside a newly allocated PTY, wiring stdin/stdout and
// resizing when stdin is a terminal. It returns the child process exit code.
func Run(ctx context.Context, opts Options) (int, error) {
	if len(opts.Args) == 0 {
		return 1, errors.New("command is required")
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}

	cmd := exec.CommandContext(ctx, opts.Args[0], opts.Args[1:]...)
	cmd.Env = opts.Env

	var (
		ptmx *os.File
		err  error
	)

	stdinFd := int(stdin.Fd())
	isTTY := term.IsTerminal(stdinFd)

	if isTTY {
		ptmx, err = pty.Start(cmd)
		if err != nil {
			return 1, fmt.Errorf("start command in PTY: %w", err)
		}
		_ = pty.InheritSize(stdin, ptmx)
	} else {
		ptmx, err = pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
		if err != nil {
			return 1, fmt.Errorf("start command in PTY: %w", err)
		}
	}
	defer func() { _ = ptmx.Close() }()

	// Keep PTY dimensions in sync with the parent terminal.
	var winchCh chan os.Signal
	if isTTY {
		winchCh = make(chan os.Signal, 1)
		signal.Notify(winchCh, syscall.SIGWINCH)
		defer signal.Stop(winchCh)
		go func() {
			for range winchCh {
				_ = pty.InheritSize(stdin, ptmx)
			}
		}()

		oldState, err := term.MakeRaw(stdinFd)
		if err == nil {
			defer func() { _ = term.Restore(stdinFd, oldState) }()
		}
	}

	// Forward termination signals to the child. When stdin is raw, Ctrl-C goes
	// straight into the PTY as byte 0x03 so the child receives SIGINT normally.
	sigCh := make(chan os.Signal, 2)
	if isTTY {
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGHUP)
	} else {
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	}
	defer signal.Stop(sigCh)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	// Copy child PTY output -> stdout and wait until drained before returning.
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		_, _ = io.Copy(stdout, ptmx)
	}()

	// Copy stdin -> child PTY. Do not block waiting on stdin when the child exits,
	// because a blocking read on os.Stdin cannot be interrupted without closing it.
	go func() {
		_, _ = io.Copy(ptmx, stdin)
	}()

	waitErr := cmd.Wait()
	// Close the master end if needed only after cmd.Wait; wait for remaining output first.
	<-outDone

	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, waitErr
}
