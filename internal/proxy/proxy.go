package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/ca"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
)

// SecretReader fetches a secret string from Vault for the given rule.
type SecretReader interface {
	GetSecret(ctx context.Context, rule config.Rule) (string, error)
	Invalidate(rule config.Rule)
}

// Options configures the MITM proxy.
type Options struct {
	CA               *ca.Authority
	Rules            *config.RuleSet
	Secrets          SecretReader
	Transport        http.RoundTripper
	UnmatchedPolicy  config.UnmatchedPolicy
	Logger           *slog.Logger
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
}

// Proxy is an HTTP/HTTPS MITM proxy that injects Vault-backed auth headers
// into requests matching configured host/path rules.
type Proxy struct {
	ca               *ca.Authority
	rules            *config.RuleSet
	secrets          SecretReader
	transport        http.RoundTripper
	unmatchedPolicy  config.UnmatchedPolicy
	logger           *slog.Logger
	handshakeTimeout time.Duration
	dialTimeout      time.Duration
}

// New constructs a Proxy from opts.
func New(opts Options) (*Proxy, error) {
	if opts.CA == nil {
		return nil, errors.New("CA authority is required")
	}
	if opts.Rules == nil {
		return nil, errors.New("rule set is required")
	}
	if opts.Secrets == nil {
		return nil, errors.New("secret reader is required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	transport := opts.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	policy := opts.UnmatchedPolicy
	if policy == "" {
		policy = config.UnmatchedPassthrough
	}
	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 10 * time.Second
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	return &Proxy{
		ca:               opts.CA,
		rules:            opts.Rules,
		secrets:          opts.Secrets,
		transport:        transport,
		unmatchedPolicy:  policy,
		logger:           logger,
		handshakeTimeout: handshakeTimeout,
		dialTimeout:      dialTimeout,
	}, nil
}

// ServeHTTP handles both CONNECT tunnels (HTTPS) and plain HTTP proxy requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.Host
	host := config.NormalizeHost(targetAddr)
	if host == "" {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(host, "443")
	}

	// Only MITM hosts that have at least one matching rule.
	if !p.rules.MatchesHost(host) {
		if p.unmatchedPolicy == config.UnmatchedDeny {
			p.logger.Warn("CONNECT denied by policy", "host", host)
			http.Error(w, "host not allowed by proxy policy", http.StatusForbidden)
			return
		}
		p.handleTunnelPassthrough(w, r, targetAddr, host)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		p.logger.Error("hijack failed", "host", host, "err", err)
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Acknowledge the tunnel so the client starts its TLS ClientHello.
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		p.logger.Debug("write 200 Connection Established failed", "host", host, "err", err)
		return
	}

	leafCert, err := p.ca.CertificateForHost(host)
	if err != nil {
		p.logger.Error("mint leaf cert failed", "host", host, "err", err)
		return
	}

	// Wrap any bytes the client may have already buffered alongside CONNECT.
	var rawConn net.Conn = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		rawConn = &bufferedConn{Conn: clientConn, r: clientBuf.Reader}
	}

	tlsConn := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
		// Pin ALPN to http/1.1 inside the tunnel since we parse requests with http.ReadRequest.
		NextProtos: []string{"http/1.1"},
	})
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(p.handshakeTimeout))
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		p.logger.Debug("client TLS handshake failed", "host", host, "err", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	p.serveInterceptedConn(r.Context(), tlsConn, host, targetAddr)
}

func (p *Proxy) serveInterceptedConn(ctx context.Context, conn net.Conn, connectHost, targetAddr string) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				p.logger.Debug("read intercepted request failed", "host", connectHost, "err", err)
			}
			return
		}

		// Prevent host-header smuggling: always compare against the CONNECT target host.
		reqHost := config.NormalizeHost(req.Host)
		if reqHost != "" && reqHost != connectHost {
			p.logger.Warn("rejected mismatched Host header inside CONNECT tunnel",
				"connect_host", connectHost, "request_host", reqHost)
			writeSimpleResponse(conn, req, http.StatusMisdirectedRequest, "Host header does not match CONNECT target\n")
			return
		}

		outReq := req.Clone(ctx)
		outReq.RequestURI = ""
		outReq.URL.Scheme = "https"
		outReq.URL.Host = targetAddr
		outReq.Host = req.Host
		if outReq.Host == "" {
			outReq.Host = targetAddr
		}
		stripHopByHopHeaders(outReq.Header)
		stripProxyHeaders(outReq.Header)

		// Inject secret if a rule matches both host and path.
		matchedRule, injected, err := p.injectAuth(ctx, outReq, connectHost)
		if err != nil {
			p.logger.Error("failed to resolve secret for request",
				"host", connectHost, "path", outReq.URL.Path, "err", err)
			// Fail closed: never forward a matched request without its required auth header.
			writeSimpleResponse(conn, req, http.StatusBadGateway, "proxy failed to retrieve auth token\n")
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return
		}

		resp, err := p.transport.RoundTrip(outReq)
		if err != nil {
			p.logger.Error("upstream round trip failed",
				"host", connectHost, "path", outReq.URL.Path, "err", err)
			writeSimpleResponse(conn, req, http.StatusBadGateway, "upstream request failed\n")
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return
		}

		// Evict cached token on 401 so the next request refreshes from Vault.
		// We do not auto-retry here to avoid duplicating non-idempotent requests.
		if injected && resp.StatusCode == http.StatusUnauthorized && matchedRule != nil {
			p.logger.Warn("upstream returned 401; invalidating cached Vault secret",
				"host", connectHost, "vault_path", matchedRule.VaultPath)
			p.secrets.Invalidate(*matchedRule)
		}

		clientWantsClose := req.Close || resp.Close
		stripHopByHopHeaders(resp.Header)
		if clientWantsClose {
			resp.Close = true
		}

		if err := resp.Write(conn); err != nil {
			_ = resp.Body.Close()
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return
		}
		_ = resp.Body.Close()
		if req.Body != nil {
			_ = req.Body.Close()
		}

		if clientWantsClose {
			return
		}
	}
}

func (p *Proxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(w, "proxy requires an absolute URL", http.StatusBadRequest)
		return
	}
	host := config.NormalizeHost(r.URL.Host)
	if host == "" {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}

	if !p.rules.MatchesHost(host) && p.unmatchedPolicy == config.UnmatchedDeny {
		p.logger.Warn("HTTP request denied by policy", "host", host)
		http.Error(w, "host not allowed by proxy policy", http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)
	stripProxyHeaders(outReq.Header)

	matchedRule, injected, err := p.injectAuth(r.Context(), outReq, host)
	if err != nil {
		p.logger.Error("failed to resolve secret for HTTP request",
			"host", host, "path", outReq.URL.Path, "err", err)
		http.Error(w, "proxy failed to retrieve auth token", http.StatusBadGateway)
		return
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		p.logger.Error("upstream HTTP round trip failed",
			"host", host, "path", outReq.URL.Path, "err", err)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if injected && resp.StatusCode == http.StatusUnauthorized && matchedRule != nil {
		p.logger.Warn("upstream returned 401; invalidating cached Vault secret",
			"host", host, "vault_path", matchedRule.VaultPath)
		p.secrets.Invalidate(*matchedRule)
	}

	stripHopByHopHeaders(resp.Header)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) handleTunnelPassthrough(w http.ResponseWriter, r *http.Request, targetAddr, host string) {
	dialer := net.Dialer{Timeout: p.dialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		p.logger.Debug("passthrough dial failed", "host", host, "err", err)
		http.Error(w, "failed to connect to upstream host", http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		p.logger.Error("passthrough hijack failed", "host", host, "err", err)
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	var src io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		src = io.MultiReader(clientBuf.Reader, clientConn)
	}

	p.logger.Debug("passthrough tunnel established", "host", host)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamConn, src)
		closeWrite(upstreamConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		closeWrite(clientConn)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (p *Proxy) injectAuth(ctx context.Context, req *http.Request, host string) (*config.Rule, bool, error) {
	rule, ok := p.rules.Match(host, req.URL.Path)
	if !ok {
		return nil, false, nil
	}
	if rule.OnlyIfMissing && req.Header.Get(rule.Header) != "" {
		return &rule, false, nil
	}

	secret, err := p.secrets.GetSecret(ctx, rule)
	if err != nil {
		return &rule, false, err
	}
	if secret == "" {
		return &rule, false, fmt.Errorf("vault secret at %q field %q is empty", rule.VaultPath, rule.VaultField)
	}

	value := secret
	if rule.Format != "" {
		value = fmt.Sprintf(rule.Format, secret)
	}
	req.Header.Set(rule.Header, value)

	// Log metadata only — never log secret or header values.
	p.logger.Info("injected auth header",
		"host", host,
		"method", req.Method,
		"path", req.URL.Path,
		"header", rule.Header,
		"vault_path", rule.VaultPath,
	)
	return &rule, true, nil
}

func writeSimpleResponse(conn net.Conn, req *http.Request, status int, body string) {
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		ProtoMajor:    1,
		ProtoMinor:    1,
		Proto:         "HTTP/1.1",
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
		Request:       req,
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	_ = resp.Write(conn)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if c := h.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func stripProxyHeaders(h http.Header) {
	h.Del("Proxy-Connection")
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
