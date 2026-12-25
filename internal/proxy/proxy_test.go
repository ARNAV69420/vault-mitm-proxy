package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/ca"
	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
)

type fakeSecrets struct {
	mu          sync.Mutex
	values      map[string]string
	err         error
	invalidated atomic.Int32
}

func (f *fakeSecrets) GetSecret(_ context.Context, rule config.Rule) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	v, ok := f.values[rule.VaultPath]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (f *fakeSecrets) Invalidate(_ config.Rule) {
	f.invalidated.Add(1)
}

func TestEndToEndMITMInjectionAndPassthrough(t *testing.T) {
	authority, err := ca.GenerateEphemeral("Test MITM CA")
	if err != nil {
		t.Fatalf("GenerateEphemeral: %v", err)
	}

	// Upstream HTTPS server acting as matched target.
	var receivedAuth atomic.Value
	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		receivedAuth.Store(r.Header.Get("Authorization"))
		if r.URL.Path == "/v1/unauthorized" {
			http.Error(w, "expired", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok:"+r.URL.Path)
	}))
	defer upstream.Close()

	upstreamURL, _ := url.Parse(upstream.URL)
	upstreamHost := upstreamURL.Hostname()
	upstreamPort := upstreamURL.Port()

	// Use api.example.com (covered by httptest.NewTLSServer's cert) routed to localhost.
	matchedHost := "api.example.com"
	unmatchedHost := "plain.unmatched.test"

	rules, err := config.NewRuleSet([]config.Rule{
		{
			Host:       matchedHost,
			PathPrefix: "/v1",
			VaultPath:  "apis/matched",
			VaultField: "token",
			Header:     "Authorization",
			Format:     "Bearer %s",
		},
	})
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}

	secrets := &fakeSecrets{
		values: map[string]string{
			"apis/matched": "super-secret-token",
		},
	}

	// Proxy upstream transport trusts the httptest TLS server and dials localhost.
	upstreamTransport := upstream.Client().Transport.(*http.Transport).Clone()
	upstreamTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(upstreamHost, upstreamPort))
	}

	p, err := New(Options{
		CA:              authority,
		Rules:           rules,
		Secrets:         secrets,
		Transport:       upstreamTransport,
		UnmatchedPolicy: config.UnmatchedPassthrough,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	// Client trusts the MITM CA (for matchedHost).
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(authority.CertPEM())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: caPool,
			},
		},
	}

	// 1. Matched host + matched path -> token injected.
	resp, err := client.Get("https://" + matchedHost + "/v1/items")
	if err != nil {
		t.Fatalf("matched request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:/v1/items" {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, string(body))
	}
	if got := receivedAuth.Load().(string); got != "Bearer super-secret-token" {
		t.Fatalf("injected Authorization = %q, want %q", got, "Bearer super-secret-token")
	}

	// 2. Matched host + non-matching path -> NO token injected.
	receivedAuth.Store("")
	resp, err = client.Get("https://" + matchedHost + "/public/health")
	if err != nil {
		t.Fatalf("public path request failed: %v", err)
	}
	resp.Body.Close()
	if got := receivedAuth.Load().(string); got != "" {
		t.Fatalf("expected no Authorization on /public/health, got %q", got)
	}

	// 3. Upstream 401 -> cached secret invalidated.
	resp, err = client.Get("https://" + matchedHost + "/v1/unauthorized")
	if err != nil {
		t.Fatalf("401 request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if got := secrets.invalidated.Load(); got != 1 {
		t.Fatalf("expected 1 cache invalidation after 401, got %d", got)
	}

	// 4. Vault error -> fail closed with 502; upstream must NOT be called.
	hitsBefore := upstreamHits.Load()
	secrets.mu.Lock()
	secrets.err = errors.New("vault unavailable")
	secrets.mu.Unlock()
	resp, err = client.Get("https://" + matchedHost + "/v1/items")
	if err != nil {
		t.Fatalf("fail-closed request transport error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when Vault fails, got %d", resp.StatusCode)
	}
	if got := upstreamHits.Load(); got != hitsBefore {
		t.Fatalf("upstream should not be hit when Vault fails (before=%d, after=%d)", hitsBefore, got)
	}
	secrets.mu.Lock()
	secrets.err = nil
	secrets.mu.Unlock()

	// 5. Unmatched host with passthrough -> connects directly to upstream without MITM.
	// Using upstream's real address (127.0.0.1:port) with a client that trusts upstream's cert, NOT the MITM CA.
	passthroughClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: upstream.Client().Transport.(*http.Transport).TLSClientConfig,
		},
	}
	receivedAuth.Store("unset")
	resp, err = passthroughClient.Get(upstream.URL + "/v1/direct")
	if err != nil {
		t.Fatalf("passthrough request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("passthrough status = %d, want 200", resp.StatusCode)
	}
	if got := receivedAuth.Load().(string); got != "" {
		t.Fatalf("passthrough must not inject Authorization, got %q", got)
	}

	// 6. Unmatched host with deny policy -> 403 Forbidden.
	denyProxy, err := New(Options{
		CA:              authority,
		Rules:           rules,
		Secrets:         secrets,
		Transport:       upstreamTransport,
		UnmatchedPolicy: config.UnmatchedDeny,
	})
	if err != nil {
		t.Fatalf("deny proxy.New: %v", err)
	}
	denySrv := httptest.NewServer(denyProxy)
	defer denySrv.Close()
	denyURL, _ := url.Parse(denySrv.URL)
	denyClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(denyURL),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}
	if _, err := denyClient.Get("https://" + unmatchedHost + "/"); err == nil {
		t.Fatal("expected error for denied host, got nil")
	}
}
