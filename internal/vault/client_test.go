package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
)

func TestGetSecretKVv2CachingAndInvalidate(t *testing.T) {
	var hits atomic.Int32
	var token atomic.Value
	token.Store("tok-v1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret/data/apis/github" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Vault-Token") != "test-vault-token" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"token": token.Load().(string),
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("VAULT_TOKEN", "test-vault-token")
	c, err := New(config.VaultConfig{
		Address:  srv.URL,
		CacheTTL: config.Duration{Duration: 10 * time.Second},
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	fakeNow := time.Now()
	c.now = func() time.Time { return fakeNow }

	rule := config.Rule{
		VaultMount: "secret",
		VaultPath:  "apis/github",
		VaultField: "token",
		KVVersion:  2,
	}

	// Concurrent misses should coalesce into one Vault request.
	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	errs := make(chan error, workers)
	vals := make(chan string, workers)
	for range workers {
		go func() {
			defer wg.Done()
			v, err := c.GetSecret(context.Background(), rule)
			if err != nil {
				errs <- err
				return
			}
			vals <- v
		}()
	}
	wg.Wait()
	close(errs)
	close(vals)

	for err := range errs {
		t.Fatalf("concurrent GetSecret error: %v", err)
	}
	for v := range vals {
		if v != "tok-v1" {
			t.Fatalf("got %q, want tok-v1", v)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 Vault hit after concurrent misses, got %d", got)
	}

	// Rotate secret; cache should still return old value before TTL expires.
	token.Store("tok-v2")
	v, err := c.GetSecret(context.Background(), rule)
	if err != nil || v != "tok-v1" {
		t.Fatalf("expected cached tok-v1, got %q (err=%v)", v, err)
	}

	// Advance past TTL; should fetch new value.
	fakeNow = fakeNow.Add(11 * time.Second)
	v, err = c.GetSecret(context.Background(), rule)
	if err != nil || v != "tok-v2" {
		t.Fatalf("expected refreshed tok-v2, got %q (err=%v)", v, err)
	}

	// Rotate and explicitly invalidate; should immediately refresh.
	token.Store("tok-v3")
	c.Invalidate(rule)
	v, err = c.GetSecret(context.Background(), rule)
	if err != nil || v != "tok-v3" {
		t.Fatalf("expected invalidated refresh tok-v3, got %q (err=%v)", v, err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected 3 total Vault hits, got %d", got)
	}
}

func TestGetSecretKVv1AndAppRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["role_id"] != "my-role" || body["secret_id"] != "my-secret" {
				http.Error(w, "bad creds", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   "approle-tok",
					"lease_duration": 3600,
					"renewable":      false,
				},
			})
		case "/v1/legacy/service":
			if r.Header.Get("X-Vault-Token") != "approle-tok" {
				http.Error(w, "unauthorized", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"api_key": "k-123",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("TEST_ROLE_ID", "my-role")
	t.Setenv("TEST_SECRET_ID", "my-secret")

	cfg := config.VaultConfig{
		Address: srv.URL,
		AppRole: &config.AppRoleConfig{
			MountPath:   "approle",
			RoleIDEnv:   "TEST_ROLE_ID",
			SecretIDEnv: "TEST_SECRET_ID",
		},
	}

	c, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Authenticate(context.Background(), cfg); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	val, err := c.GetSecret(context.Background(), config.Rule{
		VaultMount: "legacy",
		VaultPath:  "service",
		VaultField: "api_key",
		KVVersion:  1,
	})
	if err != nil {
		t.Fatalf("GetSecret KVv1: %v", err)
	}
	if val != "k-123" {
		t.Fatalf("got %q, want k-123", val)
	}
}
