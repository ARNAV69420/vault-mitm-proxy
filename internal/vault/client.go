package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/ARNAV69420/vault-mitm-proxy/internal/config"
)

type cacheKey struct {
	mount     string
	path      string
	field     string
	kvVersion int
}

type cacheEntry struct {
	value     string
	expiresAt time.Time
}

// Client reads secrets from HashiCorp Vault (KV v1 or v2) with a TTL cache
// and optional AppRole authentication.
type Client struct {
	api        *api.Client
	defaultTTL time.Duration
	now        func() time.Time
	logger     *slog.Logger

	mu      sync.RWMutex
	cache   map[cacheKey]cacheEntry
	keyLock sync.Map // map[cacheKey]*sync.Mutex to coalesce concurrent misses per key
}

// New creates a Vault client using config values and standard VAULT_* env vars.
func New(cfg config.VaultConfig, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}
	apiCfg := api.DefaultConfig()
	if err := apiCfg.ReadEnvironment(); err != nil {
		return nil, fmt.Errorf("read Vault environment: %w", err)
	}
	if cfg.Address != "" {
		apiCfg.Address = cfg.Address
	}
	if apiCfg.Address == "" {
		return nil, errors.New("Vault address is required (set VAULT_ADDR or vault.address)")
	}

	vc, err := api.NewClient(apiCfg)
	if err != nil {
		return nil, fmt.Errorf("create Vault client: %w", err)
	}
	if cfg.Namespace != "" {
		vc.SetNamespace(cfg.Namespace)
	}

	ttl := cfg.CacheTTL.Duration
	if ttl == 0 {
		ttl = 5 * time.Minute
	}

	return &Client{
		api:        vc,
		defaultTTL: ttl,
		now:        time.Now,
		logger:     logger,
		cache:      make(map[cacheKey]cacheEntry),
	}, nil
}

// Authenticate ensures the Vault client holds a token.
// If VAULT_TOKEN is already set, it is kept; otherwise, if AppRole is configured,
// it logs in via AppRole and stores the issued client token.
func (c *Client) Authenticate(ctx context.Context, cfg config.VaultConfig) error {
	if c.api.Token() != "" {
		return nil
	}
	if cfg.AppRole == nil {
		return errors.New("no Vault authentication configured (set VAULT_TOKEN or vault.approle)")
	}

	roleID, err := readCredential(cfg.AppRole.RoleIDEnv, cfg.AppRole.RoleIDFile, "role_id")
	if err != nil {
		return err
	}
	secretID, err := readCredential(cfg.AppRole.SecretIDEnv, cfg.AppRole.SecretIDFile, "secret_id")
	if err != nil {
		return err
	}

	mount := strings.Trim(strings.TrimSpace(cfg.AppRole.MountPath), "/")
	if mount == "" {
		mount = "approle"
	}
	loginPath := fmt.Sprintf("auth/%s/login", mount)

	secret, err := c.api.Logical().WriteWithContext(ctx, loginPath, map[string]any{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return fmt.Errorf("vault approle login at %q: %w", loginPath, err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return fmt.Errorf("vault approle login at %q returned empty client token", loginPath)
	}
	c.api.SetToken(secret.Auth.ClientToken)
	c.logger.Info("authenticated to Vault via AppRole",
		"mount", mount,
		"lease_duration_s", secret.Auth.LeaseDuration,
		"renewable", secret.Auth.Renewable,
	)
	return nil
}

// StartTokenRenewer renews the current Vault client token periodically in the background.
// Callers should cancel ctx on shutdown. It is a no-op if the token is non-renewable.
func (c *Client) StartTokenRenewer(ctx context.Context) error {
	secret, err := c.api.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		return fmt.Errorf("lookup self token: %w", err)
	}
	renewable, _ := secret.Data["renewable"].(bool)
	if !renewable {
		c.logger.Debug("Vault token is non-renewable; skipping background renewer")
		return nil
	}

	go func() {
		for {
			renewed, err := c.api.Auth().Token().RenewSelfWithContext(ctx, 0)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				c.logger.Error("failed to renew Vault token; retrying", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
					continue
				}
			}
			wait := time.Minute
			if renewed != nil && renewed.Auth != nil && renewed.Auth.LeaseDuration > 0 {
				wait = time.Duration(renewed.Auth.LeaseDuration) * time.Second / 2
				if wait < 10*time.Second {
					wait = 10 * time.Second
				}
			}
			c.logger.Debug("renewed Vault token", "next_renewal_in", wait.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
	return nil
}

// GetSecret returns the secret value for rule, serving from the in-memory TTL cache
// when fresh and fetching from Vault on cache miss or expiry.
func (c *Client) GetSecret(ctx context.Context, rule config.Rule) (string, error) {
	key := keyForRule(rule)
	ttl := rule.CacheTTL.Duration
	if ttl == 0 {
		ttl = c.defaultTTL
	}

	if ttl > 0 {
		if val, ok := c.getCached(key); ok {
			return val, nil
		}
	}

	// Coalesce concurrent cache misses for the same secret key.
	lockAny, _ := c.keyLock.LoadOrStore(key, &sync.Mutex{})
	mu := lockAny.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	if ttl > 0 {
		if val, ok := c.getCached(key); ok {
			return val, nil
		}
	}

	val, err := c.fetchSecret(ctx, key)
	if err != nil {
		return "", err
	}

	if ttl > 0 {
		c.mu.Lock()
		c.cache[key] = cacheEntry{
			value:     val,
			expiresAt: c.now().Add(ttl),
		}
		c.mu.Unlock()
	}
	return val, nil
}

// Invalidate removes the cached secret for rule so the next lookup refreshes from Vault.
func (c *Client) Invalidate(rule config.Rule) {
	key := keyForRule(rule)
	c.mu.Lock()
	delete(c.cache, key)
	c.mu.Unlock()
}

func (c *Client) getCached(key cacheKey) (string, bool) {
	c.mu.RLock()
	entry, ok := c.cache[key]
	c.mu.RUnlock()
	if !ok {
		return "", false
	}
	if !c.now().Before(entry.expiresAt) {
		return "", false
	}
	return entry.value, true
}

func (c *Client) fetchSecret(ctx context.Context, key cacheKey) (string, error) {
	var data map[string]any

	switch key.kvVersion {
	case 1:
		secret, err := c.api.KVv1(key.mount).Get(ctx, key.path)
		if err != nil {
			return "", fmt.Errorf("read Vault KVv1 %s/%s: %w", key.mount, key.path, err)
		}
		if secret == nil || secret.Data == nil {
			return "", fmt.Errorf("Vault KVv1 secret %s/%s not found", key.mount, key.path)
		}
		data = secret.Data
	default:
		secret, err := c.api.KVv2(key.mount).Get(ctx, key.path)
		if err != nil {
			return "", fmt.Errorf("read Vault KVv2 %s/%s: %w", key.mount, key.path, err)
		}
		if secret == nil || secret.Data == nil {
			return "", fmt.Errorf("Vault KVv2 secret %s/%s not found", key.mount, key.path)
		}
		data = secret.Data
	}

	raw, ok := data[key.field]
	if !ok {
		return "", fmt.Errorf("field %q missing in Vault secret %s/%s", key.field, key.mount, key.path)
	}
	val, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("field %q in Vault secret %s/%s is %T, want string", key.field, key.mount, key.path, raw)
	}
	if val == "" {
		return "", fmt.Errorf("field %q in Vault secret %s/%s is empty", key.field, key.mount, key.path)
	}
	return val, nil
}

func keyForRule(rule config.Rule) cacheKey {
	kv := rule.KVVersion
	if kv == 0 {
		kv = 2
	}
	mount := rule.VaultMount
	if mount == "" {
		mount = "secret"
	}
	field := rule.VaultField
	if field == "" {
		field = "token"
	}
	return cacheKey{
		mount:     strings.Trim(mount, "/"),
		path:      strings.Trim(rule.VaultPath, "/"),
		field:     field,
		kvVersion: kv,
	}
}

func readCredential(envName, filePath, label string) (string, error) {
	if envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v, nil
		}
	}
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read Vault %s file %q: %w", label, filePath, err)
		}
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
	}
	return "", fmt.Errorf("Vault %s not found in env %q or file %q", label, envName, filePath)
}
