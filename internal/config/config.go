package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// UnmatchedPolicy controls how the proxy handles hosts that match no rule.
type UnmatchedPolicy string

const (
	// UnmatchedPassthrough tunnels CONNECT requests without TLS interception.
	UnmatchedPassthrough UnmatchedPolicy = "passthrough"
	// UnmatchedDeny rejects requests to hosts that have no matching rule.
	UnmatchedDeny UnmatchedPolicy = "deny"
)

// Duration wraps time.Duration so YAML accepts strings like "5m" or "30s".
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw) == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// Config is the top-level YAML configuration for vault-mitm-proxy.
type Config struct {
	ListenAddr      string          `yaml:"listen_addr"`
	UnmatchedPolicy UnmatchedPolicy `yaml:"unmatched_policy"`
	CA              CAConfig        `yaml:"ca"`
	Vault           VaultConfig     `yaml:"vault"`
	Rules           []Rule          `yaml:"rules"`
}

// CAConfig configures the local MITM certificate authority.
type CAConfig struct {
	CertPath string `yaml:"cert_path"`
	KeyPath  string `yaml:"key_path"`
}

// VaultConfig configures connectivity and caching for HashiCorp Vault.
type VaultConfig struct {
	// Address overrides VAULT_ADDR when non-empty.
	Address string `yaml:"address"`
	// Namespace overrides VAULT_NAMESPACE when non-empty (Vault Enterprise / HCP).
	Namespace string `yaml:"namespace"`
	// DefaultMount is the KV secrets engine mount used when a rule omits vault_mount.
	DefaultMount string `yaml:"default_mount"`
	// DefaultKVVersion is 1 or 2 (defaults to 2).
	DefaultKVVersion int `yaml:"default_kv_version"`
	// CacheTTL controls how long secrets are cached in memory (default 5m).
	CacheTTL Duration `yaml:"cache_ttl"`
	// AppRole configures optional AppRole authentication when VAULT_TOKEN is not used.
	AppRole *AppRoleConfig `yaml:"approle"`
}

// AppRoleConfig configures Vault AppRole login.
type AppRoleConfig struct {
	MountPath    string `yaml:"mount_path"`
	RoleIDEnv    string `yaml:"role_id_env"`
	SecretIDEnv  string `yaml:"secret_id_env"`
	RoleIDFile   string `yaml:"role_id_file"`
	SecretIDFile string `yaml:"secret_id_file"`
}

// Rule maps an upstream host (and optional path prefix) to a Vault secret and header.
type Rule struct {
	Host          string   `yaml:"host"`
	PathPrefix    string   `yaml:"path_prefix"`
	VaultMount    string   `yaml:"vault_mount"`
	VaultPath     string   `yaml:"vault_path"`
	VaultField    string   `yaml:"vault_field"`
	KVVersion     int      `yaml:"kv_version"`
	Header        string   `yaml:"header"`
	Format        string   `yaml:"format"`
	OnlyIfMissing bool     `yaml:"only_if_missing"`
	CacheTTL      Duration `yaml:"cache_ttl"`

	normalizedHost   string
	isWildcard       bool
	wildcardSuffix   string
	normalizedPrefix string
}

// RuleSet holds validated rules sorted from most specific to least specific.
type RuleSet struct {
	rules []Rule
}

// Load reads, defaults, and validates a YAML configuration file.
func Load(filename string) (*Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", filename, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", filename, err)
	}
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8080"
	}
	if c.UnmatchedPolicy == "" {
		c.UnmatchedPolicy = UnmatchedPassthrough
	}
	if c.UnmatchedPolicy != UnmatchedPassthrough && c.UnmatchedPolicy != UnmatchedDeny {
		return fmt.Errorf("invalid unmatched_policy %q (must be %q or %q)",
			c.UnmatchedPolicy, UnmatchedPassthrough, UnmatchedDeny)
	}
	if c.CA.CertPath == "" {
		c.CA.CertPath = "./certs/ca.crt"
	}
	if c.CA.KeyPath == "" {
		c.CA.KeyPath = "./certs/ca.key"
	}
	if c.Vault.DefaultMount == "" {
		c.Vault.DefaultMount = "secret"
	}
	if c.Vault.DefaultKVVersion == 0 {
		c.Vault.DefaultKVVersion = 2
	}
	if c.Vault.DefaultKVVersion != 1 && c.Vault.DefaultKVVersion != 2 {
		return fmt.Errorf("vault.default_kv_version must be 1 or 2, got %d", c.Vault.DefaultKVVersion)
	}
	if c.Vault.CacheTTL.Duration == 0 {
		c.Vault.CacheTTL.Duration = 5 * time.Minute
	}
	if c.Vault.CacheTTL.Duration < 0 {
		return errors.New("vault.cache_ttl must be non-negative")
	}
	if c.Vault.AppRole != nil {
		if c.Vault.AppRole.MountPath == "" {
			c.Vault.AppRole.MountPath = "approle"
		}
		hasRole := c.Vault.AppRole.RoleIDEnv != "" || c.Vault.AppRole.RoleIDFile != ""
		hasSecret := c.Vault.AppRole.SecretIDEnv != "" || c.Vault.AppRole.SecretIDFile != ""
		if !hasRole || !hasSecret {
			return errors.New("vault.approle requires both role_id (env or file) and secret_id (env or file)")
		}
	}
	if len(c.Rules) == 0 {
		return errors.New("config must define at least one rule")
	}

	for i := range c.Rules {
		r := &c.Rules[i]
		if r.VaultMount == "" {
			r.VaultMount = c.Vault.DefaultMount
		}
		if r.KVVersion == 0 {
			r.KVVersion = c.Vault.DefaultKVVersion
		}
		if r.VaultField == "" {
			r.VaultField = "token"
		}
		if r.Header == "" {
			r.Header = "Authorization"
		}
		if r.Format == "" {
			if strings.EqualFold(r.Header, "Authorization") {
				r.Format = "Bearer %s"
			} else {
				r.Format = "%s"
			}
		}
		if r.CacheTTL.Duration == 0 {
			r.CacheTTL = c.Vault.CacheTTL
		}
	}

	_, err := NewRuleSet(c.Rules)
	return err
}

// NewRuleSet validates rules and orders them by specificity (exact host over
// wildcard, longer wildcard suffix over shorter, longer path prefix over shorter).
func NewRuleSet(rules []Rule) (*RuleSet, error) {
	compiled := make([]Rule, 0, len(rules))
	for i, r := range rules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule[%d] (%q): %w", i, r.Host, err)
		}
		compiled = append(compiled, cr)
	}

	sort.SliceStable(compiled, func(i, j int) bool {
		a, b := compiled[i], compiled[j]
		if a.isWildcard != b.isWildcard {
			return !a.isWildcard
		}
		if len(a.normalizedHost) != len(b.normalizedHost) {
			return len(a.normalizedHost) > len(b.normalizedHost)
		}
		return len(a.normalizedPrefix) > len(b.normalizedPrefix)
	})

	return &RuleSet{rules: compiled}, nil
}

func compileRule(r Rule) (Rule, error) {
	host := NormalizeHost(r.Host)
	if host == "" {
		return Rule{}, errors.New("host is required")
	}
	if strings.Contains(host, "*") {
		if !strings.HasPrefix(host, "*.") || strings.Count(host, "*") != 1 {
			return Rule{}, fmt.Errorf("invalid wildcard host %q (only leading '*.' is allowed)", r.Host)
		}
		suffix := strings.TrimPrefix(host, "*.")
		if suffix == "" || !strings.Contains(suffix, ".") {
			return Rule{}, fmt.Errorf("wildcard host %q is too broad (must include a domain and TLD)", r.Host)
		}
		r.isWildcard = true
		r.wildcardSuffix = "." + suffix
	}
	r.normalizedHost = host

	prefix := strings.TrimSpace(r.PathPrefix)
	if prefix == "" {
		prefix = "/"
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	prefix = path.Clean(prefix)
	r.normalizedPrefix = prefix

	if strings.TrimSpace(r.VaultPath) == "" {
		return Rule{}, errors.New("vault_path is required")
	}
	r.VaultMount = strings.Trim(strings.TrimSpace(r.VaultMount), "/")
	if r.VaultMount == "" {
		r.VaultMount = "secret"
	}
	r.VaultPath = strings.Trim(strings.TrimSpace(r.VaultPath), "/")
	if r.KVVersion == 0 {
		r.KVVersion = 2
	}
	if r.KVVersion != 1 && r.KVVersion != 2 {
		return Rule{}, fmt.Errorf("kv_version must be 1 or 2, got %d", r.KVVersion)
	}
	if strings.TrimSpace(r.VaultField) == "" {
		r.VaultField = "token"
	}
	if strings.TrimSpace(r.Header) == "" {
		r.Header = "Authorization"
	}
	if isForbiddenHeader(r.Header) {
		return Rule{}, fmt.Errorf("header %q cannot be injected", r.Header)
	}
	if r.Format == "" {
		if strings.EqualFold(r.Header, "Authorization") {
			r.Format = "Bearer %s"
		} else {
			r.Format = "%s"
		}
	}
	if strings.Count(r.Format, "%s") != 1 || strings.Contains(strings.ReplaceAll(r.Format, "%s", ""), "%") {
		return Rule{}, fmt.Errorf("format %q must contain exactly one '%%s' placeholder and no other format verbs", r.Format)
	}
	if r.CacheTTL.Duration < 0 {
		return Rule{}, errors.New("cache_ttl must be non-negative")
	}
	return r, nil
}

// MatchesHost reports whether any rule matches host (ignoring path).
// Used at CONNECT time to decide whether to MITM or passthrough.
func (rs *RuleSet) MatchesHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	for i := range rs.rules {
		if rs.rules[i].matchesHost(h) {
			return true
		}
	}
	return false
}

// Match returns the most specific rule matching both host and requestPath.
func (rs *RuleSet) Match(host, requestPath string) (Rule, bool) {
	h := NormalizeHost(host)
	if h == "" {
		return Rule{}, false
	}
	p := normalizeRequestPath(requestPath)
	for i := range rs.rules {
		if rs.rules[i].matchesHost(h) && rs.rules[i].matchesPath(p) {
			return rs.rules[i], true
		}
	}
	return Rule{}, false
}

func (r *Rule) matchesHost(host string) bool {
	if r.isWildcard {
		return strings.HasSuffix(host, r.wildcardSuffix) && len(host) > len(r.wildcardSuffix)
	}
	return host == r.normalizedHost
}

func (r *Rule) matchesPath(p string) bool {
	if r.normalizedPrefix == "/" {
		return true
	}
	if p == r.normalizedPrefix {
		return true
	}
	return strings.HasPrefix(p, r.normalizedPrefix+"/")
}

// NormalizeHost strips ports, IPv6 brackets, trailing FQDN dots, and lowercases the host.
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func normalizeRequestPath(raw string) string {
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return path.Clean(raw)
}

func isForbiddenHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "host", "content-length", "transfer-encoding", "connection", "proxy-connection", "te", "upgrade":
		return true
	default:
		return false
	}
}
