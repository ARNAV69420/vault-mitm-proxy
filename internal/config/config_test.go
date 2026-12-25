package config

import (
	"testing"
)

func TestRuleSetMatchingAndPrecedence(t *testing.T) {
	rs, err := NewRuleSet([]Rule{
		{Host: "*.example.com", VaultPath: "wildcard"},
		{Host: "api.example.com", PathPrefix: "/", VaultPath: "exact-root"},
		{Host: "api.example.com", PathPrefix: "/v1/admin", VaultPath: "exact-admin"},
	})
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}

	tests := []struct {
		name     string
		host     string
		path     string
		wantOK   bool
		wantPath string
	}{
		{"exact host with port and uppercase", "API.EXAMPLE.COM:443", "/health", true, "exact-root"},
		{"exact host with trailing dot", "api.example.com.", "/", true, "exact-root"},
		{"longer path prefix wins", "api.example.com", "/v1/admin/users", true, "exact-admin"},
		{"exact prefix matches", "api.example.com", "/v1/admin", true, "exact-admin"},
		{"segment boundary enforced", "api.example.com", "/v1/administer", true, "exact-root"},
		{"dot-segment traversal normalized", "api.example.com", "/v1/admin/../public", true, "exact-root"},
		{"wildcard matches subdomain", "svc.example.com", "/foo", true, "wildcard"},
		{"wildcard matches nested subdomain", "a.b.example.com", "/foo", true, "wildcard"},
		{"wildcard does not match apex", "example.com", "/", false, ""},
		{"wildcard does not match suffix confusion", "evilexample.com", "/", false, ""},
		{"unrelated host does not match", "other.org", "/", false, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := rs.Match(tc.host, tc.path)
			if ok != tc.wantOK {
				t.Fatalf("Match(%q, %q) ok = %v, want %v (rule=%+v)", tc.host, tc.path, ok, tc.wantOK, got)
			}
			if ok && got.VaultPath != tc.wantPath {
				t.Fatalf("Match(%q, %q) VaultPath = %q, want %q", tc.host, tc.path, got.VaultPath, tc.wantPath)
			}
		})
	}
}

func TestRuleValidationRejectsUnsafeRules(t *testing.T) {
	bad := []Rule{
		{Host: "*", VaultPath: "a"},
		{Host: "*.com", VaultPath: "a"},
		{Host: "api.*.example.com", VaultPath: "a"},
		{Host: "api.example.com", VaultPath: ""},
		{Host: "api.example.com", VaultPath: "a", Header: "Host"},
		{Host: "api.example.com", VaultPath: "a", Format: "Bearer"},
		{Host: "api.example.com", VaultPath: "a", Format: "Bearer %s %d"},
	}

	for _, r := range bad {
		if _, err := NewRuleSet([]Rule{r}); err == nil {
			t.Errorf("expected error for invalid rule %+v, got nil", r)
		}
	}
}
