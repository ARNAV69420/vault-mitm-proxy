package ptyrun

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildEnvForwardsParentAndOverridesProxy(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/dev",
		"MY_CUSTOM_VAR=hello=world",
		"HTTPS_PROXY=http://old-proxy:3128",
		"https_proxy=http://old-proxy:3128",
		"NO_PROXY=localhost,127.0.0.1",
		"VAULT_TOKEN=secret-vault-token",
		"VAULT_ROLE_ID=role-1",
	}

	got := BuildEnv(EnvOptions{
		ParentEnv:  parent,
		ProxyURL:   "http://127.0.0.1:45678",
		CACertPath: "/tmp/certs/ca.crt",
		StripKeys:  []string{"VAULT_TOKEN", "VAULT_ROLE_ID"},
	})

	envMap := make(map[string]string, len(got))
	counts := make(map[string]int, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("unexpected env entry without '=': %q", entry)
		}
		envMap[k] = v
		counts[k]++
	}

	// Parent variables preserved intact (including values containing '=').
	if envMap["PATH"] != "/usr/bin:/bin" || envMap["HOME"] != "/home/dev" {
		t.Fatalf("parent vars missing: %+v", envMap)
	}
	if envMap["MY_CUSTOM_VAR"] != "hello=world" {
		t.Fatalf("MY_CUSTOM_VAR = %q, want hello=world", envMap["MY_CUSTOM_VAR"])
	}
	if envMap["NO_PROXY"] != "localhost,127.0.0.1" {
		t.Fatalf("NO_PROXY = %q, want localhost,127.0.0.1", envMap["NO_PROXY"])
	}

	// Vault credentials stripped.
	if _, exists := envMap["VAULT_TOKEN"]; exists {
		t.Fatal("VAULT_TOKEN should be stripped")
	}
	if _, exists := envMap["VAULT_ROLE_ID"]; exists {
		t.Fatal("VAULT_ROLE_ID should be stripped")
	}

	// Proxy and CA vars set once without duplicates.
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if envMap[k] != "http://127.0.0.1:45678" {
			t.Fatalf("%s = %q, want http://127.0.0.1:45678", k, envMap[k])
		}
		if counts[k] != 1 {
			t.Fatalf("%s appeared %d times, want 1", k, counts[k])
		}
	}
	for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"} {
		if envMap[k] != "/tmp/certs/ca.crt" {
			t.Fatalf("%s = %q, want /tmp/certs/ca.crt", k, envMap[k])
		}
	}
}

func TestProxyURLFromListenAddr(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"0.0.0.0:8080", "http://127.0.0.1:8080"},
		{":9090", "http://127.0.0.1:9090"},
		{"[::]:8443", "http://[::1]:8443"},
	}
	for _, tc := range tests {
		got, err := ProxyURLFromListenAddr(tc.in)
		if err != nil {
			t.Fatalf("ProxyURLFromListenAddr(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ProxyURLFromListenAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRunInPTYPropagatesEnvTTYAndExitCode(t *testing.T) {
	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "in")
	outPath := filepath.Join(tmp, "out")
	if err := os.WriteFile(inPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inFile, err := os.Open(inPath)
	if err != nil {
		t.Fatal(err)
	}
	defer inFile.Close()
	outFile, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}

	env := BuildEnv(EnvOptions{
		ParentEnv:  []string{"PATH=" + os.Getenv("PATH"), "PARENT_TEST_VAR=present"},
		ProxyURL:   "http://127.0.0.1:12345",
		CACertPath: "/tmp/test-ca.crt",
	})

	code, err := Run(context.Background(), Options{
		Args:   []string{"sh", "-c", "test -t 1 && printf 'tty=yes proxy=%s parent=%s ca=%s\\n' \"$HTTPS_PROXY\" \"$PARENT_TEST_VAR\" \"$SSL_CERT_FILE\""},
		Env:    env,
		Stdin:  inFile,
		Stdout: outFile,
	})
	_ = outFile.Close()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	out := string(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
	want := "tty=yes proxy=http://127.0.0.1:12345 parent=present ca=/tmp/test-ca.crt\n"
	if out != want {
		t.Fatalf("PTY output = %q, want %q", out, want)
	}

	// Verify non-zero exit code propagation.
	inFile2, _ := os.Open(inPath)
	defer inFile2.Close()
	outFile2, _ := os.Create(filepath.Join(tmp, "out2"))
	defer outFile2.Close()
	code, err = Run(context.Background(), Options{
		Args:   []string{"sh", "-c", "exit 42"},
		Env:    env,
		Stdin:  inFile2,
		Stdout: outFile2,
	})
	if err != nil {
		t.Fatalf("Run exit 42: %v", err)
	}
	if code != 42 {
		t.Fatalf("exit code = %d, want 42", code)
	}
}
