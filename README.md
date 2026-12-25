# vault-mitm-proxy

A lightweight outbound HTTP/HTTPS MITM proxy in Go that reads auth tokens from HashiCorp Vault and injects them into matching upstream requests—keeping API credentials out of client processes and workloads.

## Features

- **Selective TLS interception**: Only hosts matching a rule are MITM'd using a local CA and cached per-host ECDSA leaf certificates. Unmatched hosts are either tunneled without decryption (`passthrough`, default) or rejected (`deny`).
- **HashiCorp Vault KV v1 & v2**: Supports standard `VAULT_*` environment variables, Vault namespaces, and optional AppRole login with background token renewal.
- **TTL caching + coalescing**: In-memory per-secret TTL cache with concurrent miss coalescing and automatic cache eviction when an upstream returns `401 Unauthorized`.
- **Fail-closed & strict matching**:
  - Returns `502 Bad Gateway` if Vault cannot provide a secret for a matched request (never forwards unauthenticated).
  - Strict host normalization (lowercase, strips port/trailing dot), leading-only wildcards (`*.corp.internal` never matches `corp.internal` or `evilcorp.internal`), segment-bounded `path_prefix` matching with `path.Clean`, and Host-header verification inside `CONNECT` tunnels.
  - Never logs header or secret values.

## Quick start

1. **Generate a local CA certificate and key:**

```bash
go run ./cmd/vault-mitm-proxy -init-ca
```

This creates `./certs/ca.crt` and `./certs/ca.key` (`0600`).

2. **Create `config.yaml`** from `config.example.yaml`:

```bash
cp config.example.yaml config.yaml
```

3. **Start the proxy:**

```bash
export VAULT_ADDR="https://vault.internal:8200"
export VAULT_TOKEN="hvs.your-token"
go run ./cmd/vault-mitm-proxy -config config.yaml
```

4. **Send traffic through the proxy** (without giving the client the API token):

```bash
HTTPS_PROXY=http://127.0.0.1:8080 \
SSL_CERT_FILE=./certs/ca.crt \
curl https://api.github.com/user
```

## Running tests

```bash
go test -race -v ./...
```
