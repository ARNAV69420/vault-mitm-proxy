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

## PTY wrapper mode (`x` / `exec`)

Run any CLI or interactive program inside a PTY with an ephemeral proxy started automatically:

```bash
VAULT_ADDR="https://vault.internal:8200" \
VAULT_TOKEN="hvs.your-token" \
./bin/vault-mitm-proxy x -config config.yaml -- curl https://api.github.com/user
```

Interactive shells and TUIs work with full raw-mode terminal input and live window resizing (`SIGWINCH`):

```bash
./bin/vault-mitm-proxy x -config config.yaml -log-file /tmp/proxy.log -- bash
```

What `x` / `exec` does:
- Starts the proxy on an ephemeral loopback port (`127.0.0.1:0` by default; override with `-listen`).
- Forwards all parent environment variables to the child process.
- Sets `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, and CA bundle variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`) pointing to the proxy and absolute CA cert path.
- Strips `VAULT_TOKEN`, `VAULT_ROLE_ID`, `VAULT_SECRET_ID`, and any configured AppRole credential env vars from the child process by default (pass `-keep-vault-env` to forward them too).
- Defaults `-log-level` to `error` so proxy logs don't corrupt interactive terminal output (use `-log-file` to capture `info`/`debug` logs).
- Propagates the child process's exit code and shuts down the proxy cleanly when it exits.

## Running tests

```bash
go test -race -v ./...
```
