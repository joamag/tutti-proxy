# Tutti-Proxy

Simple (yet efficient) [HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113) reverse proxy server.

**Tutti-Proxy has been written for educational purposes and shouldn't be taken too seriously.** Use it at your own risk!

## Description

Built on top of the powerful [Rust Programming Language](https://www.rust-lang.org/), Tutti-Proxy provides a safe and efficient reverse proxy that terminates TLS on the front-side, multiplexes HTTP/1.1 and HTTP/2 via [ALPN](https://datatracker.ietf.org/doc/html/rfc7301), and forwards requests to one or more upstream backends according to a TOML routing configuration.

### Features

- HTTPS frontend with [rustls](https://github.com/rustls/rustls) and ALPN-driven HTTP/1.1 or HTTP/2 negotiation
- Host-based routing with aliases, regex rules, and capture-group URL templating
- Round-robin and smart (least-busy + longest-idle) load balancing across multi-target pools
- HTTPS upstreams with HTTP/2 ALPN, plus plaintext upstreams for h1 backends
- `X-Forwarded-*` header injection (`X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`)
- Per-host HTTP Basic authentication and `Strict-Transport-Security` injection
- Per-host permanent redirects (`301`) preserving path and query
- Per-host fallback URL fetched and streamed back to the client when the upstream call fails
- [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) v1 and v2 ingress for recovering the real client address behind upstream load balancers
- Hot configuration reload via `SIGHUP`, atomically swapping the routing snapshot without dropping in-flight requests
- TLS certificate reload when its files change (checked every minute) or on `SIGHUP`, so that a renewed certificate is served without a restart
- Structured logging via [`tracing`](https://github.com/tokio-rs/tracing) with `RUST_LOG`-driven filters

## Reverse Proxy Server

Run the proxy from the workspace root:

```bash
cargo run -p tutti-proxy --release
```

Configuration is loaded from `config.toml` by default. To point to a different config file, set the `TUTTI_PROXY_CONFIG` environment variable before launching.

By default, the server listens on `127.0.0.1:8443`. You can override the bind address with `HOST` and `PORT` environment variables.

A self-signed certificate must be available at `certs/server.cert.pem` and `certs/server.key.pem` (overridable in the `[proxy.tls]` section). To generate one for local testing:

```bash
openssl req -x509 -newkey rsa:2048 -keyout certs/server.key.pem -out certs/server.cert.pem \
    -days 365 -nodes -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

### Routing

Routes incoming HTTPS requests to upstream backends based on the `Host` header. Resolution proceeds in the following order: alias rewrite, redirect, host table, regex rules, default. The first match wins.

A minimal `config.toml` mapping a single host to a single backend looks like this:

```toml
[proxy]
host = "127.0.0.1"
port = 8443

[proxy.tls]
cert = "certs/server.cert.pem"
key = "certs/server.key.pem"

[proxy.routing]
default = "default"
strategy = "round_robin"

[proxy.routing.hosts]
default = "http://127.0.0.1:9000"
"api.example.com" = ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
```

Hosts can map to either a single backend URL or a list of backends balanced according to `proxy.routing.strategy`. Available strategies:

- `round_robin` — picks backends sequentially via an atomic cursor.
- `smart` — picks the backend with the lowest in-flight request count, breaking ties in favor of the longest-idle backend.

See `config.example.toml` for the full set of routing options (regex rules, redirects, HSTS, basic auth, error URL fallback).

### Smart Load Balancing

Each backend within a `smart` pool tracks an in-flight request counter and a release timestamp. The pool exposes a [RAII guard](https://en.wikipedia.org/wiki/Resource_acquisition_is_initialization) that increments the counter on selection and decrements it on `Drop`, ensuring failures and panics still release the slot.

```toml
[proxy.routing]
strategy = "smart"

[proxy.routing.hosts]
"api.example.com" = [
    "http://10.0.0.1:8080",
    "http://10.0.0.2:8080",
    "http://10.0.0.3:8080"
]
```

### Regex Routing

Regex rules match the full request URL (formatted as `https://host/path?query`) and forward to a target template. Capture groups can be substituted into the target via `{0}` (full match), `{1}`, `{2}`, ... placeholders.

```toml
[[proxy.routing.regex]]
pattern = "^https?://api\\..+/v1/(.+)$"
target = "http://api-v1-backend:3000/{1}"
```

### Authentication

Each entry in `[proxy.routing.auth]` locks a host behind HTTP Basic credentials. Requests missing or carrying invalid credentials are answered with `401` and a `WWW-Authenticate: Basic realm="<host>"` challenge.

```toml
[proxy.routing.auth]
"admin.example.com" = { user = "alice", pass = "s3cret" }
```

### PROXY Protocol Ingress

When the proxy sits behind another load balancer (HAProxy, AWS NLB, Cloudflare Spectrum, etc.) the real client address is hidden by the intermediate hop. Enable `proxy_protocol = true` to consume a [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) v1 or v2 header from the front of every connection and propagate the announced address into `X-Real-IP` and `X-Forwarded-For`.

```toml
[proxy]
proxy_protocol = true
```

Both the textual v1 and the binary v2 framings are supported, including the v2 `LOCAL` command (used by health-check probes) and TCP4/TCP6 address families. Connections that do not start with a PROXY signature fall back to the OS-reported peer address.

### Hot Reload

Sending `SIGHUP` to the running process reloads `config.toml` and atomically publishes a new routing snapshot. In-flight requests keep using the snapshot they captured at the start of the request:

```bash
kill -HUP $(pgrep tutti-proxy)
```

The TLS certificate and key are reloaded on `SIGHUP` too, and every minute the proxy checks whether their files were modified or replaced (a renewal that points a symbolic link to new files, as Let's Encrypt does, counts as a change), reloading them when they were. New handshakes use the new certificate, while established connections are not disturbed. If the new files cannot be read, or the key does not match the certificate, the previous certificate keeps being served and the error is logged.

## Bench Backend

The workspace ships a minimal hello-world HTTP backend at `crates/bench-backend/` for local benchmarking:

```bash
cargo run -p tutti-proxy-bench-backend --release
```

By default it listens on `127.0.0.1:9000` and replies to every request with `Hello, World!` over either HTTP/1.1 or HTTP/2 cleartext. Override the bind address with `BENCH_BACKEND_ADDR`.

### Benchmarking

Once both servers are running, drive load through the proxy with [`h2load`](https://nghttp2.org/documentation/h2load.1.html):

```bash
h2load -D 20 -t4 -c50 -m10 https://127.0.0.1:8443/
```

For coordinated-omission-free latency profiles, [`wrk2`](https://github.com/giltene/wrk2) can be used over the proxy's HTTP/1.1 path:

```bash
wrk -t4 -c100 -d30s -R50000 --latency https://127.0.0.1:8443/
```

## Project Structure

The workspace is laid out as follows:

```text
tutti-proxy/
├── Cargo.toml                  # Workspace manifest
├── config.example.toml         # Annotated configuration example
├── certs/                      # Self-signed certificate fixtures
├── crates/
│   ├── utils/                  # Shared `tutti-proxy-utils` library
│   │   └── src/
│   │       ├── config.rs       # TOML loader + ConfigError
│   │       ├── exec.rs         # Workspace root discovery
│   │       ├── tls.rs          # rustls server config + ALPN
│   │       ├── router.rs       # Host map, regex rules, balancers, auth
│   │       └── proxy.rs        # ProxyService, PROXY protocol, X-Forwarded-*
│   └── bench-backend/          # Hello-world fixture for benchmarking
└── proxy/                      # `tutti-proxy` binary
    └── src/main.rs             # Bootstrap, accept loop, SIGHUP handler
```

The `tutti-proxy-utils` library is the home of all reusable logic: configuration types, the rustls-backed TLS loader, the host router, the request forwarding pipeline, and the PROXY protocol parsers. The binary crate keeps `main.rs` focused on bootstrap and the SIGHUP-driven reload loop.

## Docker

Two `Dockerfile`s are shipped: a Debian-based default and a smaller Alpine-based `Dockerfile.minimal`. Both produce a non-root binary listening on port `8443` and read configuration from a `config.toml` mounted at runtime.

Build the default image:

```bash
docker build -t tutti-proxy .
```

Build the minimal image:

```bash
docker build -f Dockerfile.minimal -t tutti-proxy:minimal .
```

Run the image, mounting a host directory with `config.toml` and the TLS certificate pair:

```bash
docker run --rm -p 8443:8443 \
    -v "$(pwd)/config.toml:/usr/local/bin/config.toml" \
    -v "$(pwd)/certs:/usr/local/bin/certs" \
    -e TUTTI_PROXY_CONFIG=/usr/local/bin/config.toml \
    tutti-proxy
```

The published images are available on Docker Hub at [`joamag/tutti-proxy`](https://hub.docker.com/r/joamag/tutti-proxy) under the `latest` (Debian) and `minimal` (Alpine) tags, plus per-platform variants such as `latest-amd64` and `minimal-amd64`.

## License

Tutti-Proxy is currently licensed under the [Apache License, Version 2.0](http://www.apache.org/licenses/).

## Build Automation

[![Build Status](https://github.com/joamag/tutti-proxy/workflows/Main%20Workflow/badge.svg)](https://github.com/joamag/tutti-proxy/actions)
[![crates Status](https://img.shields.io/crates/v/tutti-proxy)](https://crates.io/crates/tutti-proxy)
[![crates Status](https://img.shields.io/crates/v/tutti-proxy-utils)](https://crates.io/crates/tutti-proxy-utils)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://www.apache.org/licenses/)
