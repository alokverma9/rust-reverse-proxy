# TLS Guide

Ferrogate uses [`rustls`](https://docs.rs/rustls) (with the `ring` crypto provider) for both inbound TLS termination and upstream HTTPS verification.

---

## Inbound TLS Termination (`[tls]`)

Add a `[tls]` section to enable the HTTPS listener alongside (or on a different port from) `[server].listen`:

```toml
[tls]
listen = "0.0.0.0:8443"
cert_file = "/etc/ferrogate/tls/fullchain.pem"
key_file = "/etc/ferrogate/tls/privkey.pem"
min_version = "1.2"          # "1.2" (default) or "1.3"
handshake_timeout = "10s"    # closes stalled TLS handshakes
reload_on_sighup = true      # reload cert/key on SIGHUP without dropping connections
```

### Protocol & ALPN Behavior

- **Protocol floor:** `min_version = "1.2"` allows TLS 1.2 and TLS 1.3; `min_version = "1.3"` refuses TLS 1.2 and older clients.
- **ALPN:** Ferrogate advertises `["h2", "http/1.1"]`, negotiating HTTP/2 automatically when supported by the client.
- **Forwarded protocol:** Requests received over the `[tls]` listener set `X-Forwarded-Proto: https` when forwarding to backends.
- **Handshake timeout:** Stalled or incomplete TLS handshakes are closed after `handshake_timeout` to protect connection slots.

### Private Key Permissions

On Unix, Ferrogate inspects `key_file` permissions on startup and reload:

- **World-writable (`o+w`, e.g. `0666`):** Refused at startup and validation.
- **Group- or world-readable (`g+rwx` / `o+rwx`, e.g. `0644`):** Logs a warning.
- **Recommended:** `chmod 600 /etc/ferrogate/tls/privkey.pem` owned by the service user.

---

## Certificate Hot Reload (`SIGHUP`)

When `reload_on_sighup = true` (the default), sending `SIGHUP` to the `ferrogate` process re-reads `cert_file` and `key_file` from disk and atomically swaps the active `ServerConfig`:

```bash
kill -HUP "$(pidof ferrogate)"
```

- Existing connections continue uninterrupted.
- New TLS handshakes immediately use the updated certificate chain.
- If the new certificate or key is missing, unreadable, world-writable, or mismatched, Ferrogate logs an error and keeps serving with the previous valid configuration.

---

## Upstream HTTPS Verification (`[upstreams.tls]`)

Backends with `https://` URLs are verified using `hyper-rustls` and `webpki-roots`:

```toml
[[upstreams]]
name = "api"
backends = [
  { url = "https://10.0.1.10:8443" },
  { url = "https://10.0.1.11:8443" },
]

[upstreams.tls]
ca_file = "/etc/ferrogate/tls/internal-ca.pem"
server_name = "api.internal"
```

- `ca_file` (optional): PEM bundle of additional trusted root/intermediate CAs (appended to `webpki-roots`).
- `server_name` (optional): Overrides the SNI and certificate hostname verified against the backend certificate (useful when dialing backends by IP).
- **Mandatory verification:** Certificate chain, expiry, and hostname verification are always enforced. Ferrogate intentionally provides no `insecure_skip_verify` option.

---

## Generating Development Certificates

Never commit `.pem` or `.key` files to version control. For local testing, generate a self-signed certificate into a gitignored directory (e.g. `/tmp/ferrogate-certs`):

```bash
mkdir -p /tmp/ferrogate-certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /tmp/ferrogate-certs/key.pem \
  -out /tmp/ferrogate-certs/cert.pem \
  -days 30 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 /tmp/ferrogate-certs/key.pem
```

Or use [`mkcert`](https://github.com/FiloSottile/mkcert) for locally trusted browser certificates:

```bash
mkcert -cert-file /tmp/ferrogate-certs/cert.pem \
       -key-file /tmp/ferrogate-certs/key.pem \
       localhost 127.0.0.1 ::1
chmod 600 /tmp/ferrogate-certs/key.pem
```

---

## Production Notes

- Prefer `min_version = "1.3"` unless legacy clients require TLS 1.2.
- Mount certificate/key secrets read-only with `0600` (or `0400`) permissions.
- Configure your ACME client (e.g. `certbot`, `lego`) or secret-syncer to write the full certificate chain (`fullchain.pem`) and private key atomically, then send `SIGHUP` to `ferrogate`.
