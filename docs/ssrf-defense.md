# SSRF Defense & Secure HTTP Connector (`core/policy_engine.py`, `server.py`)

## Multi-Layer SSRF Controls

1. **Scheme & Authority Validation**: Only policy-approved schemes (`https`, `http`) are accepted. Embedded URL credentials (`https://allowed.com@169.254.169.254/`) and whitespace/control characters are rejected.
2. **Raw & Obfuscated IP Rejection**: Rejects IPv4 literals, IPv6 literals (`[::1]`, `[fe80::1]`, `[fc00::1]`), IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`), and decimal/hex/octal obfuscated IPs (`2130706433`, `0x7f000001`, `0177.0.0.1`).
3. **Local/Internal Hostname Rejection**: Rejects `localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata.google.internal`, and `metadata`.
4. **Strict Domain & Resource Allowlists**: Exact domain or explicit `*.subdomain` matching (no substring suffix bugs), plus optional `allowed_path_prefixes` / `blocked_path_prefixes`.
5. **IPv4/IPv6 Public-Only DNS Resolution**: `validate_public_dns()` resolves all addresses and rejects `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified`, and unwrapped `ipv4_mapped` IPv6 addresses.
6. **DNS-Pinning Connection (Anti-Rebinding)**: `_execute_live_http()` resolves `pinned_ip = validate_public_dns(hostname)[0]` immediately before opening the stream and connects directly to `pinned_ip` while preserving `Host: <netloc>` and TLS SNI `extensions={"sni_hostname": hostname}` so TLS certificate verification validates against the allowlisted domain without re-resolving DNS.
7. **Redirect Hardening**: Automatic redirects are disabled (`follow_redirects=False`). If `allow_redirects: true` is explicitly configured, every `Location` hop is re-validated against scheme, IP, local-host, domain allowlist, and DNS checks, and injected credentials are stripped if the host changes.
8. **Size & Timeout Caps**: Streams response bytes up to `max_response_bytes` and enforces `request_timeout_seconds`.
