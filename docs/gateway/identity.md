# Client IP and verified identity

## Client IP

Every per-IP decision (access lists, rate limits, bans, reputation, the behavioural
engine, clearance cookies) uses the client IP, resolved before anything else:

- When the TCP peer is not in `client_ip.trusted_proxies`, the peer is the client.
  Whatever it writes in `X-Forwarded-For` or similar headers is ignored.
- When the peer is a trusted proxy, the client is the right-most address in
  `client_ip.header` (default `X-Forwarded-For`) that is not itself a trusted proxy.
  Every line of the header counts, in order, as if the lines were joined with commas.
  An entry that is not a bare IP address (`203.0.113.7:4711`, `unknown`) falls back to
  the peer.

List your own hops (load balancer, reverse proxy, CDN ranges) in `trusted_proxies`, and
nothing else.

Your application receives a client identity it can trust:

| Header | Value |
|---|---|
| `X-Forwarded-For` | The client, then the trusted proxies that relayed the request, ending with the gateway's peer: `203.0.113.7, 10.0.0.2, 10.0.0.1`. Entries left of the client, which the client wrote itself, are dropped. Without a trusted proxy in front, it is just the client |
| `X-Real-IP` | The client |
| `client_ip.header`, when it is not `X-Forwarded-For` (e.g. `CF-Connecting-IP`) | The client |

So the application can read the client from `X-Real-IP` or the left-most
`X-Forwarded-For` entry, as long as only the gateway can reach it. The RFC 7239
`Forwarded` header is passed on unchanged: don't let the application trust it.

## Verified identity

With `[identity]`, the gateway verifies the JWT your application already issues, so
that layers which need to know *who* sends a request (BOLA detection, the decision log)
can use the user instead of the IP:

```toml
[identity]
token = "header:authorization"          # Bearer scheme; or "cookie:<name>"
user_claim = "sub"                      # a string or an integer claim
issuer = "https://id.example.com"       # optional: iss must be exactly this
audience = "shop-api"                   # optional: aud must contain this
leeway_secs = 30                        # clock skew on exp / nbf (at most 300)
hs256_secret_env = "PG_JWT_SECRET"      # HS256 (or hs256_secret = "…"; at least 32 bytes)
key_files = ["/etc/pattern-guard/jwks.json"]   # RS256 / ES256: PEM or JWKS files
```

**Only a verified token counts.** A missing, malformed, unsigned, forged, expired or
foreign token gives no identity, and the request is handled exactly as without
`[identity]`: by its client IP. Nothing in an unverified token is trusted, and identity
never blocks a request by itself (your application still decides who is logged in).

| Check | Rule |
|---|---|
| Algorithm | **The key decides it, never the token.** An HS256 secret verifies HS256, an RSA key RS256, a P-256 key ES256. `alg: none`, any other algorithm, or a token naming an algorithm no configured key has (an HS256 token signed with your RSA public key: the key-confusion attack) fails. Keys a token brings itself (`jwk`, `jku`, `x5u`, `x5c`) are ignored; a `crit` header is refused |
| Key | A token's `kid` picks the JWKS key with that `kid`, else keys without one (PEM files); without a `kid`, every key of its algorithm. At most 4 keys are tried per token |
| Signature | HS256 compared in constant time; RS256 (PKCS #1 v1.5, 2048–8192-bit keys) and ES256 (the 64-byte `r‖s` form) with `ring` |
| Time | `exp` is required and must not be past, `nbf` not ahead, both with `leeway_secs` |
| Claims | `iss` and `aud` when configured; the `user_claim` must be a non-empty string (≤ 512 bytes) or an integer |
| Format | Compact JWS, at most 8 KiB, strict base64url, JSON objects without duplicate top-level names (two parsers that pick different duplicates would disagree on the user). Two tokens in one request (two `Authorization` headers, the cookie twice) give none |

**Keys.** `key_files` takes PEM files (`PUBLIC KEY` with an RSA or P-256 key, or `RSA
PUBLIC KEY`; several per file) and JWKS documents (a file starting with `{`: the `RSA`
and `EC` P-256 keys meant for signatures; keys for encryption, with another `alg`,
symmetric or on other curves are skipped). A private key or a certificate in a PEM file
is refused with a hint. Relative paths are relative to the config file. Keys are read at
startup and on every reload, so rotate them with `SIGHUP` (`systemctl reload`).

**Keys from the provider** (`jwks_url`): the gateway fetches the identity provider's JWKS
itself (Auth0, Okta, Keycloak, Entra ID, Google: `https://…/.well-known/jwks.json` or the
`jwks_uri` of its OpenID configuration) at start, every `jwks_refresh_secs` (3600, at
least 60), a minute after a failure, soon after a reload that changes the URL, and when a
token names a key it doesn't have (the provider rotated) — at most once every 10 s, so
bad tokens can't make it hammer the provider. A failed fetch keeps the last keys. The keys
add to `key_files` and the secret; requests never wait for a fetch, and a reload keeps
the fetched keys. HTTPS with the system's trusted CAs (the Docker image installs
`ca-certificates`); `http://` only to 127.0.0.1 or localhost. Metrics:
`pattern_guard_jwks_refreshes_total{result}`, `pattern_guard_jwks_keys`.

```toml
[identity]
issuer = "https://id.example.com/"
audience = "shop-api"
jwks_url = "https://id.example.com/.well-known/jwks.json"
```

**What is kept.** The user is a 64-bit SHA-256 hash of the issuer and the user claim. It
appears in the decision log as `pattern_guard.user` (16 hex digits) on every logged
request with a verified token; the token and the claim are never stored or logged.
`[bola]` also gets a 64-bit hash of the claim bound to its issuer, to recognise answers
that name the user as an object's owner, but only when every token comes from one issuer:
`issuer` is set, or all keys come from one place (the secret, or one key file). With
several signers and no `issuer`, one claim may name different people at different
issuers (one that lets users pick their `sub` could name anyone), and an answer naming
an owner carries no issuer, so it is not used.
Verifications are cached per token (up to 16 384 tokens, keyed by a hash of the token;
the expiry is still checked on every request), and the cache starts empty after a
reload. `pattern_guard_identity_tokens_total{result="verified|invalid|expired|claims"}`
counts tokens; many `invalid` or `claims` usually mean a wrong key, issuer or audience.

**The behavioural engine** keeps using the client IP as its actor. With
`engine_actor = true`, requests with a verified token are the actor `user:<hash>`
instead, so one account is one actor across IPs. `[guard.actors."ip:…"]` overrides then
no longer apply to those requests.
