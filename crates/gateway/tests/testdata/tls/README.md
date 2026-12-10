Test-only TLS material for the end-to-end tests in `crates/gateway/tests/e2e/` (loaded by
`e2e/harness.rs`; `[tls]`): a test CA
(`ca.pem`, its key discarded) and a server certificate for `localhost` / `127.0.0.1`
signed by it (`cert.pem`, `key.pem`; P-256, valid 100 years). Never use them anywhere
else. Regenerate with:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout ca.key -out ca.pem -days 36500 -subj "/CN=Pattern-Guard test CA"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout key.pem -out leaf.csr -subj "/CN=localhost"
    printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > leaf.ext
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
      -out cert.pem -days 36500 -extfile leaf.ext
    rm ca.key ca.srl leaf.csr leaf.ext
