Mutual TLS in the server role (`client-certificate: required`): the
application gets throwaway client CAs in `$PQASSAY_CLIENT_CA_FILE`, every
OpenSSL probe and the Go and OpenSSL 4.1 peers present a client
certificate, and two checks are added: `server.client-certificate-required`
(a client without a certificate must be refused, in the handshake or by a
different HTTP answer) and `server.mldsa-client-auth` (an ML-DSA-65 client
certificate should be accepted; warning, failure with `strict: true`).
New examples `nginx-mtls-good`, `nginx-mtls-broken-optional` and
`nginx-mtls-weak-no-mldsa`.
