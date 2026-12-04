# Test-only TLS material

A throwaway CA (`ca.crt`) and a `localhost` server certificate signed by it
(`localhost.crt`, key `localhost.key` in PKCS#8). The integration tests in
`crates/agent/tests/conn.rs` run a WSS server with them and make the agent trust `ca.crt`.
The CA key was deleted after signing. Trusted nowhere else; never use outside tests.

Made once (2026-12-04, valid 100 years) with:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 36500 \
  -subj "/CN=tss-agent test CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost"
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out localhost.crt \
  -days 36500 -extfile ext   # ext: subjectAltName=DNS:localhost, basicConstraints=CA:FALSE,
                             #      extendedKeyUsage=serverAuth, keyUsage=digitalSignature,keyEncipherment
openssl pkcs8 -topk8 -nocrypt -in leaf.key -out localhost.key
```
