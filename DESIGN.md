# DESIGN.md

## Approach A: mTLS TLS 1.3 streaming

### Architecture

```text
sender.py --TLS 1.3 mutual auth--> receiver.py
client certificate                 server certificate
CA verifies both identities        receiver verifies final SHA-256
```

### Key management

`generate_certs.py` creates a local CA, a server certificate, and a client certificate. The receiver requires a client certificate signed by the CA. The sender verifies the receiver certificate against the same CA and uses `server_hostname='localhost'`, so disabling certificate verification is not needed and is not done.

### Algorithms and parameters

- Transport: TCP.
- Security protocol: TLS 1.3 through Python `ssl` / OpenSSL.
- Authentication: mutual X.509 certificates.
- Confidentiality and transport integrity: TLS 1.3 AEAD cipher suite negotiated by OpenSSL, normally AES-GCM or ChaCha20-Poly1305 depending on platform policy.
- File integrity: SHA-256 of plaintext computed before send and after receive.
- Chunking: 1 MiB application chunks.
- Output safety: receiver writes `filename.part`, verifies size and SHA-256, then atomically renames to the final filename.

### CIAA mapping

| Property | Mechanism |
|---|---|
| Confidentiality | TLS 1.3 encrypts all file bytes on the wire with an AEAD cipher suite. |
| Integrity | TLS record AEAD detects in-stream modification; final SHA-256 catches truncation or whole-file mismatch. |
| Authenticity | Mutual certificate validation prevents an attacker with only the network from impersonating either endpoint. |
| Availability | TCP retransmission handles packet loss; fail-closed partial-file behavior allows safe restart after interruption. |

### Threat model table

| Threat | CIAA bucket | Response |
|---|---|---|
| Passive eavesdropper records TCP stream | Confidentiality | The stream is TLS 1.3 ciphertext. Session keys are negotiated inside TLS and are not sent as plaintext. |
| Active MITM modifies bytes | Integrity | TLS AEAD record verification fails, or final SHA-256 fails before rename. |
| Attacker spoofs sender or receiver | Authenticity | The TLS handshake requires valid certificates signed by the local CA. Wrong certs fail closed. |
| Replay of earlier transfer | Integrity / Authenticity | TLS uses fresh handshakes and sequence-protected records. The receiver also verifies the expected plaintext SHA-256 for the current transfer metadata. |
| Connection drops at 80% | Availability | Receiver keeps only `.part`; it is not renamed. Restarting retransfers safely. |
| Untrusted intermediary | Confidentiality / Integrity | Not used in this approach. Any network intermediary only sees TLS ciphertext. |

## Approach B: application-layer AEAD envelope over plain TCP

### Architecture

```text
sender.py --plain TCP carrying encrypted frames--> receiver.py
Ed25519 identity keys                         Ed25519 identity keys
X25519 ephemeral DH                           signed manifest
ChaCha20-Poly1305 chunks                      SHA-256 final verification
```

This approach intentionally does not rely on TLS. Security is applied at the application layer, so the TCP stream can be observed or modified but cannot be read or altered successfully.

### Key exchange and identity

1. Sender creates an ephemeral X25519 key and a 32-byte session id.
2. Sender signs its hello message with its Ed25519 identity key.
3. Receiver verifies the sender signature using the pinned sender public key.
4. Receiver creates its own ephemeral X25519 key and signs its hello with its Ed25519 identity key.
5. Sender verifies the receiver signature using the pinned receiver public key.
6. Both sides compute X25519 shared secret and derive a 256-bit AEAD key with HKDF-SHA256.

This gives mutual authentication and forward secrecy for the content-encryption key.

### Algorithms and parameters

- Transport: plain TCP.
- Identity signatures: Ed25519.
- Ephemeral key exchange: X25519.
- KDF: HKDF-SHA256, 32-byte output.
- AEAD: ChaCha20-Poly1305, 256-bit key, 96-bit nonce.
- Nonce construction: constant 4-byte prefix plus 64-bit chunk counter; unique under each session key.
- Chunking: 1 MiB plaintext chunks.
- Manifest: filename, size, chunk size, chunk count, plaintext SHA-256, session id, and algorithm string. Sender signs the manifest.
- Associated data: session id, chunk index, and manifest JSON bind each ciphertext to this transfer and position.
- Output safety: receiver writes `.part`, verifies size and SHA-256, then atomically renames.

### CIAA mapping

| Property | Mechanism |
|---|---|
| Confidentiality | File chunks are encrypted with ChaCha20-Poly1305 under an ephemeral X25519-derived key. |
| Integrity | Every chunk has an AEAD tag; associated data binds chunk index and manifest; final SHA-256 verifies the full plaintext. |
| Authenticity | Ed25519-signed hellos and signed manifest authenticate sender and receiver public keys. |
| Availability | TCP handles retransmission. Receiver rejects incomplete transfers and permits safe restart. |

### Threat model table

| Threat | CIAA bucket | Response |
|---|---|---|
| Passive eavesdropper records TCP stream | Confidentiality | The file bytes appear only as ChaCha20-Poly1305 ciphertext. X25519 private keys and the derived AEAD key are never sent. |
| Active MITM modifies bytes | Integrity | Modified ciphertext, manifest, or chunk index causes signature verification, AEAD verification, or final SHA-256 verification to fail. |
| Attacker spoofs sender or receiver | Authenticity | Wrong Ed25519 identity keys cannot produce valid hello signatures. The connection fails before file acceptance. |
| Replay of earlier transfer | Integrity / Authenticity | Fresh session id and ephemeral X25519 keys are included in signatures, KDF salt, manifest signature, and chunk AAD. Old chunks do not validate in a new session. |
| Connection drops at 80% | Availability | Receiver has only `.part`; missing chunks prevent final hash verification and final rename. Restart is safe. |
| Untrusted intermediary | Confidentiality / Integrity | A broker could store only ciphertext frames and the signed manifest. It would not receive plaintext or private keys, and tampering would fail verification. |

## Limitations and honest notes

- The current restart behavior is fail-safe restart rather than offset-based resume. That satisfies the core requirement. A stretch improvement would store verified chunk counts and resume from the next missing chunk.
- Approach A depends on correct CA/key distribution. In this demo the CA is local, which is acceptable for the assignment but not a full production PKI.
- Approach B pins static Ed25519 public keys from files. A production system would need a key-distribution and revocation process.
