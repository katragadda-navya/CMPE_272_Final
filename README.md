# CMPE 272 Final Question 10: Secure 4 GB File Transfer

This repository contains two distinct secure-transfer implementations for the CMPE 272 final Question 10.

- **Approach A:** TLS 1.3 streaming over TCP with mutual X.509 authentication.
- **Approach B:** Plain TCP with application-layer authenticated encryption: Ed25519 identity authentication, X25519 ephemeral key exchange, HKDF-SHA256, and ChaCha20-Poly1305 per chunk.

Both approaches stream the file in 1 MiB chunks, write to a `.part` file, verify SHA-256 before final rename, and fail closed by quarantining partial output when verification fails.

## 1. Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

You also need OpenSSL installed for Approach A certificate generation.

## 2. Generate a 4 GB test file

Zeros are acceptable for the assignment and much faster than random bytes:

```bash
python scripts/make_test_file.py test_4gb.bin --size-gb 4
python - <<'PY'
from common.io_utils import sha256_file
print(sha256_file('test_4gb.bin'))
PY
```

## 3. Approach A: mTLS TLS 1.3 streaming

Generate a local CA plus server/client certificates:

```bash
cd approach-a-mtls-stream
python generate_certs.py
```

Start the receiver in one terminal:

```bash
cd approach-a-mtls-stream
python receiver.py --out-dir ../received-a
```

Start the sender in another terminal:

```bash
cd approach-a-mtls-stream
python sender.py ../test_4gb.bin
```

Verify hashes:

```bash
python - <<'PY'
from common.io_utils import sha256_file
print('original ', sha256_file('test_4gb.bin'))
print('receivedA', sha256_file('received-a/test_4gb.bin'))
PY
```

## 4. Approach B: application-layer AEAD envelope over plain TCP

Generate Ed25519 identity keys:

```bash
cd approach-b-envelope
python generate_keys.py
```

Start the receiver in one terminal:

```bash
cd approach-b-envelope
python receiver.py --out-dir ../received-b
```

Start the sender in another terminal:

```bash
cd approach-b-envelope
python sender.py ../test_4gb.bin
```

Verify hashes:

```bash
python - <<'PY'
from common.io_utils import sha256_file
print('original ', sha256_file('test_4gb.bin'))
print('receivedB', sha256_file('received-b/test_4gb.bin'))
PY
```

## 5. Demo video checklist

Record a 3-5 minute YouTube demo showing:

1. The repository layout: `approach-a-mtls-stream/`, `approach-b-envelope/`, `common/`, `README.md`, `DESIGN.md`, `AI_NOTES.md`.
2. Creation of `test_4gb.bin`.
3. Approach A receiver and sender running successfully.
4. Approach B receiver and sender running successfully.
5. SHA-256 hashes matching for original and both received files.
6. A short explanation that wrong certificates/keys and tampered chunks fail verification.

Paste the YouTube link into the exam document under Question 10(b), and include the same link in your email to `coolprofsinn@gmail.com` with subject `CMPE 272 Final question 10`.

## 6. Notes for grading

- Secrets are generated locally and are not committed in a real submission.
- Loopback `127.0.0.1` is used for the demo, but both designs treat the network as hostile.
- The code never loads the 4 GB file into memory at once.
- Availability is handled by TCP retransmission plus fail-safe partial-file handling. Restarting the command safely retransfers from the beginning; a partial file is never accepted as complete.
