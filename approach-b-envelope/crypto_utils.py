import base64, os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b'cmpe272-q10-approach-b-v1'

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode('ascii'))

def load_ed_private(path):
    return serialization.load_pem_private_key(open(path, 'rb').read(), password=None)

def load_ed_public(path):
    return serialization.load_pem_public_key(open(path, 'rb').read())

def new_x25519_pair():
    sk = x25519.X25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pk

def x25519_public(raw: bytes):
    return x25519.X25519PublicKey.from_public_bytes(raw)

def derive_key(shared: bytes, session_id: bytes, transcript_hash: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=session_id, info=INFO + transcript_hash).derive(shared)

def nonce_for(index: int) -> bytes:
    return b'CMPE' + index.to_bytes(8, 'big')  # 96-bit nonce, unique per chunk for a session key.

def aead(key: bytes):
    return ChaCha20Poly1305(key)

def hash_bytes(*parts: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    for p in parts:
        h.update(p)
    return h.finalize()
