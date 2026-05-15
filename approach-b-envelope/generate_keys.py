#!/usr/bin/env python3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

KEY_DIR = Path(__file__).resolve().parents[1] / 'keys'
KEY_DIR.mkdir(exist_ok=True)

def write_pair(name):
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    (KEY_DIR / f'{name}_ed25519_private.pem').write_bytes(sk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (KEY_DIR / f'{name}_ed25519_public.pem').write_bytes(pk.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))

if __name__ == '__main__':
    write_pair('sender')
    write_pair('receiver')
    print('Ed25519 identity keys written under', KEY_DIR)
