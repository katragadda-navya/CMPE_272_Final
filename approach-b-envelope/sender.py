#!/usr/bin/env python3
import argparse, json, math, os, socket, sys, time
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from common.io_utils import CHUNK_SIZE, send_json, recv_json, sha256_file
from crypto_utils import *


def main():
    ap = argparse.ArgumentParser(description='Approach B sender: application-layer AEAD envelope over plain TCP')
    ap.add_argument('file')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9555)
    ap.add_argument('--sender-key', default='../keys/sender_ed25519_private.pem')
    ap.add_argument('--receiver-pub', default='../keys/receiver_ed25519_public.pem')
    args = ap.parse_args()

    sender_sk = load_ed_private(args.sender_key)
    receiver_pk = load_ed_public(args.receiver_pub)
    tx_x_sk, tx_x_pk = new_x25519_pair()
    session_id = os.urandom(32); sender_chal = os.urandom(32)
    sender_msg = b'SENDER_HELLO|' + session_id + tx_x_pk + sender_chal

    path = Path(args.file); size = path.stat().st_size; digest = sha256_file(path)
    meta = {'filename': path.name, 'size': size, 'sha256': digest, 'chunk_size': CHUNK_SIZE,
            'chunks': math.ceil(size / CHUNK_SIZE), 'session_id': b64e(session_id), 'algorithm': 'X25519+Ed25519+HKDF-SHA256+ChaCha20-Poly1305'}
    manifest_bytes = json.dumps(meta, sort_keys=True, separators=(',', ':')).encode()
    meta['signature'] = b64e(sender_sk.sign(b'MANIFEST|' + session_id + manifest_bytes))
    meta_aad = json.dumps(meta, sort_keys=True, separators=(',', ':')).encode()

    with socket.create_connection((args.host, args.port), timeout=30) as conn:
        send_json(conn, {'type': 'sender_hello', 'session_id': b64e(session_id), 'x25519_pub': b64e(tx_x_pk),
                         'challenge': b64e(sender_chal), 'signature': b64e(sender_sk.sign(sender_msg))})
        reply = recv_json(conn)
        rx_x_pk = b64d(reply['x25519_pub']); receiver_chal = b64d(reply['challenge']); receiver_sig = b64d(reply['signature'])
        receiver_msg = b'RECEIVER_HELLO|' + session_id + rx_x_pk + receiver_chal + sender_chal
        receiver_pk.verify(receiver_sig, receiver_msg)
        transcript = hash_bytes(sender_msg, b64d(b64e(sender_sk.sign(sender_msg))), receiver_msg)
        # Use the same transcript material the receiver uses: sender message, signature from hello, receiver message.
        sender_sig = sender_sk.sign(sender_msg)
        transcript = hash_bytes(sender_msg, sender_sig, receiver_msg)
        key = derive_key(tx_x_sk.exchange(x25519_public(rx_x_pk)), session_id, transcript)
        box = aead(key)
        send_json(conn, meta)
        sent = 0; start = time.time()
        with open(path, 'rb') as f:
            for index, chunk in enumerate(iter(lambda: f.read(CHUNK_SIZE), b'')):
                aad = session_id + index.to_bytes(8, 'big') + meta_aad
                ct = box.encrypt(nonce_for(index), chunk, aad)
                send_json(conn, {'index': index, 'ciphertext': b64e(ct)})
                sent += len(chunk)
        mbps = (sent / 1024 / 1024) / max(time.time() - start, 0.001)
        print(f'OK: sent {sent} bytes, sha256={digest}, {mbps:.2f} MB/s')

if __name__ == '__main__':
    main()
