#!/usr/bin/env python3
import argparse, hashlib, json, os, socket, struct, sys, time
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from common.io_utils import CHUNK_SIZE, atomic_output_path, quarantine, recv_exact, recv_json, send_json
from crypto_utils import *


def main():
    ap = argparse.ArgumentParser(description='Approach B receiver: application-layer AEAD envelope over plain TCP')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9555)
    ap.add_argument('--out-dir', default='received-b')
    ap.add_argument('--receiver-key', default='../keys/receiver_ed25519_private.pem')
    ap.add_argument('--sender-pub', default='../keys/sender_ed25519_public.pem')
    args = ap.parse_args()

    receiver_sk = load_ed_private(args.receiver_key)
    sender_pk = load_ed_public(args.sender_pub)
    rx_x_sk, rx_x_pk = new_x25519_pair()
    receiver_chal = os.urandom(32)

    with socket.create_server((args.host, args.port)) as server:
        print(f'Approach B receiver listening on {args.host}:{args.port}')
        conn, _ = server.accept()
        with conn:
            hello = recv_json(conn)
            session_id = b64d(hello['session_id'])
            sender_x_pk = b64d(hello['x25519_pub'])
            sender_chal = b64d(hello['challenge'])
            sender_sig = b64d(hello['signature'])
            sender_msg = b'SENDER_HELLO|' + session_id + sender_x_pk + sender_chal
            sender_pk.verify(sender_sig, sender_msg)

            receiver_msg = b'RECEIVER_HELLO|' + session_id + rx_x_pk + receiver_chal + sender_chal
            send_json(conn, {
                'type': 'receiver_hello', 'x25519_pub': b64e(rx_x_pk), 'challenge': b64e(receiver_chal),
                'signature': b64e(receiver_sk.sign(receiver_msg))})

            transcript = hash_bytes(sender_msg, sender_sig, receiver_msg)
            key = derive_key(rx_x_sk.exchange(x25519_public(sender_x_pk)), session_id, transcript)
            box = aead(key)
            meta = recv_json(conn)
            meta_aad = json.dumps(meta, sort_keys=True, separators=(',', ':')).encode()
            signature = b64d(meta.pop('signature'))
            manifest_bytes = json.dumps(meta, sort_keys=True, separators=(',', ':')).encode()
            sender_pk.verify(signature, b'MANIFEST|' + session_id + manifest_bytes)

            tmp, final = atomic_output_path(args.out_dir, meta['filename'])
            expected_size = int(meta['size']); expected_hash = meta['sha256']; chunks = int(meta['chunks'])
            h = hashlib.sha256(); received = 0; start = time.time()
            try:
                with open(tmp, 'wb') as out:
                    for index in range(chunks):
                        frame = recv_json(conn)
                        if int(frame['index']) != index:
                            raise ValueError('chunk reordering detected')
                        ct = b64d(frame['ciphertext'])
                        aad = session_id + index.to_bytes(8, 'big') + meta_aad
                        pt = box.decrypt(nonce_for(index), ct, aad)
                        out.write(pt); h.update(pt); received += len(pt)
                    out.flush(); os.fsync(out.fileno())
                got_hash = h.hexdigest()
                if received != expected_size or got_hash != expected_hash:
                    raise ValueError(f'final verification failed: {got_hash} != {expected_hash}')
                os.replace(tmp, final)
                mbps = (received / 1024 / 1024) / max(time.time() - start, 0.001)
                print(f'OK: wrote {final} ({received} bytes), sha256={got_hash}, {mbps:.2f} MB/s')
            except Exception:
                quarantine(tmp)
                raise

if __name__ == '__main__':
    main()
