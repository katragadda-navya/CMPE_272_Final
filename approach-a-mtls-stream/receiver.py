#!/usr/bin/env python3
import argparse, os, socket, ssl, sys, time
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from common.io_utils import CHUNK_SIZE, atomic_output_path, quarantine, recv_exact, recv_json, sha256_file


def main():
    ap = argparse.ArgumentParser(description='Approach A receiver: mTLS TLS 1.3 streaming server')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9443)
    ap.add_argument('--out-dir', default='received-a')
    ap.add_argument('--ca', default='certs/ca.crt')
    ap.add_argument('--cert', default='certs/server.crt')
    ap.add_argument('--key', default='certs/server.key')
    args = ap.parse_args()

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    ctx.load_verify_locations(args.ca)
    ctx.verify_mode = ssl.CERT_REQUIRED

    with socket.create_server((args.host, args.port), reuse_port=False) as server:
        print(f'Approach A receiver listening on {args.host}:{args.port}')
        with ctx.wrap_socket(server.accept()[0], server_side=True) as conn:
            print('mTLS peer:', conn.getpeercert().get('subject'))
            meta = recv_json(conn)
            tmp, final = atomic_output_path(args.out_dir, meta['filename'])
            expected_size = int(meta['size'])
            expected_hash = meta['sha256']
            received = 0
            start = time.time()
            try:
                with open(tmp, 'wb') as out:
                    while received < expected_size:
                        to_read = min(CHUNK_SIZE, expected_size - received)
                        data = recv_exact(conn, to_read)
                        out.write(data)
                        received += len(data)
                    out.flush(); os.fsync(out.fileno())
                got_hash = sha256_file(tmp)
                if received != expected_size or got_hash != expected_hash:
                    raise ValueError(f'hash/size verification failed: {got_hash} != {expected_hash}')
                os.replace(tmp, final)
                mbps = (received / 1024 / 1024) / max(time.time() - start, 0.001)
                print(f'OK: wrote {final} ({received} bytes), sha256={got_hash}, {mbps:.2f} MB/s')
            except Exception:
                quarantine(tmp)
                raise

if __name__ == '__main__':
    main()
