#!/usr/bin/env python3
import argparse, os, socket, ssl, sys, time
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from common.io_utils import CHUNK_SIZE, send_all, send_json, sha256_file


def main():
    ap = argparse.ArgumentParser(description='Approach A sender: mTLS TLS 1.3 streaming client')
    ap.add_argument('file')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9443)
    ap.add_argument('--ca', default='certs/ca.crt')
    ap.add_argument('--cert', default='certs/client.crt')
    ap.add_argument('--key', default='certs/client.key')
    args = ap.parse_args()

    path = Path(args.file)
    digest = sha256_file(path)
    meta = {'filename': path.name, 'size': path.stat().st_size, 'sha256': digest, 'chunk_size': CHUNK_SIZE}

    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    start = time.time()
    with socket.create_connection((args.host, args.port), timeout=30) as raw:
        with ctx.wrap_socket(raw, server_hostname='localhost') as conn:
            send_json(conn, meta)
            sent = 0
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(CHUNK_SIZE), b''):
                    send_all(conn, chunk)
                    sent += len(chunk)
            mbps = (sent / 1024 / 1024) / max(time.time() - start, 0.001)
            time.sleep(0.2)
            print(f'OK: sent {sent} bytes, sha256={digest}, {mbps:.2f} MB/s')

if __name__ == '__main__':
    main()
