#!/usr/bin/env python3
import argparse, os
p = argparse.ArgumentParser()
p.add_argument('path')
p.add_argument('--size-gb', type=int, default=4)
p.add_argument('--random', action='store_true', help='Use os.urandom; slower. Default writes zeros.')
args = p.parse_args()
chunk = 1024 * 1024
remaining = args.size_gb * 1024
with open(args.path, 'wb') as f:
    for _ in range(remaining):
        f.write(os.urandom(chunk) if args.random else b'\0' * chunk)
print(f'wrote {args.path}: {args.size_gb} GiB')
