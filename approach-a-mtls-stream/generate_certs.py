#!/usr/bin/env python3
from pathlib import Path
import subprocess, sys

CERT_DIR = Path(__file__).parent / 'certs'
CERT_DIR.mkdir(exist_ok=True)

def run(cmd):
    print('+', ' '.join(cmd))
    subprocess.check_call(cmd, cwd=CERT_DIR)

if __name__ == '__main__':
    run(['openssl','genrsa','-out','ca.key','4096'])
    Path(CERT_DIR / 'ca.cnf').write_text('[req]\ndistinguished_name=req\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
    # Extension file retained for readability.
    Path(CERT_DIR / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
    run(['openssl','req','-x509','-new','-nodes','-key','ca.key','-sha256','-days','3650','-subj','/CN=CMPE272 Demo CA','-out','ca.crt','-extensions','v3_ca','-config','ca.cnf'])
    for name in ['server','client']:
        run(['openssl','genrsa','-out',f'{name}.key','2048'])
        run(['openssl','req','-new','-key',f'{name}.key','-subj',f'/CN={name}','-out',f'{name}.csr'])
        ext = 'serverAuth' if name == 'server' else 'clientAuth'
        Path(CERT_DIR / f'{name}.ext').write_text(f'extendedKeyUsage={ext}\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
        run(['openssl','x509','-req','-in',f'{name}.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-out',f'{name}.crt','-days','825','-sha256','-extfile',f'{name}.ext'])
    print('Certificates created under', CERT_DIR)
