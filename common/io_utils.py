import hashlib, json, os, socket, struct, time
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # 1 MiB keeps memory bounded while reducing per-chunk overhead.
MAX_JSON = 10 * 1024 * 1024


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(CHUNK_SIZE), b''):
            h.update(block)
    return h.hexdigest()


def send_all(sock: socket.socket, data: bytes) -> None:
    sock.sendall(data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError(f'connection closed while reading {n} bytes')
        data.extend(part)
    return bytes(data)


def send_json(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, separators=(',', ':'), sort_keys=True).encode()
    if len(data) > MAX_JSON:
        raise ValueError('JSON frame too large')
    send_all(sock, struct.pack('!I', len(data)) + data)


def recv_json(sock: socket.socket) -> dict:
    (n,) = struct.unpack('!I', recv_exact(sock, 4))
    if n > MAX_JSON:
        raise ValueError('JSON frame too large')
    return json.loads(recv_exact(sock, n).decode())


def atomic_output_path(output_dir: str | Path, filename: str) -> tuple[Path, Path]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name
    final = out_dir / safe_name
    tmp = out_dir / (safe_name + '.part')
    return tmp, final


def quarantine(path: str | Path) -> None:
    p = Path(path)
    if p.exists():
        p.rename(p.with_suffix(p.suffix + f'.bad-{int(time.time())}'))
