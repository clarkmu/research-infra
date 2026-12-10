"""Container health check over the service's own Unix socket.

    python -m research_storage.healthcheck           GET /v1/ready, exit 0 when ready
    python -m research_storage.healthcheck --print   print GET /v1/health (the contract body)

Runs as the service's uid, which the server admits for health and readiness only."""
from __future__ import annotations

import os
import socket
import sys


def get(path: str) -> tuple[int, bytes]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(os.environ.get("RI_STORAGE_API_SOCKET", "/run/ri-storage/api.sock"))
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: storage\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), body


def main(argv) -> int:
    try:
        if "--print" in argv:
            status, body = get("/v1/health")
            sys.stdout.write(body.decode())
            return 0
        status, _ = get("/v1/ready")
        return 0 if status == 200 else 1
    except (OSError, ValueError, IndexError):
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
