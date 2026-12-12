#!/usr/bin/env python3
"""DEP-1 public-mode rehearsal: the single-logout browser acceptance at the public https URLs,
through the whole chain, on loopback only.

    python3 -I deploy/acceptance/dep1_public_rehearsal.py --ingress-env ~/.config/research-infra/ingress.env --out <dir>

Chain: Chrome (public hostnames, port 443 mapped to 127.0.0.1:18446) -> ``ri-acc-dep1-edge`` (TLS with a
throwaway self-signed certificate; stands in for the OpenShift router's edge Route: sets
X-Forwarded-For/Proto) -> ``ri-acc-dep1-ocp-proxy`` (the rendered OpenShift proxy configuration,
unprivileged image) -> mutual TLS -> the Spark restricted ingress -> applications.
Requires the deployments to be switched to public mode first (docs/DEPLOYMENT-DEP1.md, rehearsal);
both containers are removed at the end. Nothing listens beyond loopback.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dep1_chain as chain  # noqa: E402

EDGE = "ri-acc-dep1-edge"
EDGE_PORT = 18446
EDGE_IMAGE = "nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ingress-env", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    env = chain.read_env(a.ingress_env)
    chat, hub, auth = env["INGRESS_CHAT_HOST"], env["INGRESS_HUB_HOST"], env["INGRESS_AUTH_HOST"]
    a.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="dep1-edge-", dir=os.environ.get("TMPDIR")))
    rc = 1
    try:
        chain.setup_proxy(env, a.out, Path(env["INGRESS_PKI_DIR"]))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=ri-demo edge (rehearsal)", "-addext",
                        f"subjectAltName=DNS:{chat},DNS:{hub},DNS:{auth}", "-keyout", str(work / "edge.key"),
                        "-out", str(work / "edge.crt")], check=True, capture_output=True)
        (work / "nginx.conf").write_text(f"""
worker_processes 1; pid /tmp/nginx.pid; error_log /dev/stderr warn;
events {{ worker_connections 1024; }}
http {{
  client_body_temp_path /tmp/cb; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f; uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s;
  map $http_upgrade $connection_upgrade {{ default upgrade; "" ""; }}
  access_log /dev/stdout;
  server {{
    listen 127.0.0.1:{EDGE_PORT} ssl;
    ssl_certificate /edge/edge.crt; ssl_certificate_key /edge/edge.key;
    client_max_body_size 0; proxy_buffering off; proxy_request_buffering off; proxy_http_version 1.1;
    proxy_read_timeout 3600s; proxy_send_timeout 3600s;
    location / {{
      proxy_pass http://127.0.0.1:{chain.PORT};
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
    }}
  }}
}}
""")
        os.chmod(work, 0o755)
        for f in work.iterdir():
            os.chmod(f, 0o644)
        subprocess.run(["docker", "rm", "-f", EDGE], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", EDGE, "--label", "org.research-infra.env=acceptance",
                        "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}", "--read-only", "--tmpfs", "/tmp",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "-v", f"{work}:/edge:ro",
                        EDGE_IMAGE, "nginx", "-g", "daemon off;", "-c", "/edge/nginx.conf"], check=True, capture_output=True)
        rules = ", ".join(f"MAP {h}:443 127.0.0.1:{EDGE_PORT}" for h in (chat, hub, auth))
        r = subprocess.run(["/usr/lib/code-server/lib/node", str(HERE / "dep1_browser.mjs"), str(a.out / "browser")],
                           text=True, capture_output=True, timeout=1500,
                           env={**os.environ, "PLAYWRIGHT_DIR": str(Path.home() / "code/spark-chat-v2/web"),
                                "DEP1_CHAT": f"https://{chat}", "DEP1_HUB": f"https://{hub}", "DEP1_HOST_RULES": rules})
        print(r.stdout[-6000:], r.stderr[-2000:])
        rc = r.returncode
    finally:
        for name, log in ((EDGE, "edge.log"), (chain.PROXY, "ocp-proxy.log")):
            out = subprocess.run(["docker", "logs", "--tail", "2000", name], text=True, capture_output=True)
            (a.out / log).write_text(out.stdout[-200000:] + out.stderr[-20000:])
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        for f in work.iterdir():
            f.unlink()
        work.rmdir()
        tls = a.out / "ocp" / "tls"
        if tls.exists():
            for f in tls.iterdir():
                f.unlink()
            tls.rmdir()
    print(json.dumps({"returncode": rc}))
    return rc


if __name__ == "__main__":
    sys.exit(main())
