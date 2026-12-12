#!/usr/bin/env python3
"""DEP-1 reverse-proxy chain acceptance (local stand-in for the OpenShift side).

    python3 -I deploy/acceptance/dep1_chain.py --ingress-env ~/.config/research-infra/ingress.env --out <dir>

What runs: the rendered OpenShift proxy configuration (deploy/openshift) in a disposable container
``ri-acc-dep1-ocp-proxy`` (host network, loopback ports 18444/18445 instead of the pod's 8080/8081,
the unprivileged image the Deployment uses, the client certificate the Secret would hold), in front of
the running Spark restricted ingress (mutual TLS). Then:
  * the browser part (dep1_chain_browser.mjs): JupyterLab, kernel and terminal WebSockets, an idle
    WebSocket beyond 60 s, a large chunked JupyterLab upload, the Keycloak sign-in page;
  * Spark Chat: an NDJSON turn stream (arrival times), a 1 GiB resumable upload interrupted mid-chunk
    and resumed, published and read back (SHA-256);
  * Keycloak path restrictions, back-channel paths not published, unknown hosts, mutual TLS refusal,
    forwarded-header trust and Cache-Control.
Synthetic account int1-alice only. The proxy container is removed at the end.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "deploy" / "ingress"))
from render import read_env  # noqa: E402

PROXY = "ri-acc-dep1-ocp-proxy"
PROXY_IMAGE = "nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6"
PORT, PROBE = 18444, 18445
ORIGIN = "http://127.0.0.1:15180"           # the INT-1 deployment's allowed origin (development URLs)
results: list[dict] = []


def check(name, ok, **detail):
    results.append({"name": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + " " + json.dumps(detail, default=str)[:400], flush=True)


def sh(*cmd, check_rc=True, **kw):
    r = subprocess.run(list(cmd), text=True, capture_output=True, **kw)
    if check_rc and r.returncode:
        raise RuntimeError(f"{cmd[:3]}: {r.returncode} {r.stderr[-500:]}")
    return r


def req(host, method, path, body=None, headers=None, port=PORT, timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, body=body, headers={"Host": host, **(headers or {})})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data


def setup_proxy(env, out: Path, pki: Path):
    work = out / "ocp"
    work.mkdir(parents=True, exist_ok=True)
    params = work / "openshift.env"
    params.write_text(
        f"OCP_NAMESPACE=ri-acc-local\nOCP_REPLICAS=1\nOCP_CHAT_HOST={env['INGRESS_CHAT_HOST']}\n"
        f"OCP_HUB_HOST={env['INGRESS_HUB_HOST']}\nOCP_AUTH_HOST={env['INGRESS_AUTH_HOST']}\n"
        f"OCP_SPARK_ADDRESS={env['INGRESS_LISTEN'].rpartition(':')[0]}\nOCP_SPARK_PORT={env['INGRESS_LISTEN'].rpartition(':')[2]}\n"
        f"OCP_SPARK_TLS_NAME=spark-ingress.research-infra.internal\nOCP_PROXY_IMAGE=docker.io/{PROXY_IMAGE}\n"
        "OCP_TEST_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal@sha256:969c614c9128a36df6652a1b2a4e8cd20f3bb8ee0e95b4a2942389d374e82d74\n")
    sh(sys.executable, "-I", str(REPO / "deploy/openshift/render.py"), "--env", str(params), "--out", str(work))
    conf = (work / "nginx.conf").read_text()
    # host network stand-in for the pod: loopback ports instead of 8080/8081 (test only)
    conf = conf.replace("listen 8080 default_server;", f"listen 127.0.0.1:{PORT} default_server;")
    conf = conf.replace("listen 8080;", f"listen 127.0.0.1:{PORT};").replace("listen 8081;", f"listen 127.0.0.1:{PROBE};")
    (work / "nginx.local.conf").write_text(conf)
    tls = work / "tls"
    tls.mkdir(mode=0o700, exist_ok=True)
    for src, dst in (("ca.crt", "ca.crt"), ("client.crt", "tls.crt"), ("client.key", "tls.key")):
        (tls / dst).write_bytes((pki / src).read_bytes())
        os.chmod(tls / dst, 0o600)
    sh("docker", "rm", "-f", PROXY, check_rc=False)
    sh("docker", "run", "-d", "--name", PROXY, "--label", "org.research-infra.env=acceptance", "--network", "host",
       "--user", f"{os.getuid()}:{os.getgid()}", "--read-only", "--tmpfs", "/tmp:rw,size=256m", "--cap-drop", "ALL",
       "--security-opt", "no-new-privileges:true",
       "-v", f"{work / 'nginx.local.conf'}:/etc/ri-proxy/conf/nginx.conf:ro", "-v", f"{tls}:/etc/ri-proxy/tls:ro",
       PROXY_IMAGE, "nginx", "-g", "daemon off;", "-c", "/etc/ri-proxy/conf/nginx.conf")
    for _ in range(40):
        try:
            if req("probe", "GET", "/healthz", port=PROBE)[0] == 200:
                return work
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError("proxy did not start: " + sh("docker", "logs", PROXY, check_rc=False).stderr[-800:])


def tls_get(host_header, cert: bool, pki: Path, listen: str, path="/.ri-ingress/health"):
    addr, _, port = listen.rpartition(":")
    ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
    if cert:
        ctx.load_cert_chain(str(pki / "client.crt"), str(pki / "client.key"))
    try:
        with socket.create_connection((addr, int(port)), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname="spark-ingress.research-infra.internal") as s:
                s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while chunk := s.recv(65536):
                    data += chunk
        return int(data.split(b" ", 2)[1]), data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")
    except (ssl.SSLError, OSError) as exc:
        return 0, type(exc).__name__


def chat_stream(host, cookie):
    h = {"Cookie": f"sparkchat2_session={cookie}", "Origin": ORIGIN, "Content-Type": "application/json"}
    st, _, body = req(host, "POST", "/api/conversations", body="{}", headers=h)
    conv = json.loads(body)
    cid = conv.get("id") or conv.get("conversation_id")
    st2, _, body = req(host, "POST", f"/api/conversations/{cid}/turns", headers=h, body=json.dumps(
        {"content": "Write the numbers from 1 to 40, each on its own line, with no other text.",
         "attachments": [], "client_id": "dep1" + secrets.token_hex(8)}))
    turn = json.loads(body)
    tid = turn.get("turn_id") or turn.get("id")
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=300)
    t0 = time.monotonic()
    c.request("GET", f"/api/turns/{tid}/events", headers={"Host": host, "Cookie": f"sparkchat2_session={cookie}"})
    r = c.getresponse()
    arrivals, types = [], []
    buf = b""
    while True:
        chunk = r.read1(65536)
        if not chunk:
            break
        now = time.monotonic() - t0
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip():
                ev = json.loads(line)
                arrivals.append(round(now, 3))
                types.append(ev.get("type"))
    c.close()
    return {"status": [st, st2, r.status], "events": len(arrivals), "first_s": arrivals[0] if arrivals else None,
            "last_s": arrivals[-1] if arrivals else None, "distinct_arrival_times": len(set(arrivals)),
            "content_type": r.getheader("content-type"), "cache_control": r.getheader("cache-control"),
            "terminal": types[-1] if types else None, "conversation": cid}


def chat_upload(host, cookie, size, chunk=32 * 1024 * 1024):
    """Resumable upload of `size` deterministic bytes: one chunk is interrupted halfway (connection
    closed), the offset is re-read and the upload resumed; then published and read back."""
    def data_at(offset, n):
        out = bytearray()
        block = offset // 65536
        while len(out) < n + (offset % 65536):
            out += hashlib.sha256(block.to_bytes(8, "big")).digest() * 2048
            block += 1
        start = offset % 65536
        return bytes(out[start:start + n])
    whole = hashlib.sha256()
    for off in range(0, size, chunk):
        whole.update(data_at(off, min(chunk, size - off)))
    name = f"dep1-chain-{secrets.token_hex(4)}.bin"
    meta = ",".join(f"{k} {base64.b64encode(v.encode()).decode()}" for k, v in
                    (("name", name), ("path", ""), ("location", "personal"), ("on_conflict", "fail")))
    base = {"Cookie": f"sparkchat2_session={cookie}", "Origin": ORIGIN, "Tus-Resumable": "1.0.0"}
    st, hdr, body = req(host, "POST", "/api/uploads", headers={**base, "Upload-Length": str(size), "Upload-Metadata": meta})
    made = json.loads(body)
    url, key = hdr.get("location"), made["source_key"]
    offset, interrupted, t0 = 0, False, time.monotonic()
    while offset < size:
        n = min(chunk, size - offset)
        data = data_at(offset, n)
        headers = {**base, "Content-Type": "application/offset+octet-stream", "Upload-Offset": str(offset),
                   "Spark-Source-Key": key, "Content-Length": str(n),
                   "Upload-Checksum": "sha256 " + base64.b64encode(hashlib.sha256(data).digest()).decode()}
        if not interrupted and offset >= size // 2:
            interrupted = True              # send half the chunk, then drop the connection
            s = socket.create_connection(("127.0.0.1", PORT), timeout=30)
            head = f"PATCH {url} HTTP/1.1\r\nHost: {host}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
            s.sendall(head.encode() + data[: n // 2])
            s.close()
            time.sleep(1)
            st, hdr, _ = req(host, "HEAD", url, headers=base)
            offset_after = int(hdr.get("upload-offset", -1))
            resumed_from = offset_after
            offset = offset_after
            continue
        st, hdr, body = req(host, "PATCH", url, body=data, headers=headers, timeout=300)
        if st != 204:
            return {"verified": False, "interrupted_at_half": interrupted, "status": st,
                    "body": body[:300].decode("utf-8", "replace"), "offset": offset}
        offset = int(hdr["upload-offset"])
    seconds = time.monotonic() - t0
    st, _, body = req(host, "POST", f"{url}/publish", body="{}", headers={**base, "Content-Type": "application/json"})
    published = json.loads(body).get("upload", {})
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=300)
    c.request("GET", f"/api/files/content?path={name}&location=personal", headers={"Host": host, "Cookie": base["Cookie"]})
    r = c.getresponse()
    back = hashlib.sha256()
    got = 0
    while chunk_ := r.read(1 << 20):
        back.update(chunk_)
        got += len(chunk_)
    c.close()
    # remove the test file (recoverable trash of the synthetic account)
    req(host, "POST", "/api/files/trash", body=json.dumps({"path": name, "location": "personal"}),
        headers={**base, "Content-Type": "application/json"})
    return {"verified": back.hexdigest() == whole.hexdigest() and got == size, "bytes": size, "upload_seconds": round(seconds, 1),
            "mib_per_s": round(size / 1048576 / seconds, 1), "interrupted_at_half": interrupted,
            "resumed_from": resumed_from, "chunk": chunk, "published": published.get("state"),
            "download_status": r.status, "sha256_match": back.hexdigest() == whole.hexdigest()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ingress-env", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--upload-bytes", type=int, default=1 << 30)
    a = ap.parse_args()
    env = read_env(a.ingress_env)
    pki = Path(env["INGRESS_PKI_DIR"])
    a.out.mkdir(parents=True, exist_ok=True)
    chat, hub, auth = env["INGRESS_CHAT_HOST"], env["INGRESS_HUB_HOST"], env["INGRESS_AUTH_HOST"]
    cookie_file = a.out / ".chat-cookie.json"
    try:
        setup_proxy(env, a.out, pki)
        check("proxy_started_unprivileged", True, image=PROXY_IMAGE.split("@")[0])
        # --- mutual TLS at the Spark ingress ------------------------------------------------
        code, body = tls_get("x", True, pki, env["INGRESS_LISTEN"])
        check("ingress_health_with_client_certificate", code == 200, response=body.strip())
        code, body = tls_get("x", False, pki, env["INGRESS_LISTEN"])
        check("ingress_refuses_without_client_certificate", code in (0, 400), status=code)
        code, _ = tls_get("unknown.example.edu", True, pki, env["INGRESS_LISTEN"], path="/")
        check("ingress_unknown_host_misdirected", code == 421, status=code)
        # --- routing, published paths, caching ------------------------------------------------
        st, h, _ = req(chat, "GET", "/")
        check("chat_page_through_chain_no_store", st == 200 and h.get("cache-control") == "no-store", status=st,
              cache_control=h.get("cache-control"))
        st, h, body = req(chat, "GET", "/")
        asset = re.search(rb'/assets/[^"]+\.js', body)
        st2, h2, _ = req(chat, "GET", asset.group().decode()) if asset else (0, {}, b"")
        check("static_assets_keep_caching", st2 == 200 and "immutable" in (h2.get("cache-control") or ""),
              cache_control=h2.get("cache-control"))
        st, h, _ = req(hub, "GET", "/hub/login")
        check("hub_login_through_chain_no_store", st == 200 and h.get("cache-control") == "no-store", status=st)
        st, _, _ = req("unknown.example.edu", "GET", "/")
        check("proxy_unknown_host_refused", st == 421, status=st)
        bc = (req(chat, "POST", "/api/auth/oidc/backchannel-logout", body="logout_token=x",
                  headers={"Content-Type": "application/x-www-form-urlencoded"})[0],
              req(hub, "POST", "/hub/research/backchannel-logout", body="logout_token=x",
                  headers={"Content-Type": "application/x-www-form-urlencoded"})[0])
        check("backchannel_endpoints_not_published", bc == (404, 404), statuses=bc)
        allowed = {p: req(auth, "GET", p)[0] for p in (
            "/realms/research/.well-known/openid-configuration", "/realms/research/protocol/openid-connect/certs",
            "/realms/research/protocol/openid-connect/auth")}
        page = req(auth, "GET", "/realms/research/protocol/openid-connect/auth")[2]
        res = re.search(rb'/resources/[^"\']+\.css', page)
        if res:
            allowed[res.group().decode()] = req(auth, "GET", res.group().decode())[0]
        check("keycloak_signin_paths_published", all(s in (200, 400) for s in allowed.values()) and res is not None,
              statuses=allowed)
        blocked = {p: req(auth, "GET" if "token" not in p else "POST", p)[0] for p in (
            "/admin/", "/admin/master/console/", "/admin/realms/research/users", "/realms/master/",
            "/realms/master/protocol/openid-connect/auth", "/realms/research/protocol/openid-connect/token",
            "/realms/research/protocol/openid-connect/token/introspect", "/realms/research/protocol/openid-connect/userinfo",
            "/realms/research/protocol/openid-connect/revoke", "/realms/research/account",
            "/realms/research/clients-registrations/openid-connect", "/realms/research/broker/x/endpoint",
            "/realms/research/protocol/openid-connect/auth/../token", "/metrics", "/health")}
        check("keycloak_other_paths_refused", all(s == 404 for s in blocked.values()), statuses=blocked)
        # --- forwarded headers: the router's address is kept, a forged prefix is not trusted ---
        marker = "/dep1-xff-" + secrets.token_hex(4)
        req(hub, "GET", marker, headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.7", "X-Forwarded-Proto": "http",
                                         "X-Forwarded-Host": "evil.example"})
        time.sleep(1)
        log = sh("docker", "logs", "--since", "1m", env.get("INGRESS_CONTAINER", "ri-dev-ingress"), check_rc=False).stdout
        line = next((l for l in log.splitlines() if marker in l), "")
        check("forwarded_for_resolved_to_router_supplied_address", line.startswith("198.51.100.7 "), log_line=line[:200])
        # --- browser part ------------------------------------------------------------------
        node = "/usr/lib/code-server/lib/node"
        r = subprocess.run([node, str(REPO / "deploy/acceptance/dep1_chain_browser.mjs"), str(a.out / "browser"),
                            str(cookie_file)], text=True, capture_output=True, timeout=1500,
                           env={**os.environ, "PLAYWRIGHT_DIR": str(Path.home() / "code/spark-chat-v2/web"),
                                "DEP1_HUB_HOST": hub, "DEP1_CHAT_HOST": chat, "DEP1_AUTH_HOST": auth,
                                "DEP1_PROXY_PORT": str(PORT)})
        print(r.stdout[-3000:], r.stderr[-1000:])
        sub = json.loads((a.out / "browser/dep1-chain-browser.json").read_text())["checks"]
        for c in sub:
            check("browser_" + c["name"], c["ok"], **{("result" if k == "ok" else k): v for k, v in c["detail"].items()})
        cookie = json.loads(cookie_file.read_text())["sparkchat2_session"]
        # --- Spark Chat streaming --------------------------------------------------------------
        s = chat_stream(chat, cookie)
        spread = (s["last_s"] or 0) - (s["first_s"] or 0)
        check("chat_turn_stream_unbuffered_through_chain", s["events"] >= 10 and spread >= 1.0
              and s["distinct_arrival_times"] >= 5 and s["content_type"] == "application/x-ndjson", **s)
        # --- Spark Chat resumable upload -------------------------------------------------------
        u = chat_upload(chat, cookie, a.upload_bytes)
        check("chat_resumable_upload_1gib_interrupted_and_resumed", u["verified"] and u["interrupted_at_half"], **u)
    except Exception as exc:  # noqa: BLE001
        check("harness_completed", False, error=f"{type(exc).__name__}: {exc}"[:600])
    finally:
        if cookie_file.exists():
            cookie_file.unlink()
        sh("docker", "logs", PROXY, check_rc=False)
        (a.out / "ocp-proxy.log").write_text(sh("docker", "logs", "--tail", "400", PROXY, check_rc=False).stdout[-60000:])
        sh("docker", "rm", "-f", PROXY, check_rc=False)
        tls = a.out / "ocp" / "tls"
        if tls.exists():
            for f in tls.iterdir():
                f.unlink()
            tls.rmdir()
    failed = [c for c in results if not c["ok"]]
    (a.out / "dep1-chain.json").write_text(json.dumps({"checks": results, "failed": len(failed)}, indent=1, default=str))
    print(json.dumps({"checks": len(results), "failed": len(failed)}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
