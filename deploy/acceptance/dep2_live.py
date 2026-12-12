"""DEP-2 live acceptance: the integrated Surtr (Spark Chat INT-1) and JupyterHub INT-2 deployments
against the final NAS-backed storage deployment. Not a disposable harness: it drives the running
applications with synthetic accounts and leaves its files in their NAS Personal spaces (dep2-<stamp>/).

    ~/code/spark-chat-v2/.venv/bin/python deploy/acceptance/dep2_live.py --out <evidence dir>

Uses the INT-1 live-check helpers (real Keycloak sign-in, resumable upload, turns) from
~/code/spark-chat-v2/acceptance/int1_check.py. JupyterLab servers are started with the hub's
acceptance service token; work inside them runs as the notebook user (docker exec), with the image's
own Python and R. Passwords and tokens are read from 0600 files and never printed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

SPARK = Path.home() / "code/spark-chat-v2"
spec = importlib.util.spec_from_file_location("int1_check", SPARK / "acceptance/int1_check.py")
ic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ic)
from pymongo import MongoClient  # noqa: E402  (Spark Chat's venv)

DATABASE = os.environ.get("DEP2_DATABASE", "spark_chat_int1_nas")
ic.db = lambda: MongoClient("mongodb://127.0.0.1:27017/", serverSelectionTimeoutMS=3000, tz_aware=True)[DATABASE]
HUB = "http://127.0.0.1:18000"
HUB_TOKEN = (Path.home() / ".local/state/jupyterhub-int2/acceptance.token").read_text().strip()
NAS_ROOT = "/mnt/nas/research/research-infra/persistent"
check, j = ic.check, ic.j


def hub(method: str, path: str, **kw) -> httpx.Response:
    return httpx.request(method, HUB + "/hub/api" + path, headers={"Authorization": f"token {HUB_TOKEN}"}, timeout=60, **kw)


def container(user: str) -> str:
    return "jupyterhub-int2-" + user.replace("-", "-2d")


def sh(user: str, script: str, *, lang: str = "bash", stdin: str | None = None) -> subprocess.CompletedProcess:
    cmd = {"bash": ["bash", "-c", script], "python": ["python3", "-c", script], "r": ["Rscript", "-e", script]}[lang]
    return subprocess.run(["docker", "exec", "-i", container(user), *cmd], input=stdin, text=True, capture_output=True, timeout=300)


def hub_login(user: str) -> str:
    """Browser-equivalent hub sign-in (Keycloak authorization code). The hub starts a server only for a
    researcher whose sign-in is current, so the test signs in as the researcher would."""
    accounts = {**json.loads((Path.home() / ".config/jupyterhub-int2/test-accounts.json").read_text()), **ic.accounts()}
    account = accounts[user]
    c = httpx.Client(timeout=60, follow_redirects=False)
    r = c.get(HUB + "/hub/oauth_login", params={"next": "/hub/home"})
    for _ in range(5):
        if r.status_code not in (301, 302, 303) or "8480" in r.headers.get("location", ""):
            break
        r = c.get(httpx.URL(str(r.url)).join(r.headers["location"]))
    page = c.get(r.headers["location"])
    import html as _html, re as _re
    m = _re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page.text)
    if not m:
        return "no-login-form"
    r = c.post(_html.unescape(m.group(1)), data={"username": account.get("username", user), "password": account["password"],
                                                "credentialId": ""}, headers={"Origin": "http://127.0.0.1:8480"})
    if r.status_code != 302:
        return f"keycloak status {r.status_code}"
    r = c.get(r.headers["location"])
    return r.headers.get("location", f"status {r.status_code}")


def start_server(user: str) -> float | None:
    t0 = time.monotonic()
    r = hub("POST", f"/users/{user}/server")
    if r.status_code not in (201, 202, 400):     # 400: already running
        return None
    for _ in range(120):
        u = hub("GET", f"/users/{user}").json()
        if u.get("servers", {}).get("", {}).get("ready"):
            return round(time.monotonic() - t0, 1)
        time.sleep(1)
    return None


def until(fn, timeout: float, step: float = 0.5):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            if fn():
                return round(time.monotonic() - t0, 2)
        except Exception:
            pass
        time.sleep(step)
    return None


def mount_of(user: str, path: str) -> dict:
    r = sh(user, f"findmnt -J -T {path} -o TARGET,SOURCE,FSTYPE,OPTIONS")
    try:
        return json.loads(r.stdout)["filesystems"][0]
    except (ValueError, KeyError, IndexError):
        return {"error": r.stderr.strip()[:200]}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d%H%M%S")
    folder = f"dep2-{stamp}"
    acc = ic.accounts()
    alice_pid = acc["int1-alice"]["principal_id"]

    # --- deployment facts
    health = j(httpx.get("http://127.0.0.1:18780/api/health"))
    check("surtr_api_health", health.get("status") == "ok" and health.get("storage", {}).get("status") == "ok"
          and health.get("database") == DATABASE, database=health.get("database"), storage=health.get("storage"))
    page = httpx.get("http://127.0.0.1:15180/").text
    check("surtr_branding_served", "<title>Surtr</title>" in page and "/brand/surtr-icon.svg" in page
          and httpx.get("http://127.0.0.1:15180/brand/surtr-logo-light.svg").status_code == 200)

    # --- JupyterLab servers (alice: both applications; int2-jo: JupyterHub only, share recipient)
    for user in ("int1-alice", "int2-jo"):
        where = hub_login(user)
        check(f"hub_sign_in_{user}", "/hub/" in where or where.startswith("/user/"), where=where)
        took = start_server(user)
        check(f"jupyterlab_started_{user}", took is not None, seconds=took)
    home_alice = sh("int1-alice", "echo $HOME").stdout.strip()
    research = mount_of("int1-alice", "/research/Personal")
    home = mount_of("int1-alice", home_alice)
    scratch = mount_of("int1-alice", "/srv/scratch")
    check("home_on_nas", home.get("fstype", "").startswith("nfs") and "10.10.50.2:/volume1/research" in home.get("source", "")
          and "/research-infra/persistent/" in home.get("source", ""), home=home, path=home_alice)
    check("research_view_on_nas", research.get("fstype", "").startswith("nfs")
          and "/research-infra/persistent/" in research.get("source", ""), research=research)
    check("scratch_on_nvme", scratch.get("fstype") == "ext4" and "nvme" in scratch.get("source", ""), scratch=scratch)
    marker = f"home-{stamp}"
    sh("int1-alice", f"import os; open(os.path.expanduser('~/.dep2-home-marker'), 'w').write({marker!r})", lang="python")
    native_home = Path(NAS_ROOT, "users", alice_pid, "home", ".dep2-home-marker")
    check("home_file_native_on_nas", native_home.exists() and native_home.read_text() == marker,
          path=str(native_home).replace(alice_pid, "<alice>"))

    # --- 1. Surtr upload appears in JupyterLab (same bytes, natively on the NAS)
    alice, where = ic.login("int1-alice")
    check("surtr_sign_in_alice", where in ("/", "http://127.0.0.1:15180/"), where=where)
    alice.post("/api/files/folder", json={"path": "", "name": folder}).raise_for_status()
    up = ic.upload(alice, "measurements.csv", ic.CSV, path=folder)
    check("surtr_upload_published", up.get("state") == "published", resumed_at=up.get("resumed_at"))
    took = until(lambda: sh("int1-alice", f"sha256sum /research/Personal/{folder}/measurements.csv").stdout.split()[0] == sha(ic.CSV), 30)
    check("surtr_upload_visible_in_jupyterlab", took is not None, seconds=took)
    nas_copy = Path(NAS_ROOT, "users", alice_pid, "personal", folder, "measurements.csv")
    if not nas_copy.exists():
        found = subprocess.run(["find", NAS_ROOT, "-path", f"*{folder}/measurements.csv"], capture_output=True, text=True).stdout.split()
        nas_copy = Path(found[0]) if found else nas_copy
    check("surtr_upload_native_on_nas", nas_copy.exists() and sha(nas_copy.read_bytes()) == sha(ic.CSV),
          path=str(nas_copy).replace(alice_pid, "<alice>"))

    # --- 2/3. JupyterLab-created files with the image's native Python and R; visible in Surtr
    py = (f"import csv, json, statistics\nrows = list(csv.DictReader(open('/research/Personal/{folder}/measurements.csv')))\n"
          "v = [float(r['value']) for r in rows]\n"
          f"json.dump({{'n': len(v), 'mean': round(statistics.mean(v), 4), 'sd': round(statistics.stdev(v), 4)}}, "
          f"open('/research/Personal/{folder}/python_summary.json', 'w'), sort_keys=True)\n"
          f"print(open('/research/Personal/{folder}/python_summary.json').read())")
    rp = sh("int1-alice", py, lang="python")
    py_out = json.loads(rp.stdout or "{}") if rp.returncode == 0 else {}
    check("jupyterlab_native_python_reads", py_out.get("n") == 40 and abs(py_out.get("mean", 0) - ic.CSV_MEAN) < 1e-6,
          out=py_out, err=rp.stderr[-300:])
    rs = (f"d <- read.csv('/research/Personal/{folder}/measurements.csv'); "
          f"s <- aggregate(value ~ group, data = d, FUN = mean); "
          f"write.csv(s, '/research/Personal/{folder}/r_group_means.csv', row.names = FALSE); "
          f"cat(nrow(d), format(mean(d$value), nsmall = 4), R.version$major, '\\n')")
    rr = sh("int1-alice", rs, lang="r")
    r_parts = rr.stdout.split()
    check("jupyterlab_native_r_reads", rr.returncode == 0 and r_parts[:1] == ["40"] and abs(float(r_parts[1]) - ic.CSV_MEAN) < 1e-6,
          out=rr.stdout.strip(), err=rr.stderr[-300:])
    listing = j(alice.get("/api/files/list", params={"path": folder}))
    names = sorted(e["name"] for e in listing.get("entries", []))
    check("jupyterlab_files_listed_in_surtr", {"python_summary.json", "r_group_means.csv"} <= set(names), names=names)
    for name in ("python_summary.json", "r_group_means.csv"):
        ref = j(alice.post("/api/files/reference", json={"path": f"{folder}/{name}"})).get("ref")
        body = alice.get(f"/api/refs/{ref}/content").content if ref else b""
        native = sh("int1-alice", f"cat /research/Personal/{folder}/{name}").stdout.encode()
        check(f"jupyterlab_file_bytes_in_surtr_{name}", ref and body == native and len(body) > 0, bytes=len(body))

    # --- 4/5. Surtr Python execution on the JupyterLab file; Generated artifact in JupyterLab
    conv = j(alice.post("/api/conversations", json={"title": f"DEP-2 {stamp}"}))["id"]
    code = ("import csv, json, os, pathlib\n"
            f"g = list(csv.DictReader(open('/research/Personal/{folder}/r_group_means.csv')))\n"
            f"p = json.load(open('/research/Personal/{folder}/python_summary.json'))\n"
            "out = 'group,mean_value,overall_mean\\n' + ''.join(f\"{r['group']},{float(r['value']):.4f},{p['mean']:.4f}\\n\" for r in g)\n"
            f"pathlib.Path('/outputs/dep2_{stamp}_result.csv').write_text(out)\n"
            "print(json.dumps({'groups': len(g), 'n': p['n'], 'uid': os.getuid(), 'research': sorted(os.listdir('/research'))}))\n")
    tid, events = ic.turn(alice, conv, "Run exactly this Python code with python_execute (do not change it), then report "
                          "the printed JSON verbatim:\n```python\n" + code + "```")
    printed, statuses = ic.python_stdout(tid)
    check("surtr_python_execution", printed.get("groups") == 2 and printed.get("n") == 40 and printed.get("uid") == 1000
          and events and events[-1].get("type") == "turn_completed", printed=printed, status=statuses)
    art = next((x for x in ic.db().artifacts.find({"turn_id": tid}) if x["name"] == f"dep2_{stamp}_result.csv"), None)
    content = alice.get(f"/api/artifacts/{art['_id']}/content").content if art else b""
    check("surtr_generated_artifact", art is not None and len(content) > 0 and art.get("sha256") == sha(content)
          and art.get("infra", {}).get("space_id") == f"generated:{alice_pid}", sha256=art.get("sha256") if art else None)
    gen_path = {}

    def generated_in_lab():
        r = sh("int1-alice", f"find /research/Generated -name 'dep2_{stamp}_result.csv' -type f -exec sha256sum {{}} +")
        line = r.stdout.split()
        gen_path["line"] = line
        return len(line) >= 2 and line[0] == sha(content)
    took = until(generated_in_lab, 60)
    check("generated_visible_in_jupyterlab_same_bytes", took is not None and bool(content), seconds=took,
          path=(gen_path.get("line") or ["", ""])[1])
    w = sh("int1-alice", f"touch /research/Generated/dep2-write-test-{stamp} 2>&1; echo rc=$?")
    check("generated_read_only_in_jupyterlab", "rc=" in w.stdout and "rc=0" not in w.stdout and "Read-only file system" in w.stdout, out=w.stdout.strip()[-120:])

    # --- 6. Shared folder authorization and dynamic mounts (running JupyterLab of the recipient)
    folder_ref = j(alice.post("/api/files/reference", json={"path": folder})).get("ref")
    share = j(alice.post("/api/shares", json={"ref": folder_ref, "recipient": "int2-jo"}))
    check("share_folder_to_jupyter_user", share.get("state") == "available", share={k: share.get(k) for k in ("recipient", "state")})
    shared_path = f"/research/Shared/int1-alice/{folder}/measurements.csv"
    took = until(lambda: sh("int2-jo", f"sha256sum {shared_path}").stdout.split()[0] == sha(ic.CSV), 30)
    check("share_mounted_dynamically_in_running_lab", took is not None, seconds=took)
    w = sh("int2-jo", f"{{ echo x >> {shared_path}; }} 2>&1; echo rc=$?")
    check("share_read_only_for_recipient", "rc=" in w.stdout and "rc=0" not in w.stdout and "Read-only file system" in w.stdout,
          out=w.stdout.strip()[-160:])
    bob, where = ic.login("int1-bob")
    r = bob.get(f"/api/refs/{folder_ref}/children")
    check("share_not_visible_to_other_principal", r.status_code in (403, 404), status=r.status_code)
    other = sh("int2-jo", "ls /research/Personal; ls /research/Shared")
    jo_personal = sh("int2-jo", "ls -A /research/Personal").stdout.split()
    check("recipient_lab_has_no_owner_personal", other.returncode == 0 and folder not in jo_personal
          and "int1-alice" in sh("int2-jo", "ls /research/Shared").stdout.split(), personal=jo_personal)
    revoke = alice.delete(f"/api/shares/{share['id']}")
    took = until(lambda: sh("int2-jo", f"test -e {shared_path}; echo $?").stdout.strip() == "1", 30)
    check("share_revoked_unmounted_in_running_lab", revoke.status_code == 200 and took is not None, seconds=took)
    still = sh("int1-alice", f"sha256sum /research/Personal/{folder}/measurements.csv").stdout.split()[:1]
    check("owner_keeps_file_after_revoke", still == [sha(ic.CSV)])

    ic.RESULTS["details"]["_meta"] = {"folder": folder, "stamp": stamp, "database": DATABASE}
    (a.out / "dep2-live.json").write_text(json.dumps(ic.RESULTS, indent=2, default=str).replace(alice_pid, "<alice-principal>"))
    passed = sum(ic.RESULTS["checks"].values())
    total = len(ic.RESULTS["checks"])
    print(f"DEP-2 live acceptance: {passed}/{total}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
