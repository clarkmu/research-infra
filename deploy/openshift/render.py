#!/usr/bin/env python3
"""Render the OpenShift reverse proxy (DEP-1) from a parameter file. Stdlib only.

    python3 -I deploy/openshift/render.py --env ~/.config/research-infra/openshift.env --out <dir>

Writes <dir>/nginx.conf (for the ConfigMap), <dir>/manifests.yaml (Deployment, Service,
NetworkPolicy, three Routes), <dir>/connectivity-test.yaml (one-shot Job) and <dir>/egress-probe.yaml
(DEP-2: one-shot Job that opens bare TCP connections to the Spark's existing SSH port so that the
Spark's sshd journal shows the namespace's egress address; it needs no secret and no new listener,
and must run BEFORE the ingress allowlist is set). Every site value
(namespace, hostnames, the Spark's address) comes from the parameter file; nothing is assumed.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ingress"))
from render import HOST_RE, ConfigError, read_env  # noqa: E402

REQUIRED = ("OCP_NAMESPACE", "OCP_CHAT_HOST", "OCP_HUB_HOST", "OCP_AUTH_HOST", "OCP_SPARK_ADDRESS",
            "OCP_SPARK_PORT", "OCP_SPARK_TLS_NAME", "OCP_PROXY_IMAGE", "OCP_TEST_IMAGE")
OPTIONAL = {"OCP_REPLICAS": "2", "OCP_ROUTE_ALLOWED_SOURCES": "", "OCP_EGRESS_PROBE_PORT": "22",
            # DEP-2: proxy container resources (namespace LimitRanges set minimums; dept-tcs: container
            # memory >= 120Mi, pod CPU >= 60m).
            "OCP_PROXY_CPU_REQUEST": "100m", "OCP_PROXY_CPU_LIMIT": "500m",
            "OCP_PROXY_MEMORY_REQUEST": "128Mi", "OCP_PROXY_MEMORY_LIMIT": "256Mi"}
CPU_RE = re.compile(r"[1-9][0-9]{0,4}m|[1-9][0-9]?(\.[0-9]{1,3})?")
MEM_RE = re.compile(r"[1-9][0-9]{0,5}(Mi|Gi)")


def settings(env: dict) -> dict:
    unknown = sorted(k for k in env if k.startswith("OCP_") and k not in REQUIRED and k not in OPTIONAL)
    if unknown:
        raise ConfigError(f"unknown variables: {unknown}")
    s = dict(OPTIONAL, **env)
    missing = [k for k in REQUIRED if not s.get(k)]
    if missing:
        raise ConfigError(f"missing: {missing}")
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", s["OCP_NAMESPACE"]):
        raise ConfigError("OCP_NAMESPACE is not a namespace name")
    hosts = [s["OCP_CHAT_HOST"], s["OCP_HUB_HOST"], s["OCP_AUTH_HOST"]]
    if any(not HOST_RE.match(h) for h in hosts) or len(set(hosts)) != 3:
        raise ConfigError("three distinct lowercase DNS hostnames are required")
    try:
        ipaddress.ip_address(s["OCP_SPARK_ADDRESS"])
    except ValueError:
        if not HOST_RE.match(s["OCP_SPARK_ADDRESS"]):
            raise ConfigError("OCP_SPARK_ADDRESS: an IP address or DNS name") from None
    if not s["OCP_SPARK_PORT"].isdigit() or not 1 <= int(s["OCP_SPARK_PORT"]) <= 65535:
        raise ConfigError("OCP_SPARK_PORT")
    if not HOST_RE.match(s["OCP_SPARK_TLS_NAME"]):
        raise ConfigError("OCP_SPARK_TLS_NAME: the DNS name in the Spark ingress certificate")
    for k in ("OCP_PROXY_IMAGE", "OCP_TEST_IMAGE"):
        if "@sha256:" not in s[k]:
            raise ConfigError(f"{k} must be pinned by digest (name@sha256:...)")
    if not s["OCP_REPLICAS"].isdigit() or not 1 <= int(s["OCP_REPLICAS"]) <= 4:
        raise ConfigError("OCP_REPLICAS 1-4")
    if not s["OCP_EGRESS_PROBE_PORT"].isdigit() or not 1 <= int(s["OCP_EGRESS_PROBE_PORT"]) <= 65535:
        raise ConfigError("OCP_EGRESS_PROBE_PORT")
    for k in ("OCP_PROXY_CPU_REQUEST", "OCP_PROXY_CPU_LIMIT"):
        if not CPU_RE.fullmatch(s[k]):
            raise ConfigError(f"{k}: a CPU quantity such as 100m")
    for k in ("OCP_PROXY_MEMORY_REQUEST", "OCP_PROXY_MEMORY_LIMIT"):
        if not MEM_RE.fullmatch(s[k]):
            raise ConfigError(f"{k}: a memory quantity such as 128Mi")
    if _millicores(s["OCP_PROXY_CPU_REQUEST"]) > _millicores(s["OCP_PROXY_CPU_LIMIT"]) \
            or _mebibytes(s["OCP_PROXY_MEMORY_REQUEST"]) > _mebibytes(s["OCP_PROXY_MEMORY_LIMIT"]):
        raise ConfigError("a resource request exceeds its limit")
    for c in s["OCP_ROUTE_ALLOWED_SOURCES"].split():
        ipaddress.ip_network(c, strict=True)
    return s


def _millicores(q: str) -> float:
    return float(q[:-1]) if q.endswith("m") else float(q) * 1000


def _mebibytes(q: str) -> int:
    return int(q[:-2]) * (1024 if q.endswith("Gi") else 1)


def fill(template: str, values: dict) -> str:
    out = re.sub(r"@@([A-Z0-9_]+)@@", lambda m: values[m.group(1)], template)
    if "@@" in out:
        raise ConfigError("unrendered placeholder")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--env", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    try:
        s = settings(read_env(a.env))
        v = {"NAMESPACE": s["OCP_NAMESPACE"], "CHAT_HOST": s["OCP_CHAT_HOST"], "HUB_HOST": s["OCP_HUB_HOST"],
             "AUTH_HOST": s["OCP_AUTH_HOST"], "SPARK_ADDRESS": s["OCP_SPARK_ADDRESS"], "SPARK_PORT": s["OCP_SPARK_PORT"],
             "SPARK_TLS_NAME": s["OCP_SPARK_TLS_NAME"], "PROXY_IMAGE": s["OCP_PROXY_IMAGE"],
             "TEST_IMAGE": s["OCP_TEST_IMAGE"], "REPLICAS": s["OCP_REPLICAS"],
             "PROBE_PORT": s["OCP_EGRESS_PROBE_PORT"],
             "CPU_REQUEST": s["OCP_PROXY_CPU_REQUEST"], "CPU_LIMIT": s["OCP_PROXY_CPU_LIMIT"],
             "MEMORY_REQUEST": s["OCP_PROXY_MEMORY_REQUEST"], "MEMORY_LIMIT": s["OCP_PROXY_MEMORY_LIMIT"]}
        nginx = fill((HERE / "proxy-nginx.conf.template").read_text(), v)
        v["CONFIG_SHA256"] = hashlib.sha256(nginx.encode()).hexdigest()
        allow = s["OCP_ROUTE_ALLOWED_SOURCES"].split()
        manifests = fill((HERE / "manifests.yaml.template").read_text(), v)
        for route, host in (("chat", s["OCP_CHAT_HOST"]), ("jupyter", s["OCP_HUB_HOST"]), ("login", s["OCP_AUTH_HOST"])):
            manifests += fill((HERE / "route.yaml.template").read_text(), dict(v, ROUTE=route, HOST=host, ROUTE_ALLOWLIST=(
                f"    haproxy.router.openshift.io/ip_whitelist: \"{' '.join(allow)}\"" if allow else
                "    # optional browser source allowlist: OCP_ROUTE_ALLOWED_SOURCES")))
        test = fill((HERE / "connectivity-test.yaml.template").read_text(), v)
        probe = fill((HERE / "egress-probe.yaml.template").read_text(), v)
    except (ConfigError, OSError, ValueError) as exc:
        print(f"render: {exc}", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "nginx.conf").write_text(nginx)
    (a.out / "manifests.yaml").write_text(manifests)
    (a.out / "connectivity-test.yaml").write_text(test)
    (a.out / "egress-probe.yaml").write_text(probe)
    print(f"rendered {a.out}: namespace {s['OCP_NAMESPACE']}, routes {s['OCP_CHAT_HOST']} {s['OCP_HUB_HOST']} "
          f"{s['OCP_AUTH_HOST']} -> {s['OCP_SPARK_ADDRESS']}:{s['OCP_SPARK_PORT']} ({s['OCP_SPARK_TLS_NAME']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
