#!/usr/bin/env python3
"""Render the restricted ingress configuration (DEP-1) from an env file. Stdlib only.

    python3 -I deploy/ingress/render.py --env ~/.config/research-infra/ingress.env --out <dir>/nginx.conf

Every site-specific value (hostnames, addresses, allowlists) comes from the env file
(deploy/ingress/ingress.env.example); nothing site-specific is committed. The output is checked
for leftover placeholders; run `nginx -t` on it (deploy/ingress/ri-ingress check) before use.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
REQUIRED = ("INGRESS_LISTEN", "INGRESS_ALLOW", "INGRESS_CHAT_HOST", "INGRESS_HUB_HOST", "INGRESS_AUTH_HOST",
            "INGRESS_RELAY_LISTEN", "INGRESS_RELAY_ALLOW")
DEFAULTS = {"INGRESS_REALM": "research", "INGRESS_TLS_DIR": "/etc/ri-ingress/tls",
            "INGRESS_CHAT_UPSTREAM": "127.0.0.1:15180", "INGRESS_CHAT_API_UPSTREAM": "127.0.0.1:18780",
            "INGRESS_HUB_UPSTREAM": "127.0.0.1:18000", "INGRESS_AUTH_UPSTREAM": "127.0.0.1:8480"}
KNOWN = set(REQUIRED) | set(DEFAULTS) | {"INGRESS_TRUSTED_PROXIES", "INGRESS_IMAGE", "INGRESS_CONTAINER",
                                         "INGRESS_ENV", "INGRESS_PKI_DIR"}


class ConfigError(Exception):
    pass


def read_env(path: Path) -> dict:
    env = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            if not sep:
                raise ConfigError(f"not KEY=value: {line!r}")
            env[key.strip()] = value.strip()
    return env


def _addr(value: str, name: str, *, loopback: bool = False) -> str:
    host, sep, port = value.rpartition(":")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ConfigError(f"{name} must be <IPv4 address>:<port> (got {value!r})") from None
    if not sep or not port.isdigit() or not 1024 <= int(port) <= 65535 or ip.version != 4:
        raise ConfigError(f"{name} must be <IPv4 address>:<port 1024-65535> (got {value!r})")
    if ip.is_unspecified:
        raise ConfigError(f"{name}: bind a specific address, never 0.0.0.0")
    if loopback and not ip.is_loopback:
        raise ConfigError(f"{name} must be a loopback upstream (got {value!r})")
    return value


def _cidrs(value: str, name: str) -> list[str]:
    out = []
    for item in value.split():
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError:
            raise ConfigError(f"{name}: {item!r} is not a CIDR") from None
        if net.prefixlen == 0:
            raise ConfigError(f"{name}: {item!r} would allow everyone")
        out.append(str(net))
    if not out:
        raise ConfigError(f"{name} is empty")
    return out


def settings(env: dict) -> dict:
    unknown = sorted(k for k in env if k.startswith("INGRESS_") and k not in KNOWN)
    if unknown:
        raise ConfigError(f"unknown variables: {unknown}")
    s = dict(DEFAULTS, **{k: v for k, v in env.items() if k in KNOWN})
    missing = [k for k in REQUIRED if not s.get(k)]
    if missing:
        raise ConfigError(f"missing: {missing}")
    _addr(s["INGRESS_LISTEN"], "INGRESS_LISTEN")
    _addr(s["INGRESS_RELAY_LISTEN"], "INGRESS_RELAY_LISTEN")
    for k in ("INGRESS_CHAT_UPSTREAM", "INGRESS_CHAT_API_UPSTREAM", "INGRESS_HUB_UPSTREAM", "INGRESS_AUTH_UPSTREAM"):
        _addr(s[k], k, loopback=True)
    hosts = [s["INGRESS_CHAT_HOST"], s["INGRESS_HUB_HOST"], s["INGRESS_AUTH_HOST"]]
    for h in hosts:
        if not HOST_RE.match(h):
            raise ConfigError(f"not a lowercase DNS hostname: {h!r}")
    if len(set(hosts)) != 3:
        raise ConfigError("the three hostnames must differ")
    if not re.fullmatch(r"[a-z0-9-]{1,64}", s["INGRESS_REALM"]):
        raise ConfigError("INGRESS_REALM")
    if not s["INGRESS_TLS_DIR"].startswith("/"):
        raise ConfigError("INGRESS_TLS_DIR must be absolute (container path)")
    s["_allow"] = _cidrs(s["INGRESS_ALLOW"], "INGRESS_ALLOW")
    s["_trusted"] = _cidrs(s.get("INGRESS_TRUSTED_PROXIES") or s["INGRESS_ALLOW"], "INGRESS_TRUSTED_PROXIES")
    s["_relay_allow"] = _cidrs(s["INGRESS_RELAY_ALLOW"], "INGRESS_RELAY_ALLOW")
    return s


def render(s: dict, template: str) -> str:
    values = {
        "LISTEN": s["INGRESS_LISTEN"], "RELAY_LISTEN": s["INGRESS_RELAY_LISTEN"],
        "CHAT_HOST": s["INGRESS_CHAT_HOST"], "HUB_HOST": s["INGRESS_HUB_HOST"], "AUTH_HOST": s["INGRESS_AUTH_HOST"],
        "REALM": s["INGRESS_REALM"], "TLS_DIR": s["INGRESS_TLS_DIR"],
        "CHAT_UPSTREAM": s["INGRESS_CHAT_UPSTREAM"], "CHAT_API_UPSTREAM": s["INGRESS_CHAT_API_UPSTREAM"],
        "HUB_UPSTREAM": s["INGRESS_HUB_UPSTREAM"], "AUTH_UPSTREAM": s["INGRESS_AUTH_UPSTREAM"],
        "ALLOW_GEO": " ".join(f"{c} 1;" for c in s["_allow"]),
        "RELAY_ALLOW": " ".join(f"allow {c};" for c in s["_relay_allow"]),
        "SET_REAL_IP_FROM": " ".join(f"set_real_ip_from {c};" for c in s["_trusted"]),
    }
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
        text = render(s, (HERE / "nginx.conf.template").read_text())
    except (ConfigError, OSError) as exc:
        print(f"render: {exc}", file=sys.stderr)
        return 2
    a.out.parent.mkdir(parents=True, exist_ok=True)
    tmp = a.out.with_suffix(".tmp")
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.out)
    print(f"rendered {a.out}: listen {s['INGRESS_LISTEN']}, hosts {s['INGRESS_CHAT_HOST']} {s['INGRESS_HUB_HOST']} "
          f"{s['INGRESS_AUTH_HOST']}, allow {' '.join(s['_allow'])}, relay {s['INGRESS_RELAY_LISTEN']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
