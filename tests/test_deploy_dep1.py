"""DEP-1 deployment configuration: the restricted Spark ingress and OpenShift proxy renderers, and the
deployment-specific client URLs that identity configure reconciles. Static: no network, no containers."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "identity" / "scripts"))
sys.path.insert(0, str(ROOT / "scripts"))

import configure  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ingress = _load("render", ROOT / "deploy" / "ingress" / "render.py")
openshift = _load("ri_openshift_render", ROOT / "deploy" / "openshift" / "render.py")

INGRESS = {
    "INGRESS_LISTEN": "152.19.43.9:8443", "INGRESS_ALLOW": "198.51.100.16/29",
    "INGRESS_CHAT_HOST": "chat.example.edu", "INGRESS_HUB_HOST": "jupyter.example.edu",
    "INGRESS_AUTH_HOST": "login.example.edu", "INGRESS_RELAY_LISTEN": "10.240.9.1:18490",
    "INGRESS_RELAY_ALLOW": "10.240.9.0/24",
}
OCP = {
    "OCP_NAMESPACE": "research-infra-demo", "OCP_CHAT_HOST": "chat.example.edu",
    "OCP_HUB_HOST": "jupyter.example.edu", "OCP_AUTH_HOST": "login.example.edu",
    "OCP_SPARK_ADDRESS": "152.19.43.9", "OCP_SPARK_PORT": "8443",
    "OCP_SPARK_TLS_NAME": "spark-ingress.research-infra.internal",
    "OCP_PROXY_IMAGE": "docker.io/nginxinc/nginx-unprivileged:1.29-alpine@sha256:" + "0" * 64,
    "OCP_TEST_IMAGE": "registry.access.redhat.com/ubi9/ubi-minimal@sha256:" + "1" * 64,
}


class IngressRender(unittest.TestCase):
    def rendered(self, **over):
        s = ingress.settings({**INGRESS, **over})
        return ingress.render(s, (ROOT / "deploy/ingress/nginx.conf.template").read_text())

    def test_renders_completely(self):
        conf = self.rendered()
        self.assertNotIn("@@", conf)
        self.assertIn("listen 152.19.43.9:8443 ssl", conf)
        self.assertRegex(conf, r"ssl_verify_client\s+on;")
        # DEP-2: the allowlist is evaluated on the TCP peer, not on the X-Forwarded-For address
        self.assertIn("geo $realip_remote_addr $ri_peer_allowed { default 0; 198.51.100.16/29 1; }", conf)
        self.assertEqual(conf.count("if ($ri_peer_allowed = 0) { return 403; }"), 4)
        self.assertNotIn("allow 198.51.100.16/29;", conf)
        self.assertIn("allow 10.240.9.0/24;", conf)          # relay: plain allowlist (never a trusted proxy)
        self.assertIn("set_real_ip_from 198.51.100.16/29;", conf)   # trusted proxies default to the allowlist
        self.assertIn("proxy_buffering off;", conf)
        self.assertIn("proxy_request_buffering off;", conf)

    def test_keycloak_paths_are_an_allowlist(self):
        conf = self.rendered()
        allowed = re.search(r"location ~ (\^/realms/research/\S+) \{", conf)
        self.assertIsNotNone(allowed)
        pattern = re.compile(allowed.group(1))
        for ok in ("/realms/research/protocol/openid-connect/auth", "/realms/research/protocol/openid-connect/certs",
                   "/realms/research/protocol/openid-connect/logout", "/realms/research/login-actions/authenticate",
                   "/realms/research/.well-known/openid-configuration"):
            self.assertTrue(pattern.match(ok), ok)
        for refused in ("/realms/research/protocol/openid-connect/token", "/realms/research/account",
                        "/realms/master/protocol/openid-connect/auth", "/admin/master/console/",
                        "/realms/research/protocol/openid-connect/userinfo"):
            self.assertFalse(pattern.match(refused), refused)

    def test_refuses_unsafe_values(self):
        for over in ({"INGRESS_LISTEN": "0.0.0.0:8443"}, {"INGRESS_ALLOW": "0.0.0.0/0"},
                     {"INGRESS_HUB_HOST": "chat.example.edu"}, {"INGRESS_CHAT_HOST": "Chat.Example.edu"},
                     {"INGRESS_HUB_UPSTREAM": "10.0.0.5:8000"}, {"INGRESS_SURPRISE": "1"},
                     {"INGRESS_RELAY_ALLOW": "::/0"}):
            with self.subTest(over=over), self.assertRaises(ingress.ConfigError):
                ingress.settings({**INGRESS, **over})
        env = dict(INGRESS)
        del env["INGRESS_ALLOW"]
        with self.assertRaises(ingress.ConfigError):
            ingress.settings(env)


class OpenShiftRender(unittest.TestCase):
    def test_settings_and_templates(self):
        s = openshift.settings(dict(OCP))
        self.assertEqual(s["OCP_REPLICAS"], "2")
        v = {"NAMESPACE": s["OCP_NAMESPACE"], "CHAT_HOST": s["OCP_CHAT_HOST"], "HUB_HOST": s["OCP_HUB_HOST"],
             "AUTH_HOST": s["OCP_AUTH_HOST"], "SPARK_ADDRESS": s["OCP_SPARK_ADDRESS"], "SPARK_PORT": s["OCP_SPARK_PORT"],
             "SPARK_TLS_NAME": s["OCP_SPARK_TLS_NAME"], "PROXY_IMAGE": s["OCP_PROXY_IMAGE"],
             "TEST_IMAGE": s["OCP_TEST_IMAGE"], "REPLICAS": "2", "CONFIG_SHA256": "x", "ROUTE": "chat",
             "HOST": "chat.example.edu", "ROUTE_ALLOWLIST": "    # none", "PROBE_PORT": s["OCP_EGRESS_PROBE_PORT"],
             "CPU_REQUEST": s["OCP_PROXY_CPU_REQUEST"], "CPU_LIMIT": s["OCP_PROXY_CPU_LIMIT"],
             "MEMORY_REQUEST": s["OCP_PROXY_MEMORY_REQUEST"], "MEMORY_LIMIT": s["OCP_PROXY_MEMORY_LIMIT"]}
        here = ROOT / "deploy" / "openshift"
        nginx = openshift.fill((here / "proxy-nginx.conf.template").read_text(), v)
        self.assertIn("proxy_ssl_verify              on;", nginx)
        self.assertIn("server 152.19.43.9:8443;", nginx)
        self.assertIn("proxy_ssl_name                spark-ingress.research-infra.internal;", nginx)
        manifests = openshift.fill((here / "manifests.yaml.template").read_text(), v)
        for needle in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "drop: [ALL]",
                       "allowPrivilegeEscalation: false", "kind: NetworkPolicy", "automountServiceAccountToken: false"):
            self.assertIn(needle, manifests)
        self.assertNotIn("runAsUser", manifests)        # the restricted SCC assigns the UID
        route = openshift.fill((here / "route.yaml.template").read_text(), v)
        self.assertIn("timeout-tunnel: 3600s", route)
        self.assertIn("termination: edge", route)
        self.assertIn("insecureEdgeTerminationPolicy: Redirect", route)
        # DEP-2: resources satisfy namespace minimums (container memory >= 120Mi, pod CPU >= 60m)
        self.assertIn('requests: {cpu: "100m", memory: "128Mi"}', manifests)
        self.assertIn('limits: {cpu: "500m", memory: "256Mi"}', manifests)
        for name in ("connectivity-test", "egress-probe"):
            job = openshift.fill((here / f"{name}.yaml.template").read_text(), v)
            self.assertIn("requests: {cpu: 60m, memory: 120Mi}", job)
        probe = openshift.fill((here / "egress-probe.yaml.template").read_text(), v)
        self.assertIn('A=152.19.43.9; P=22;', probe)
        self.assertNotIn("secret", probe.split("apiVersion", 1)[1].lower())   # needs no Secret

    def test_refuses_unpinned_images_and_bad_names(self):
        for over in ({"OCP_PROXY_IMAGE": "nginxinc/nginx-unprivileged:latest"}, {"OCP_NAMESPACE": "Research_Infra"},
                     {"OCP_HUB_HOST": "chat.example.edu"}, {"OCP_SPARK_PORT": "70000"}, {"OCP_EXTRA": "1"},
                     {"OCP_ROUTE_ALLOWED_SOURCES": "10.0.0.1/8"}, {"OCP_PROXY_CPU_REQUEST": "100"},
                     {"OCP_PROXY_MEMORY_LIMIT": "256M"}, {"OCP_PROXY_CPU_REQUEST": "800m"},
                     {"OCP_PROXY_MEMORY_REQUEST": "512Mi"}, {"OCP_EGRESS_PROBE_PORT": "0"}):
            with self.subTest(over=over), self.assertRaises((openshift.ConfigError, ValueError)):
                openshift.settings({**OCP, **over})


class DeploymentClientUrls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = Path(self.tmp.name) / "dev.env"
        self.urls = Path(self.tmp.name) / "urls.json"
        self.env.write_text(f"RI_IDENTITY_CLIENT_URLS={self.urls}\n")
        old = os.environ.get("RI_ENV_FILE")
        os.environ["RI_ENV_FILE"] = str(self.env)
        self.addCleanup(lambda: os.environ.__setitem__("RI_ENV_FILE", old) if old else os.environ.pop("RI_ENV_FILE", None))
        self.realm = json.loads(configure.REALM_FILE.read_text())

    def client(self, client_id):
        return next(c for c in self.realm["clients"] if c["clientId"] == client_id)

    def test_public_urls_and_backchannel_are_added(self):
        self.urls.write_text(json.dumps({"spark-chat-test": {
            "redirectUris": ["https://chat.example.edu/api/auth/oidc/callback"],
            "post.logout.redirect.uris": ["https://chat.example.edu/"],
            "backchannel.logout.url": "http://10.240.9.1:18490/spark-chat/backchannel-logout"}}))
        c = self.client("spark-chat-test")
        out = configure.client_urls(c, configure.load_deployment_urls())
        self.assertEqual(out["redirectUris"][: len(c["redirectUris"])], c["redirectUris"])   # realm file kept
        self.assertIn("https://chat.example.edu/api/auth/oidc/callback", out["redirectUris"])
        self.assertIn("https://chat.example.edu/", out["attributes"]["post.logout.redirect.uris"].split("##"))
        self.assertEqual(out["attributes"]["backchannel.logout.session.required"], "true")
        self.assertEqual(out["attributes"]["backchannel.logout.revoke.offline.tokens"], "false")
        other = configure.client_urls(self.client("jupyterhub-test"), configure.load_deployment_urls())
        self.assertNotIn("https://chat.example.edu/api/auth/oidc/callback", other["redirectUris"])

    def test_refuses_wildcards_plain_http_redirects_and_unknown_clients(self):
        for doc in ({"spark-chat-test": {"redirectUris": ["https://chat.example.edu/*"]}},
                    {"spark-chat-test": {"redirectUris": ["http://chat.example.edu/cb"]}},
                    {"spark-chat-test": {"post.logout.redirect.uris": ["+"]}},
                    {"spark-chat-test": {"backchannel.logout.url": "ftp://x"}},
                    {"spark-chat-test": {"webOrigins": ["*"]}},
                    {"admin-cli": {"redirectUris": ["https://x.example.edu/"]}}):
            self.urls.write_text(json.dumps(doc))
            with self.subTest(doc=doc), self.assertRaises(SystemExit):
                configure.load_deployment_urls()

    def test_absent_file_means_realm_file_only(self):
        self.env.write_text("")
        self.assertEqual(configure.load_deployment_urls(), {})


class Dep2Pins(unittest.TestCase):
    """DEP-2: the storage CLI's default API image is the current API version, and the application
    client's display name (shown by Keycloak) is the Surtr brand while its clientId stays."""

    def test_default_api_image_matches_service_version(self):
        version = re.search(r'^SERVICE_VERSION = "([0-9.]+)"', (ROOT / "storage/research_storage/api.py").read_text(), re.M)[1]
        cli = re.search(r'^API_IMAGE = "ri-storage-api:([^"]+)"', (ROOT / "storage/research_storage/cli.py").read_text(), re.M)[1]
        compose = re.search(r"RI_STORAGE_API_IMAGE:-ri-storage-api:([^}]+)\}", (ROOT / "storage/compose.yaml").read_text())[1]
        self.assertEqual(cli, compose)
        self.assertTrue(cli == version or cli.startswith(version + "-"), (cli, version))

    def test_client_display_names(self):
        clients = {c["clientId"]: c for c in json.loads(configure.REALM_FILE.read_text())["clients"]}
        self.assertEqual(clients["spark-chat-test"]["name"], "Surtr")
        self.assertEqual(clients["jupyterhub-test"]["name"], "jupyterhub-test (synthetic)")


if __name__ == "__main__":
    unittest.main()
