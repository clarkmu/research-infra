# DEP-1: final deployment preparation (cutover and rollback runbook)

Status 2026-12-12: prepared and tested on loopback. **Cutover is not performed; it needs operator
approval**, and its OpenShift part needs a confirmed namespace. The live-validated items are
distinguished from prepared-only items in each section.

```
browser ──https──▶ OpenShift Route (edge TLS, per hostname)
                    └─▶ ri-proxy pods (nginx-unprivileged; deploy/openshift)
                         └─ mutual TLS ─▶ Spark 152.19.43.9:<port>  ri-dev-ingress (nginx; deploy/ingress)
                                           ├─ chat host    ─▶ Spark Chat web 127.0.0.1:15180 (/api ─▶ 18780)
                                           ├─ jupyter host ─▶ JupyterHub proxy 127.0.0.1:18000 (WebSockets)
                                           └─ login host   ─▶ Keycloak 127.0.0.1:8480 (sign-in paths only)
Keycloak container ─▶ relay 10.240.9.1:18490 (same nginx, identity network only) ─▶ back-channel logout
```

| Part | State |
| --- | --- |
| Single logout, activity reporting, idle culling | Live on INT-1/INT-2; 36/36 browser checks (loopback and public-mode rehearsal) |
| Restricted Spark ingress | Running as `ri-dev-ingress`; loopback test listener 127.0.0.1:18443 and relay; 21/21 chain checks |
| OpenShift proxy configuration | Rendered config run locally in the same unprivileged image (chain checks); **manifests not applied** (no namespace) |
| Public URLs (Keycloak, Spark Chat, JupyterHub) | Rehearsed end to end with `.test` hostnames on loopback, then reverted |
| NAS-backed storage | 62/62 checks on a disposable NAS root (emulated host namespace); **demo deployment not created** |

## 1. Restricted Spark ingress (`deploy/ingress`)

Files: `nginx.conf.template`, `render.py` (validates every value), `ri-ingress` (operator script),
`ingress.env.example`. The site file is `~/.config/research-infra/ingress.env` (0600, not committed).
It provides:

- mutual TLS: a private CA, the server certificate, and one client certificate for the OpenShift proxy;
- a source allowlist; `X-Forwarded-For` trusted only from the allowlisted proxy, with every other `X-Forwarded-*` overwritten;
- three hostnames, with 421 for anything else;
- WebSockets;
- `proxy_buffering off` and `proxy_request_buffering off`: streaming, and uploads (1100 MiB body limit; the applications chunk);
- 3600 s read and send timeouts;
- `Cache-Control: no-store` on HTML and JSON (back navigation after logout shows nothing);
- Keycloak restricted to the sign-in paths of realm `research`: no admin, master realm, token, userinfo, account or registration paths;
- back-channel logout endpoints not published, and reachable only from the identity network via the relay.

```bash
E=~/.config/research-infra/ingress.env
deploy/ingress/ri-ingress --env $E pki init --server-name spark-ingress.research-infra.internal --server-ip 152.19.43.9   # once
deploy/ingress/ri-ingress --env $E render && deploy/ingress/ri-ingress --env $E check
deploy/ingress/ri-ingress --env $E up        # (re)creates ri-dev-ingress; restart unless-stopped
deploy/ingress/ri-ingress --env $E status | logs | reload | down
```

**Cutover values** (operator approval required, because this exposes the Spark to the institution's network):

- `INGRESS_LISTEN=152.19.43.9:<port>` (8443 suggested).
- `INGRESS_ALLOW=<OpenShift egress CIDR(s)>`.
- `INGRESS_TRUSTED_PROXIES` defaults to the allowlist.
- The three real hostnames.

Then run `render`, `check` and `up`. The development listener stays loopback-only until then.

## 2. OpenShift reverse proxy (`deploy/openshift`) — prepared, not applied

`render.py --env ~/.config/research-infra/openshift.env --out <dir>` (example:
`openshift.env.example`; namespace, hostnames, Spark address/port/certificate name, digest-pinned
images, replicas, optional Route source allowlist) writes:

- `nginx.conf` — the ConfigMap. The proxy listens on 8080 and serves probes on 8081. It connects with mutual TLS (`proxy_ssl_verify on`, `proxy_ssl_name`) and passes the router's `X-Forwarded-For` and WebSocket upgrades. It does not buffer and uses 3600 s timeouts.
- `manifests.yaml`, containing:
  - a Deployment for the restricted SCC: non-root, no UID pinned, read-only root, all capabilities dropped, seccomp RuntimeDefault, no service-account token, emptyDir `/tmp`;
  - a Service;
  - a NetworkPolicy that admits the router only;
  - three edge Routes with `timeout` and `timeout-tunnel` 3600 s, HSTS, no router cookie, `insecureEdgeTerminationPolicy: Redirect`.
- `connectivity-test.yaml` — a one-shot Job that tests TCP, mutual TLS to the ingress health endpoint (it prints the egress address the Spark sees), refusal without a client certificate, and the three hostnames.

```bash
python3 -I deploy/openshift/render.py --env ~/.config/research-infra/openshift.env --out ~/ocp-ri
P=~/.config/research-infra/ingress-pki
oc project <namespace>
oc create secret generic ri-proxy-upstream-tls --from-file=tls.crt=$P/client.crt \
   --from-file=tls.key=$P/client.key --from-file=ca.crt=$P/ca.crt
oc create configmap ri-proxy-nginx --from-file=nginx.conf=~/ocp-ri/nginx.conf
oc apply -f ~/ocp-ri/connectivity-test.yaml
oc wait --for=condition=complete job/ri-spark-connectivity --timeout=120s; oc logs job/ri-spark-connectivity
oc apply -f ~/ocp-ri/manifests.yaml && oc rollout status deploy/ri-proxy
# configuration change: oc create configmap ... --dry-run=client -o yaml | oc apply -f - ; oc apply -f manifests.yaml
#   (the pod template carries the config's SHA-256, so a changed config rolls the pods)
# remove: oc delete -f ~/ocp-ri/manifests.yaml; oc delete configmap ri-proxy-nginx; oc delete secret ri-proxy-upstream-tls
```

**Connectivity prerequisites** (to confirm with the institution before cutover):

1. A namespace, and authorization to create Deployment, Service, Route, NetworkPolicy, ConfigMap, Secret and Job objects in it.
2. Hostnames: router-domain names, or custom DNS names with a certificate on the Routes (edge TLS).
3. The namespace's egress address toward 152.19.43.9, as a stable CIDR. An EgressIP or a known node egress range is the stable choice. The connectivity Job prints the address the Spark actually sees.
4. A network path from the cluster's egress to 152.19.43.9:<port>, through the campus firewall and any cluster egress policy (EgressFirewall or NetworkPolicy egress).
5. The Spark host firewall must admit only that egress CIDR to `<port>`. That rule is the operator's to make; DEP-1 changes no firewall.
6. Approval to bind the ingress to 152.19.43.9.
7. The client key is transferred to the cluster only as the Secret above.

Minimal connectivity test without OpenShift, from any approved host: `curl --cacert ca.crt --cert client.crt --key client.key --resolve spark-ingress.research-infra.internal:<port>:152.19.43.9 https://spark-ingress.research-infra.internal:<port>/.ri-ingress/health`. The expected answer is `ok client=<address> cert=CN=openshift-ri-proxy`; without the client certificate, it is HTTP 400.

## 3. Public URLs (rehearsed with `.test` names, reverted)

| Component | Change |
| --- | --- |
| Identity (`dev.env`) | `RI_IDENTITY_PUBLIC_URL=https://<login host>`, `RI_IDENTITY_TRUSTED_PROXIES=10.240.9.1/32`; `identity/bin/ri-identity up` adds `identity/public.yaml`. Tokens carry the public issuer; applications keep using loopback (`KC_HOSTNAME_BACKCHANNEL_DYNAMIC`); forwarded headers trusted only from the ingress source; the admin API (research-admin, storage status) keeps working. |
| Client URLs (`identity-client-urls.json`, named by `RI_IDENTITY_CLIENT_URLS`) | add `redirectUris` `https://<chat>/api/auth/oidc/callback`, `https://<jupyter>/hub/oauth_callback`; `post.logout.redirect.uris` `https://<chat>/`, `https://<jupyter>/hub/login`; keep the two `backchannel.logout.url` values. `ri-identity up` runs configure (it reconciles: removing an entry removes the URI). |
| Spark Chat INT-1 (`~/.config/spark-chat-int1/int1.env`) | `SPARKCHAT2_OIDC_ISSUER=https://<login>/realms/research`, `SPARKCHAT2_OIDC_INTERNAL_URL=http://127.0.0.1:8480/realms/research`, `SPARKCHAT2_OIDC_REDIRECT_URI=https://<chat>/api/auth/oidc/callback`, `SPARKCHAT2_OIDC_POST_LOGOUT_URI=https://<chat>/`, `SPARKCHAT2_COOKIE_SECURE=true`, `SPARKCHAT2_ALLOWED_ORIGINS=https://<chat>`; recreate `api`. |
| JupyterHub INT-2 (`~/.config/jupyterhub-int2/compose.env`) | `INT2_PUBLIC_URL=https://<jupyter>`, `INT2_OIDC_ISSUER=https://<login>/realms/research`, `INT2_OIDC_INTERNAL_ISSUER=http://127.0.0.1:8480/realms/research`; recreate `hub` (secure cookies, OAuth redirects and links follow `public_url`). |

```bash
cd ~/code/research-infra && identity/bin/ri-identity up
cd ~/code/spark-chat-v2 && docker compose -f deploy/int1.compose.yaml --env-file ~/.config/spark-chat-int1/compose.env up -d --no-deps --no-build api
cd ~/code/jupyterhub && docker compose -f int2/compose.yaml --env-file ~/.config/jupyterhub-int2/compose.env up -d --no-build hub
```

In public mode the loopback development URLs no longer sign in, because the issuer is public. That is expected.

## 4. NAS-backed storage

**Layout:**

- The persistent root goes in a new dedicated directory, `/mnt/nas/research/research-infra/persistent`, in external mode. The root must be on the mount `10.10.50.2:/volume1/research` (nfs); this is verified per operation and fails closed.
- Scratch, state, MongoDB and views stay on NVMe.
- The configuration is `deploy/env/dep1-demo-nas.env.example`, validated with `ri-storage config`.

It is a **new deployment** with its own storage_id and MongoDB (`ri-dev-nas-storage`). The development deployment (local root) is not re-rooted. No root is ever changed beneath a populated database, and the synthetic INT data is not migrated.

**NAS findings:**

- The export is NFSv3 with `sec=sys` and **no root squash**: root on this host reads and writes everything on the export. That is what the root host mount service needs. It is also a hardening item for the NAS owner: restrict the export to this host's address.
- Measured over the NAS: resumable upload at 85 MiB/s; view creation in 22 ms; grant visible in a running container in 0.7 s; revocation in 3.1 s.

**Creating the demo deployment** (operator, at cutover):

```bash
cp deploy/env/dep1-demo-nas.env.example ~/.config/research-infra/demo-nas.env && chmod 600 ~/.config/research-infra/demo-nas.env
N=~/.config/research-infra/demo-nas.env; S=storage/bin/ri-storage
$S new-storage-id                     # put the value in RI_STORAGE_ID of $N
mkdir -m 0700 /mnt/nas/research/research-infra
$S --env $N init-root --confirm-storage-id <id> && $S --env $N init-aux && $S --env $N validate
$S --env $N db up && $S --env $N api init && $S --env $N api up
$S --env $N api client add spark-chat-int1 --application spark-chat-test --capability act_for_principals --capability publish_generated --peer-uid 1000
$S --env $N api client add jupyterhub-int2 --application jupyterhub-test --capability act_for_principals --peer-uid 1000
$S --env $N api client add ri-nas-hostmount --capability read_mount_plans --capability read_events --peer-uid 0
$S --env $N api client add ri-nas-ops --capability admin --capability read_events --peer-uid 1000
```

**Switching the applications**:

1. Stop the INT-2 notebook servers. They detach their views; homes persist.
2. Rebind the host mount service: `sudo hostmount/deploy/install.sh install --env $N --storage-token <state>/storage/secrets/api-clients/ri-nas-hostmount.token --start`, then `sudo hostmount/deploy/install.sh client-add jupyterhub-int2 --peer-uid 1000 --token-file <INT2_HOSTMOUNT_TOKEN_FILE> --owner-uid 1000`.
3. Point `INT1_STORAGE_SOCKET_DIR` and `INT1_STORAGE_TOKEN` (`~/.config/spark-chat-int1/compose.env`), and `INT2_STORAGE_SOCKET_DIR` and `INT2_STORAGE_TOKEN` (`~/.config/jupyterhub-int2/compose.env`), at `<state>/storage/api/run` and the new tokens.
4. Recreate the Spark Chat API and the hub.

Research Personal folders and homes are provisioned on first use.

**Real JupyterHub data** (`/mnt/nas/research/jupyterhub`, the original deployment) is not touched, read or moved. If researchers need files from it, copy them later, with operator approval, per person:

- copy from a read-only source into that person's Personal space through the storage API (application client, resumable upload), never by moving;
- verify checksums;
- leave the original in place until the researcher confirms.

No automatic migration exists by design.

**Acceptance** (non-destructive; disposable root under `/mnt/nas/research/ri-acc-dep1/<run>`, removed afterwards):

```bash
python3 -I deploy/acceptance/dep1_nas.py --out ~/code/agent-reports/research-infra/DEP-1-evidence/nas
```

It runs the real storage API image and the real host mount service as root, in a privileged disposable container that stands in for the host namespace. It also runs Python and R from the student image. It checks:

- Spark Chat upload visible natively;
- JupyterLab Python and R files visible through the application API;
- the same inode on the NAS;
- shared folder authorization;
- Generated Results through `publish_generated`;
- a persistent home on the NAS;
- scratch and state on local disk;
- safe failure when the root is unmounted. The unmount happens inside the disposable namespace only, and the host's `/mnt/nas/research` is verified unchanged.

## 5. Cutover (after approval) and rollback

Before:

- run `scripts/production-snapshot.sh`;
- take an identity backup: `identity/bin/ri-identity backup create` (or the checkpointed backup of the runbook);
- take an online copy of the hub database;
- note the image IDs.

The accepted commits carry the tag `research-infra-integration-accepted-20261212`, and the images `:accepted-20261212`.

| Step | Do | Undo |
| --- | --- | --- |
| 1 NAS storage | §4 create + switch | reinstall host mount with `dev.env`; restore the two compose.env files from backup; recreate api/hub (the dev deployment was never changed) |
| 2 Public URLs | §3 | restore `dev.env`, `identity-client-urls.json`, `int1.env`, INT-2 `compose.env`; `ri-identity up`; recreate api/hub |
| 3 Ingress public listener | §1 cutover values | restore `ingress.env`; `ri-ingress render && ri-ingress up` (back to loopback) or `ri-ingress down` |
| 4 OpenShift | §2 | `oc delete -f manifests.yaml` (and ConfigMap, Secret) |
| 5 Acceptance at the real URLs | `DEP1_CHAT=https://<chat> DEP1_HUB=https://<jupyter> node deploy/acceptance/dep1_browser.mjs <out>`; `dep1_chain.py` | — |

Code rollback: check out the accepted tag in each repo and use the `:accepted-20261212` images. The DEP-1 commits are additive. Re-tag `:int1` and `:int2` from `:accepted-20261212`, then recreate.

Acceptance commands used in DEP-1:

- `deploy/acceptance/dep1_browser.mjs`: single logout, 36 checks; set `DEP1_CHAT`, `DEP1_HUB` and `DEP1_HOST_RULES` for public URLs.
- `dep1_chain.py`: the proxy chain, 21 checks.
- `dep1_public_rehearsal.py`: TLS edge plus chain plus the browser suite.
- `dep1_nas.py`: the NAS checks, 62 of them.
