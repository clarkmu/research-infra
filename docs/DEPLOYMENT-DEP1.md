# DEP-1: final deployment preparation (cutover and rollback runbook)

Status 2026-12-12 (DEP-2): **the NAS deployment is live** and the integrated applications (Surtr, the
INT-1 Spark Chat deployment, and JupyterHub INT-2) use it (§4). The OpenShift site configuration for
namespace `dept-tcs` is rendered and validated by server-side dry-run, **not applied** (§2). External
ingress, the public issuer and the Routes still need operator approval (§5).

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
| OpenShift proxy configuration | Site file `~/.config/research-infra/openshift.env` (dept-tcs); server-side dry-run of every object, pods admitted under `restricted-v2`; **not applied** |
| Public URLs (Keycloak, Spark Chat, JupyterHub) | Rehearsed end to end with `.test` hostnames on loopback, then reverted |
| NAS-backed storage | **Live (DEP-2):** `ri-dev-nas-storage`, storage_id `38fff83a-…`; applications switched; live cross-application acceptance 30/30, browser single logout 36/36 |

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

**Host firewall (DEP-2):** `sudo deploy/ingress/ri-ingress-firewall --env <ingress.env> install|status|rollback`.
- **Install** adds one nftables table, `inet ri_ingress`, which drops tcp `INGRESS_LISTEN` from every source outside `INGRESS_ALLOW`, including this host and its containers. It changes nothing else.
- **Persistence:** `ri-ingress-firewall.service` loads `/etc/research-infra/ri-ingress-firewall.nft` at boot.
- **Rollback** removes only that table, the unit and the rules file.
- ufw is installed on the Spark but inactive; it is deliberately left that way, because enabling it would impose host-wide default policies.
- **Allowlist changes:** edit `INGRESS_ALLOW`, then run `ri-ingress render && ri-ingress up` and `sudo ri-ingress-firewall … install`.

DEP-2 prepared these values, inactive, in `~/.config/research-infra/ingress.env.cutover`: listener
`152.19.43.9:8443` and the three dept-tcs hostnames. `INGRESS_ALLOW` holds the placeholder
`EGRESS_CIDR_FROM_PROBE`, which the renderer refuses, until the egress probe (§2) supplies the address.
The matching Keycloak client URLs are in `~/.config/research-infra/identity-client-urls.cutover.json`.

## 2. OpenShift reverse proxy (`deploy/openshift`) — prepared, not applied

`render.py --env ~/.config/research-infra/openshift.env --out <dir>` (example:
`openshift.env.example`; namespace, hostnames, Spark address/port/certificate name, digest-pinned
images, replicas, proxy resources, optional Route source allowlist) writes:

- `nginx.conf` — the ConfigMap. The proxy listens on 8080 and serves probes on 8081. It connects with mutual TLS (`proxy_ssl_verify on`, `proxy_ssl_name`) and passes the router's `X-Forwarded-For` and WebSocket upgrades. It does not buffer and uses 3600 s timeouts.
- `manifests.yaml`, containing:
  - a Deployment for the restricted SCC: non-root, no UID pinned, read-only root, all capabilities dropped, seccomp RuntimeDefault, no service-account token, emptyDir `/tmp`;
  - a Service;
  - a NetworkPolicy that admits the router only;
  - three edge Routes with `timeout` and `timeout-tunnel` 3600 s, HSTS, no router cookie, `insecureEdgeTerminationPolicy: Redirect`.
- `connectivity-test.yaml` — a one-shot Job that tests TCP, mutual TLS to the ingress health endpoint (it prints the egress address the Spark sees), refusal without a client certificate, and the three hostnames. It needs the ingress already listening on the Spark address **with the egress address allowlisted**.
- `egress-probe.yaml` (DEP-2) — a one-shot Job (three pods, spread over nodes) that opens bare TCP connections to the Spark's **existing SSH port** and closes them without authenticating. The Spark's sshd journal records each source address (`banner exchange: Connection from <address> port <port>: invalid format`). It needs no Secret, no new listener and no firewall change, and it runs **before** the allowlist exists.

**Site values (DEP-2, dept-tcs):** one replica and one Service behind three Routes:
`surtr-dept-tcs.apps.cloudapps.unc.edu` (Surtr), `jupyterhub-dept-tcs.apps.cloudapps.unc.edu`, and
`research-auth-dept-tcs.apps.cloudapps.unc.edu` (Keycloak sign-in). Proxy resources: 100m/500m CPU,
128Mi/256Mi memory. The namespace LimitRange requires container memory ≥ 120Mi and pod CPU ≥ 60m; the
Jobs request 60m/120Mi. The Routes use the router's wildcard certificate (`*.apps.cloudapps.unc.edu`,
InCommon, cluster-managed); the hostnames already resolve. The ingress PKI from DEP-1 is reused (server
and client certificates valid to 2028-01-13, CA to 2029-03-16); its names do not depend on the public
hostnames. The namespace's existing `allow-from-same-namespace` policy is additive: other pods in
dept-tcs can also reach the proxy Service (equivalent to reaching the public Route).

**Sequence (resolves the DEP-1 ordering problem: the allowlist needs the egress address, and the
connectivity Job needs the allowlist):**

1. Egress probe (no exposure): `oc apply -f egress-probe.yaml`; read the source addresses on the Spark with `journalctl -u ssh --since <start> | grep "banner exchange"`; `oc delete job ri-egress-probe`. One address means a stable egress. Several addresses (per-node egress) mean asking the cluster administrators for the egress range or an EgressIP. No TCP path to port 22 means asking for the campus path to `<port>` first.
   **Result (2026-12-12, three pods on three nodes): per-node egress.** Each pod left through its
   node's own address (no namespace EgressIP): oscompute45p, 58p and 59p appeared as `152.2.82.152`,
   `.154` and `.163`, which match the nodes' DNS. The source therefore depends on pod placement, and the
   same addresses carry every other tenant's pods on those nodes. Production compute nodes (DNS
   `oscompute<N>p`): 51 addresses in `152.2.82.144`–`.212`. The /24 also holds the cloudapps-dev cluster,
   a backup server (`.185`) and a campus DMZ host, so `152.2.82.0/24` is not a suitable allowlist. See
   D-98 for the allowlist choice.
2. *(approval)* Ingress on the Spark address with that allowlist, and the Spark host firewall rule admitting only that CIDR to `<port>` (§1, `~/.config/research-infra/ingress.env.cutover`).
3. Secret, ConfigMap and connectivity Job; `client=` must match step 1.
4. `oc apply -f manifests.yaml`.

```bash
python3 -I deploy/openshift/render.py --env ~/.config/research-infra/openshift.env --out ~/ocp-ri
oc project dept-tcs
oc apply -f ~/ocp-ri/egress-probe.yaml && oc wait --for=condition=complete job/ri-egress-probe --timeout=180s
oc logs -l job-name=ri-egress-probe --prefix; journalctl -u ssh --since "-10min" --no-pager | grep "banner exchange"
oc delete job ri-egress-probe
# --- after approval of the ingress listener and allowlist (§1) ---
P=~/.config/research-infra/ingress-pki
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

**Created 2026-12-12 (DEP-2):**

- `~/.config/research-infra/demo-nas.env`, storage_id `38fff83a-c9bd-45af-98f3-1125f7321eba`, data UID 1000.
- Root `/mnt/nas/research/research-infra/persistent` (directory `research-infra` 0700, uid 1000).
- State and scratch under `~/.local/state/research-infra/demo-nas/`.
- Containers `ri-dev-nas-storage-mongodb` and `ri-dev-nas-storage-api` (`ri-storage-api:0.5.2-int2`, pinned in the env; it is also the CLI default since DEP-2).
- Host mount env `~/.config/research-infra/hostmount-nas.env`.
- Spark Chat INT-1 (displayed as Surtr) uses a fresh application database, `spark_chat_int1_nas`, so historical conversations, whose file references belong to the development storage, are not carried over. `spark_chat_int1` is kept unchanged for rollback.
- The development deployment (`ri-dev-storage-*`) keeps running, unused.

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
docker restart ri-dev-nas-storage-api   # DEP-2 finding: the API's connection-level peer-uid set is only refreshed by an
                                        # authenticated request; a client with a NEW peer uid (0, host mount) is refused
                                        # ("connection_refused reason=peer_uid") until then
```

**Switching the applications**:

1. Stop the INT-2 notebook servers (hub API `DELETE /hub/api/users/<name>/server`). The hub does not remove their views: the host mount service removes them after its idle period (600 s), or remove them at once with the application's own client (`DELETE /v1/views/<id>`). Homes persist.
2. Rebind the host mount service. The env is the storage env plus the `RI_HOSTMOUNT_*` lines, with `RI_HOSTMOUNT_STORAGE_SOCKET` pointing at the NAS API socket:
   ```bash
   sudo cp -p /etc/research-infra/hostmount.env /etc/research-infra/hostmount.env.pre-dep2   # (and the token)
   sudo hostmount/deploy/install.sh install --env ~/.config/research-infra/hostmount-nas.env \
     --storage-token ~/.local/state/research-infra/demo-nas/state/storage/secrets/api-clients/ri-nas-hostmount.token
   sudo systemctl restart ri-hostmount
   ```
   (`--start` before DEP-2 ran `enable --now`, which does not restart a running service; it now restarts.)
   The application clients (`spark-chat-int1`, `jupyterhub-int2`) live in `/var/lib/research-infra/hostmount/clients.json` and survive the rebind: **no `client-add` is needed**. DEP-2 verified both, with their own tokens, before and after.
3. Point `INT1_STORAGE_SOCKET_DIR` and `INT1_STORAGE_TOKEN` (`~/.config/spark-chat-int1/compose.env`), and `INT2_STORAGE_SOCKET_DIR` and `INT2_STORAGE_TOKEN` (`~/.config/jupyterhub-int2/compose.env`), at `<state>/storage/api/run` and the new tokens. Set `SPARKCHAT2_DATABASE=spark_chat_int1_nas` in `int1.env`. The previous files are kept as `*.pre-dep2`.
4. Recreate the Spark Chat API and web (`--no-deps --no-build api web`) and the hub.
5. Researchers sign in again before starting a server; the hub refuses to spawn for a stale sign-in.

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
| 1 NAS storage (**done, DEP-2**) | §4 create + switch | stop INT-2 servers; `sudo hostmount/deploy/install.sh install --env ~/.config/research-infra/hostmount-dev.env --storage-token ~/.local/state/research-infra/dev/state/storage/secrets/api-clients/ri-dev-hostmount.token` and `sudo systemctl restart ri-hostmount`; copy back the three `*.pre-dep2` app env files; recreate api, web and hub (the dev deployment and `spark_chat_int1` were never changed). NAS files stay in place. |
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

## 6. External access: options, blocker and resuming (2026-12-12)

**State.**
- Restricted ingress live on 152.19.43.9:8443 with mutual TLS, behind the persistent nftables allowlist (D-98).
- OpenShift objects rendered and validated (server-side dry-run).
- **No permanent OpenShift resources deployed.**
- **Institutional blocker:** the campus/department network passes only tcp/22 to 152.19.43.9. From the dept-tcs nodes, 8443 never reaches the host (nft accept counter 0). The operator's capture shows the same for VPN-originated 443: port-22 SYNs arrive on the physical interface, 443 SYNs do not.
- Applications are reachable only through SSH tunnels (Surtr 15180, hub 18000, Keycloak 8480).

**Checkpoint.** The annotated tag `openshift-deployment-prepared-20261212` is on `dd7ba13` (step B complete, blocker recorded). PKI stays in `~/.config/research-infra/ingress-pki` (0700, not in Git). Site config: `~/.config/research-infra/{openshift.env,ingress.env,ingress.env.pre-cutover,identity-client-urls.cutover.json}`; rendered manifests in `~/ocp-ri/`. Evidence: `~/code/agent-reports/research-infra/DEP-2-evidence/{openshift,egress-probe}/`.

### Options (D-99)

| | A. Spark IP with subpaths (`https://152.19.43.9/surtr/`, `/jupyter/`, `/auth/`) | B. Spark HTTPS with separate DNS hostnames | C. OpenShift reverse proxy (prepared) |
| --- | --- | --- | --- |
| Security | **Unsuitable.** One origin for researcher-controlled Jupyter content (notebook outputs, HTML files served by user servers), Surtr and Keycloak. Script in a notebook or HTML file would run with the Surtr and Keycloak origin: it could read Surtr API responses with the user's cookies and drive the Keycloak account pages. Cookie paths are not a security boundary within one origin, and SameSite and CORS do not apply to same-origin requests. | Separate origins per application, as now. Jupyter content keeps the hub's own same-origin model, same as today and as option C. | Same as B; the OpenShift router terminates TLS. |
| Effort | Substantial: Surtr assumes the root path (58 absolute `/api/` references in 3 frontend files, a Vite build without `base`, cookies `Path=/`, a root-anchored nginx). JupyterHub `base_url` and Keycloak `KC_HTTP_RELATIVE_PATH=/auth` are native. | Small: the existing host-routed ingress, but browser-facing (no mutual TLS, no trusted proxy), on 443. Needs an ingress mode without a client certificate, about a template flag and tests. | None on the Spark: done and verified. |
| Institutional | 443 from campus and VPN; a trusted certificate **for an IP address** (uncommon; ACME IP certificates need public validation reachability) | 443 from campus and VPN; three DNS A records to 152.19.43.9; a trusted certificate for those names | 8443 from the 51 cloudapps nodes (D-98) only; DNS and certificate already in place (router wildcard `*.apps.cloudapps.unc.edu`) |
| Exposure | campus + VPN | campus + VPN | Routes are internet-facing unless `OCP_ROUTE_ALLOWED_SOURCES` restricts them to campus and VPN ranges (supported by the renderer; the router must see real client addresses) |

**Recommendation:** **C**. It is prepared and verified end to end except for the one firewall opening, and it needs no DNS or certificate work. Restrict the Routes to the campus and VPN ranges with `OCP_ROUTE_ALLOWED_SOURCES`. **B** is the fallback if networking will open 443 to the Spark but not 8443 from the cluster. **A** is rejected (security, plus refactoring); no rehearsal was run.

### Minimum remaining steps: option C

1. **Network team:** allow tcp from 152.2.82.144–.212 (the 51 addresses in D-98) to 152.19.43.9:8443. No DNS or certificate requests.
2. **Confirm the path:** rerun the secret-free reachability Job (as in step B: TCP, server certificate against the research-infra CA, 400 without a client certificate), then delete it. Optional: `sudo nft list table inet ri_ingress | grep counter` (the accept counter rises).
3. **Optional Route restriction:** set `OCP_ROUTE_ALLOWED_SOURCES="<campus and VPN CIDRs>"` in `openshift.env`, re-render `deploy/openshift/render.py`, then dry-run.
4. **Step C (OpenShift objects; operator approval):**
   ```bash
   oc project dept-tcs; P=~/.config/research-infra/ingress-pki
   oc create secret generic ri-proxy-upstream-tls --from-file=tls.crt=$P/client.crt --from-file=tls.key=$P/client.key --from-file=ca.crt=$P/ca.crt
   oc create configmap ri-proxy-nginx --from-file=nginx.conf=$HOME/ocp-ri/nginx.conf
   oc apply -f ~/ocp-ri/connectivity-test.yaml
   oc wait --for=condition=complete job/ri-spark-connectivity --timeout=120s; oc logs job/ri-spark-connectivity   # "ok client=152.2.82.x cert=CN=openshift-ri-proxy"
   oc delete job ri-spark-connectivity
   oc apply -f ~/ocp-ri/manifests.yaml && oc rollout status deploy/ri-proxy
   ```
5. **Step D (public issuer; operator approval; ends loopback sign-in through the tunnels):** back up `dev.env` and `identity-client-urls.json` as `*.pre-cutover`, install `identity-client-urls.cutover.json`, append `RI_IDENTITY_PUBLIC_URL=https://research-auth-dept-tcs.apps.cloudapps.unc.edu` and `RI_IDENTITY_TRUSTED_PROXIES=10.240.9.1/32` to `dev.env`, run `identity/bin/ri-identity up`. Then change the application env files:
   - **INT-1 `int1.env`:**
     - `SPARKCHAT2_OIDC_ISSUER=https://research-auth-dept-tcs.apps.cloudapps.unc.edu/realms/research`
     - `SPARKCHAT2_OIDC_INTERNAL_URL=http://127.0.0.1:8480/realms/research`
     - `SPARKCHAT2_OIDC_REDIRECT_URI=https://surtr-dept-tcs.apps.cloudapps.unc.edu/api/auth/oidc/callback`
     - `SPARKCHAT2_OIDC_POST_LOGOUT_URI=https://surtr-dept-tcs.apps.cloudapps.unc.edu/`
     - `SPARKCHAT2_COOKIE_SECURE=true`
     - `SPARKCHAT2_ALLOWED_ORIGINS=https://surtr-dept-tcs.apps.cloudapps.unc.edu`
   - **INT-2 `compose.env`:**
     - `INT2_PUBLIC_URL=https://jupyterhub-dept-tcs.apps.cloudapps.unc.edu`
     - `INT2_OIDC_ISSUER=https://research-auth-dept-tcs.apps.cloudapps.unc.edu/realms/research`
     - `INT2_OIDC_INTERNAL_ISSUER=http://127.0.0.1:8480/realms/research`

   Then recreate the API and the hub:
   ```bash
   cd ~/code/spark-chat-v2 && docker compose -p spark-chat-int1 -f deploy/int1.compose.yaml --env-file ~/.config/spark-chat-int1/compose.env up -d --no-deps --no-build api
   cd ~/code/jupyterhub && docker compose -f int2/compose.yaml --env-file ~/.config/jupyterhub-int2/compose.env up -d --no-build hub
   ```
6. **Step E (browser acceptance):** `DEP1_CHAT=https://surtr-dept-tcs.apps.cloudapps.unc.edu DEP1_HUB=https://jupyterhub-dept-tcs.apps.cloudapps.unc.edu node deploy/acceptance/dep1_browser.mjs <out>` (single logout), plus a manual check from campus and from the VPN: sign-in, chat, upload visible in JupyterLab, sign-out from both.
7. **Rollback:**
   - `oc delete -f ~/ocp-ri/manifests.yaml; oc delete configmap ri-proxy-nginx; oc delete secret ri-proxy-upstream-tls`.
   - Restore `dev.env`, `identity-client-urls.json`, `int1.env` and INT-2 `compose.env` from their `*.pre-cutover` copies, run `ri-identity up`, then recreate the api and hub.
   - Ingress and firewall: return `ingress.env` to `ingress.env.pre-cutover` and run `ri-ingress render && up`, **then** `sudo deploy/ingress/ri-ingress-firewall --env ~/.config/research-infra/ingress.env rollback`.

### Minimum remaining steps: option B

1. **Network team:** allow tcp/443 to 152.19.43.9 from campus and the VPN pools (they provide the CIDRs).
2. **DNS:** three A records to 152.19.43.9, for example `surtr.<dept domain>`, `jupyter.<dept domain>` and `auth.<dept domain>`.
3. **Trusted TLS certificate** for the three names: UNC's certificate service (InCommon), or ACME DNS-01 if the department controls the zone. HTTP-01 does not work from a campus-only listener.
4. **Reverse proxy:**
   - Add a browser-facing mode to `deploy/ingress`: trusted certificate, no client certificate, no `set_real_ip_from`, and the allowlist set to the campus and VPN CIDRs.
   - Set the listener to `152.19.43.9:443` and the three hostnames in `ingress.env`.
   - Run `ri-ingress render`, `check` and `up`, then `sudo ri-ingress-firewall … install` (each CIDR must be /16 or narrower).
5. **Identity and redirect URIs:** as in step D of option C, with the new hostnames (a new `identity-client-urls` file listing the new redirect and post-logout URIs).
6. **Acceptance and rollback:** as in option C, steps 6 and 7, without the `oc` steps.
