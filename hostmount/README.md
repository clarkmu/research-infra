# hostmount/: host mount service (RI-4/5)

**Status:** implemented (0.1.0). Validated in a disposable emulated host namespace (`scripts/acceptance.py`, 48 checks); the kernel mechanism is the one RI-2 validated on the real host. **Not installed:** installing the root unit needs operator approval (D-18).

The service gives each research container native access to exactly what the storage service authorizes, as ordinary directories:

```text
/research                       view (tmpfs, shared on the host, bound rslave)
  Personal                      rw  nosuid,nodev                     own Personal
  Generated                     ro  nosuid,nodev,nosymfollow,noexec  own Generated Results
  Projects/<name>               rw  nosuid,nodev,nosymfollow         (ro when archived)
  Shared/<owner principal_id>/<folder>  ro  nosuid,nodev,nosymfollow folder shares
/home/student                   persistent home (space home:<pid>), rw nosuid,nodev, bound rslave
/srv/scratch                    $RI_SCRATCH_ROOT/<application>/<view_id> (local, private, temporary)
```

Every grant is a clone of the one physical directory: nothing is copied or synchronized, so the storage API (Spark Chat) and native access (JupyterLab) see the same files. Never exposed: the persistent root itself, trash, upload staging, engine staging, the marker, other principals' private directories, infrastructure state, the views root.

## How it works

- **Authority.** The storage service's mount plan (`GET /v1/principals/{pid}/mount-plan`, contract `mount-plan`, D-84) is the only input. The service validates the plan against the contract, the persistent root with the storage engine's own `rootcheck`, and each source by handle before attaching. It decides nothing.
- **Attach** (RI-2 procedure, `research_hostmount/kernel.py`): `openat2` beneath the validated root (no symlinks, no `..`, no mount crossing) → identity check → `open_tree(OPEN_TREE_CLONE)` → flags and `MS_PRIVATE` set on the detached clone → `move_mount` under the view → flags verified in host mountinfo, and in the container's mountinfo when it is bound.
- **Reconcile** (desired = plan, actual = kernel): every 30 s, on any storage authorization event (polled every 2 s), on a poke, at spawn and at start-up. A permission change (rw → ro) is a replacement.
- **Withdraw:** unmount, retried on `EBUSY` for 2 s, then lazy detach (logged `lazy_detach`). The path disappears at once for every later access. Processes are never signalled; open handles and working directories already inside survive (permission at time of access, D-86).
- **Fail safe:** plan unavailable → the last plan is used until `valid_until` (60 s), then delegated entries are withdrawn and only the own Personal and home stay; persistent root invalid → delegated entries withdrawn, nothing attached, new views refused (503); empty plan (principal disabled, unknown or without the application role) → everything withdrawn.
- **Recovery:** stopping the service leaves views mounted. On start it re-verifies the private views root, reloads the registry, marks views whose tmpfs is gone (reboot) as removed, removes orphans and reconciles. A restarted container re-binds the same view and sees current state.
- **Cleanup:** a view whose container's cgroup has been empty for `RI_HOSTMOUNT_IDLE_SECONDS` (600), or that was never bound, is removed; scratch is deleted after `RI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS`.

Kernel layout and rules: `docs/ARCHITECTURE.md` §6.1. Settings: `research_hostmount/server.py` docstring and `deploy/env/dgx-spark-nas.env.example`.

## API (Unix socket `/run/research-infra/hostmount/api.sock`, `contracts/openapi/hostmount-v1.openapi.yaml`)

Caller = bearer token **and** registered peer uid. Capability `views` (spawner) or `reconcile` (pokes only).

| Call | Use |
|---|---|
| `POST /v1/views {principal_id, application[, home_container_path]}` | before starting a container; returns `binds` (host path → container path, propagation) |
| `PUT /v1/views/{id}/container {runtime: docker, id, cgroup_id}` | after the container started; flags are then verified inside it |
| `GET /v1/views?principal_id=`, `GET /v1/views/{id}`, `GET /v1/views/{id}/reconciliations` | inspection, spawner restart |
| `DELETE /v1/views/{id}` | after the container stopped |
| `POST /v1/principals/{pid}/reconcile` | optional poke (changes also arrive through events within ~2 s) |
| `GET /v1/health` | no token |

Spawner bind recipe (Docker): `--mount type=bind,src=<research_view>,dst=/research,bind-propagation=rslave`, the same for `home` (rslave) and `scratch` (rprivate); the container runs as the data uid with no capabilities and joins only `--internal` networks.

## Install, operate, roll back (operator, with approval)

Prerequisites: storage API 0.5.2 (image `ri-storage-api:0.5.2-int2`) running; a storage client for the service (`read_mount_plans`, `read_events`, peer uid 0):

```sh
storage/bin/ri-storage --env <env> api client add ri-<env>-hostmount --capability read_mount_plans --capability read_events --peer-uid 0
```

Dev (prepared: client `ri-dev-hostmount` exists, `~/.config/research-infra/hostmount-dev.env` = `dev.env` + `RI_HOSTMOUNT_*`):

```sh
cd ~/code/research-infra
sudo hostmount/deploy/install.sh install --env ~/.config/research-infra/hostmount-dev.env \
  --storage-token ~/.local/state/research-infra/dev/state/storage/secrets/api-clients/ri-dev-hostmount.token --start
sudo hostmount/deploy/install.sh client-add jupyterhub --peer-uid 0 --token-file /etc/research-infra/hostmount-jupyterhub.token
sudo hostmount/deploy/install.sh status
journalctl -u ri-hostmount -f                      # JSON lines: reconciled, lazy_detach, plan_unavailable, view_removed
```

`install` copies the committed code to `/usr/local/lib/research-infra/hostmount/releases/<commit>` (root-owned; the root service never runs code from a user-writable checkout), the env and token to `/etc/research-infra/` (0600), the unit to `/etc/systemd/system/ri-hostmount.service`, and runs `daemon-reload`; it enables and starts only with `--start`. The unit has no namespace sandboxing on purpose (any of `ProtectSystem`, `PrivateTmp`, … would give it a private mount namespace).

**Rollback:** `sudo hostmount/deploy/install.sh uninstall` (stops and disables the unit, detaches every view, home and the views root, removes the unit and the code; running research containers lose `/research`). `--purge` also removes `/etc/research-infra/hostmount*` and `/var/lib/research-infra/hostmount`. Nothing else depends on the service until JupyterHub integration.

Upgrade: commit, `install` again (new release, `current` switched), `sudo systemctl restart ri-hostmount` (views survive the restart).

## Tests

- Offline: `tests/test_mounts.py` (plans, Keycloak source, desired-state logic, client authentication, request validation) in `scripts/test.sh`.
- Disposable acceptance (no sudo; Docker): `python3 -I hostmount/scripts/acceptance.py --out <dir>`: storage fixture + the real service as root in one privileged `ri-acc-ri5-*` container (network none) + emulated research containers (`scripts/emu_container.py`) running Python and R from `jupyterhub-student:dev`. Emulation of the host namespace, not host evidence.

## Known limitations

- Host acceptance of the installed unit is still to be run after approval (RI-2 is the host evidence for the mechanism).
- `Shared/<owner>` uses the owner's principal id (no usernames in storage); applications can show names.
- File shares are not mounted (only folders); they stay reachable through the storage API.
- Container mountinfo shows host source paths of grants (Q-06).
- Home withdrawal reaches the container only if it was bound rslave as documented.
