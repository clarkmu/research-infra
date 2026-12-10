# RI-2 host mount propagation test

Operator-run experiment for milestone RI-2 (`docs/ROADMAP.md`). It answers one question with real host mount operations: can a root process in the **host** mount namespace expose and withdraw directories in already-running, unprivileged research containers, through per-container shared views bound `rslave`, with the mount flags fixed before exposure?

This is test tooling. It is **not** the RI-5 host mount service. It installs nothing, changes no host configuration, and removes everything it created before it exits.

## Files

| File | Runs as | Purpose |
|---|---|---|
| `ri2_host_test.py` | root (sudo) | Harness: `check` (no root), `run`, `cleanup`, `status` |
| `mountlib.py` | root (imported) | The candidate attach procedure: `openat2` resolution beneath a validated root, identity check, `open_tree(OPEN_TREE_CLONE)` → `mount_setattr` → `move_mount`; root validation; mountinfo parsing |
| `container/worker.py`, `container/worker.R` | data uid, inside test containers | Long-lived Python, R and NumPy compute processes, started before any dynamic mount; fixed operations only |
| `container/probe.py` | data uid, inside test containers (`docker exec`) | One-shot probes: write hammer, symlink swapper, holder, isolation, network, exec/dev/symlink checks |
| `container/mkfixture.py` | data uid, in a disposable container | Writes the synthetic CSV, NPY, HDF5 and memmap fixtures |
| `emulate_selftest.py` | disposable `CAP_SYS_ADMIN` container | Debug-only self-test of `mountlib.py` in an emulated namespace. **Never host evidence.** |
| `SHA256SUMS` | — | Hashes of the above, checked before the privileged run |

The configuration comes from `deploy/env/ri2-host-test.conf.example`. The operator's copy is `~/.config/research-infra/ri2-host-test.env` (0600, not committed). It holds the NAS mount point, source and address, the probe ports, the two local images, and the data uid/gid. No site value appears in the code.

## What a run creates, and nothing else

All names carry the run id `ri2-<UTC time>-<6 hex>`:

| Path or object | What it is | Removed by |
|---|---|---|
| `/run/ri-acc-ri2/<run>/` | A tmpfs created detached, attached, then made **private** (attaching under the shared `/run` makes any new mount shared whatever its detached propagation: run 1 finding). Below it are the per-container view tmpfs mounts (**shared**, one peer group each), the home attach points, and the nested-mount and required-mount fixtures | `umount` (deepest first), `rmdir` |
| `/var/tmp/ri-acc-ri2/<run>/` | Local-disk fixture: a persistent root with its marker, scratch directories, and a copy of `container/` | no-follow `rmtree` (refused if any mount is below) |
| `<RI2_NAS_MOUNT>/ri-acc-ri2/<run>/` | NAS fixture: a small persistent root of a few MB, plus a 128 MiB throughput file that is deleted straight away | no-follow `rmtree` |
| Docker containers `ri-acc-ri2-<id>-*` | Research containers: unprivileged, `--cap-drop ALL`, `no-new-privileges`, internal network. Propagation-mode probes. Three short-lived reverse-propagation probes with `CAP_SYS_ADMIN` (not research containers, no network) | `docker rm -f` by run label |
| Docker networks `ri-acc-ri2-<id>-internal` (`--internal`) and `-open` (ordinary bridge, for the NAS reachability comparison) | Test networks | `docker network rm` by run label |
| `<evidence>/<run>/` | Sanitized JSON evidence (NAS address, source and mount, and the operator's home, are replaced by placeholders), returned to the invoking user | kept |

The harness also **refuses** in each of these cases:
- any path that is not canonical, or not strictly beneath one of the three run bases (`disposable()`);
- a run base that already exists or already holds mounts;
- a NAS mount that is not the configured NFS source;
- a missing local image (it never pulls or builds);
- existing `ri-acc-ri2-*` containers;
- caller-supplied commands (there is no pass-through).

It never changes the propagation of `/`, `/run`, the NAS mount or any existing mount. Mounting the run's view-base tmpfs under `/run` creates transient copies of that (empty) base in mount namespaces that are slaves of `/run` (on this host, read-only observation on 2026-12-09: the namespaces of 19 processes of systemd-sandboxed services, the JupyterHub service among them); the base is then made private, so nothing mounted below it reaches them (run 2 measures this: SETUP-1 `copies_in_other_namespaces`, PROP-3). Unmounting the base removes the copies. The run verifies afterwards that no process's `mountinfo` mentions the run id.

Python does not write bytecode during a root run (`sys.dont_write_bytecode`); `run` and `cleanup` first remove a root-owned `scripts/host-propagation-test/__pycache__` left by run 1, and only if it holds nothing but this tool's `*.pyc` files.

## Privileges

| Operation | Needs |
|---|---|
| `fsopen`/`fsmount`, `open_tree(OPEN_TREE_CLONE)`, `mount_setattr`, `move_mount`, `umount2` in the host mount namespace | `CAP_SYS_ADMIN` in the initial user and mount namespaces |
| Fixtures owned by the data uid; a `1:3` device node for the `nodev` test | `CAP_CHOWN`, `CAP_FOWNER`, `CAP_MKNOD` |
| Reading containers' `/proc/<pid>/mountinfo`, `fdinfo` and `map_files` (holder scan); killing one synthetic holder process | `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH`, `CAP_KILL` |
| Creating test containers and networks | The Docker socket (root-equivalent; the test harness needs it, RI-5's mount service does not) |

Together these amount to root. The run takes one `sudo` invocation of one fixed script: no sudoers change, no passwordless rule.

## Operator procedure

```sh
cd ~/code/research-infra
sha256sum -c scripts/host-propagation-test/SHA256SUMS            # what runs as root is what was reviewed
python3 -I scripts/host-propagation-test/ri2_host_test.py check --config ~/.config/research-infra/ri2-host-test.env
sudo /usr/bin/python3 -I /home/zhoulab/code/research-infra/scripts/host-propagation-test/ri2_host_test.py run \
  --config /home/zhoulab/.config/research-infra/ri2-host-test.env \
  --evidence /home/zhoulab/code/agent-reports/research-infra/RI-2-evidence \
  2>&1 | tee /home/zhoulab/code/agent-reports/research-infra/RI-2-evidence/operator-console.log
```

A run takes about 3 to 6 minutes. It prints the run id first and a summary last, and its last step is cleanup with verification (`CLEANUP`).

**If it is interrupted** (Ctrl-C still cleans up; a killed process does not), clean up with the run id it printed:

```sh
sudo /usr/bin/python3 -I /home/zhoulab/code/research-infra/scripts/host-propagation-test/ri2_host_test.py cleanup \
  --config /home/zhoulab/.config/research-infra/ri2-host-test.env --run-id <run id>
sudo /usr/bin/python3 -I /home/zhoulab/code/research-infra/scripts/host-propagation-test/ri2_host_test.py status \
  --config /home/zhoulab/.config/research-infra/ri2-host-test.env --run-id <run id>      # read-only
```

A reboot also clears the `/run` tmpfs mounts. `cleanup` stays the way to remove the `/var/tmp` and NAS fixture directories.

## Runs

| Run | Result | Notes |
|---|---|---|
| 1 `ri2-20261210T010219Z-9e437f` (2026-12-09) | 25 PASS, 4 FAIL, 2 ERROR, 4 INFO; cleanup verified; production snapshot unchanged | Two genuine findings (view base became shared under `/run`; EBUSY during active access) and five harness defects, analysed in `codex-response.md` and `docs/SPIKE-FINDINGS.md` §RI-2. Harness corrected: base made private after attach, PROP-3 containment scan, LIFE-3 closes the service-held view descriptor, ATOMIC-1 retries EBUSY (counted), REVOKE-2 tracks the withdrawn mount ids, NAS-1 identifies NFS mounts by inode, NAS-2 records firewall rules read-only, `uname` fix, no bytecode |
| 2 `ri2-20261210T012150Z-14554b` (2026-12-09) | **33 PASS, 1 FAIL, 4 INFO**; cleanup verified; production snapshot unchanged; run 1's root-owned bytecode cache removed | Acceptance. The REVOKE-1 FAIL was a sampling defect (two reads of the 0.2 s compute status within one interval); its semantics passed. Fixed afterwards (waits for a fresh status), so the committed `ri2_host_test.py` differs from the run-2 file only there; run 2's hashes are in its `run.json` |

## Tests (IDs used in the evidence and the RI-2 report)

| ID | What it shows |
|---|---|
| ENV-1, ENV-2 | Shared host mount namespace (init, dockerd, containerd, harness). Kernel support for `open_tree`, `mount_setattr` (`nosymfollow`, `noexec`, `ro`, propagation), `fsmount` and `openat2` |
| SETUP-1..3, MODE-1, PROP-3 | Private view base (and what a plain attach under `/run` does). Containment: no other host namespace receives view mounts. Fixtures (local and NAS). Root validation (marker; NAS `mnt_id`, `nfs`, source). Two research containers with long-lived Python, R and compute processes |
| PROP-1, PROP-2 | Docker `private`/`rprivate`/`slave`/`rslave`/`shared`/`rshared` against a shared view (and `rslave` against a private view). Reverse direction tested with a `CAP_SYS_ADMIN` probe |
| FLAGS-1, FLAGS-2 | Flags in container `mountinfo` per mount class. Home attach-then-bind flag retention (D-22). `noexec`, `nodev` and `nosymfollow` behaviour |
| SHARE-1..3, GEN-1 | Personal isolation. Dynamic read-only share with Python and R access in existing processes. Projects ro/rw on local and NAS. Same physical file across views |
| REVOKE-1..3 | Graceful withdrawal. Busy withdrawal (EBUSY, lazy detach, open fds, cwd, mmap, writes after withdrawal, holder scan, targeted termination). Live rw→ro change |
| LIFE-1..3 | New session for an existing user. Restart. Host-side teardown after the container is removed |
| ATOMIC-1, ATOMIC-2, NESTED-1 | No transient writable exposure under a concurrent write hammer. The legacy bind + remount path reproduced as unsafe (P3). Nested mounts |
| PATH-1..4 | Symlinked sources and destinations refused. Naive path resolution shown unsafe. Swap race against preparation. Directory replacement |
| NAS-1, NAS-2 | Container capabilities and escape attempts. NAS reachability on internal, ordinary-bridge and default-bridge networks |
| NEG-identity, NEG-missing-mount, NEG-guard | Wrong storage identity, source or fstype. A required mount that disappears. Refusal outside the run subtree |
| PERF-1..4 | Latencies, concurrency, resources, local and NAS throughput (view vs direct) |
| CLEANUP | Nothing left: no mounts in any namespace, no containers, networks or directories |
