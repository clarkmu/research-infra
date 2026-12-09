# clients/

**Status:** not implemented.

Integration clients are developed and tested here **in isolation**. They are installed into an application only in an approved INT phase.

**Planned contents:**

| Path | Milestone | Purpose |
|---|---|---|
| `research_storage_client.py` | RI-3b | Single file, standard library plus httpx over a Unix socket; vendored into Spark Chat at INT-3 |
| `hostmount_client.py` | RI-5 | Single file; vendored into the JupyterHub spawner at INT-4 |
| `jupyter/` | RI-7 | Jupyter Server extension. For paths under `/research`, it refuses symlinked final components with `O_NOFOLLOW` (save, rename, copy, new, checkpoints), routes deletes to the storage trash, relocates checkpoints and maps EROFS to 403. Spike SF-04. |

**Rule.** Clients carry no storage-root configuration. They receive host paths from hostmount and bytes from the storage API.
