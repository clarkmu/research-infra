"""Authorization metadata reconciliation (RI-3b): ``python -m research_storage.reconcile``.

Run inside the storage API container (``ri-storage authz reconcile``); read-mostly:

* relays every pending event left in an aggregate (the outbox relay's recovery path);
* reports, never repairs, records that grant nothing but indicate an interrupted operation:
  a project space record without its project document (interrupted project creation);
* reports consistency violations a validator cannot express: a project without an owner or
  with a principal listed twice, a share whose owner and recipient are equal;
* prints one JSON document; exit 0 when nothing inconsistent was found, 1 otherwise.

Nothing here can create access: it only copies events and reports.
"""
from __future__ import annotations

import json
import os
import sys

from . import config as cfg
from .outbox import Relay
from .server import settings_from_env


def main() -> int:
    env = dict(os.environ)
    config = cfg.load({k: v for k, v in env.items() if k.startswith("RI_")})
    settings = settings_from_env(env, config["environment"])
    from . import mongorepo
    repo = mongorepo.connect(settings["mongo_host"], settings["port"], settings["mongo_database"],
                             settings["mongo_user"], settings["mongo_password_file"])
    before = repo.pending_summary()
    relayed = Relay(repo).sweep(limit=100000)
    db = repo.db
    orphans = [s["_id"] for s in db.spaces.find({"kind": "project"}, {"_id": 1, "project_id": 1})
               if db.projects.find_one({"_id": s["project_id"]}, {"_id": 1}) is None]
    problems = []
    for project in db.projects.find({}, {"members": 1}):
        ids = [m["principal_id"] for m in project["members"]]
        if len(ids) != len(set(ids)):
            problems.append({"project_id": project["_id"], "problem": "duplicate_member"})
        if not any(m["role"] == "owner" for m in project["members"]):
            problems.append({"project_id": project["_id"], "problem": "no_owner"})
    for share in db.shares.find({"$expr": {"$eq": ["$owner_principal_id", "$recipient_principal_id"]}}, {"_id": 1}):
        problems.append({"share_id": share["_id"], "problem": "self_share"})
    report = {"pending_before": before, "relayed": relayed, "pending_after": repo.pending_summary(),
              "orphan_project_spaces": orphans, "problems": problems,
              "counts": {name: db[name].estimated_document_count()
                         for name in ("spaces", "projects", "shares", "principal_status", "outbox")}}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not problems and report["pending_after"]["count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
