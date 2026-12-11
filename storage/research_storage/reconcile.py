"""Authorization metadata reconciliation (RI-3b, RI-3c): ``python -m research_storage.reconcile``.

Run inside the storage API container (``ri-storage authz reconcile``):

* relays every pending event left in an aggregate (the outbox relay's recovery path);
* RI-3c: completes interrupted reference transitions: a reference that left ``active``
  while shares bound to it are still ``active`` gets those shares suspended (they already
  granted nothing; this only records it). It never re-activates a reference or a share;
* reports, never repairs, records that grant nothing but indicate an interrupted operation
  or an inconsistency: a project space record without its project document, a project
  without an owner or with a principal listed twice, a self-share, a ``ref`` share whose
  reference is absent, a reference bound to another storage deployment, RI-3b
  ``pinned_path`` grants still active or suspended (they grant nothing since RI-3c);
* RI-3d: lists trash records left in ``pending``, ``restoring`` or ``purging`` (the service's
  background task finishes or undoes them); counts trash and upload records;
* ``--verify-refs [--limit N]``: resolves every active reference against the filesystem
  (relocations and suspensions are recorded exactly as at use time; marking only);
* ``--discard-pinned-shares --confirm-environment <env>``: the explicit, scoped procedure for
  RI-3b development grants (Q-27, D-70): every ``pinned_path`` grant that is still active
  or suspended is revoked by the operator (``share.revoked`` events; the records are kept),
  and each one is listed. Refused in production. Nothing else is touched;
* prints one JSON document; exit 0 when nothing inconsistent was found, 1 otherwise.

Nothing here can create access.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import config as cfg
from .metadata import iso
from .outbox import Relay, new_event
from .server import settings_from_env

OPERATOR = {"kind": "operator", "name": "ri-storage authz discard-pinned-shares"}


def discard_pinned(repo, relay, environment: str, confirm: str | None) -> list[dict]:
    if environment == "production":
        raise SystemExit("refused: the discard procedure is for dev and acceptance only")
    if confirm != environment:
        raise SystemExit(f"refused: --confirm-environment must name this environment ({environment})")
    removed = []
    for share in repo.legacy_pinned_shares():
        event = new_event("share.revoked", actor=OPERATOR, principals=[share["recipient_principal_id"]],
                          subject={"share_id": share["share_id"], "space_id": share["target"]["space_id"]},
                          detail={"reason": "pinned_path_discarded"})
        done = repo.transition_share(share["share_id"], ("active", "suspended"),
                                     {"state": "revoked", "revoked_at": iso(), "revoked_by": OPERATOR}, [event])
        if done is not None:
            relay.flush("shares", share["share_id"])
            removed.append({"share_id": share["share_id"], "kind": share["kind"], "previous_state": share["state"],
                            "owner_principal_id": share["owner_principal_id"],
                            "recipient_principal_id": share["recipient_principal_id"],
                            "space_id": share["target"]["space_id"], "created_at": share["created_at"]})
    return removed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="research_storage.reconcile")
    parser.add_argument("--verify-refs", action="store_true")
    parser.add_argument("--limit", type=int, default=10000)
    parser.add_argument("--discard-pinned-shares", action="store_true")
    parser.add_argument("--confirm-environment")
    args = parser.parse_args(argv)
    env = dict(os.environ)
    config = cfg.load({k: v for k, v in env.items() if k.startswith("RI_")})
    settings = settings_from_env(env, config["environment"])
    from . import mongorepo
    repo = mongorepo.connect(settings["mongo_host"], settings["port"], settings["mongo_database"],
                             settings["mongo_user"], settings["mongo_password_file"])
    storage_id = config["persistent"]["storage_id"]
    relay = Relay(repo)
    report = {}
    if args.discard_pinned_shares:
        report["discarded_pinned_shares"] = discard_pinned(repo, relay, config["environment"], args.confirm_environment)
    before = repo.pending_summary()
    relayed = relay.sweep(limit=100000)
    db = repo.db
    from .refs import References

    verified = None
    engine = None
    if args.verify_refs:
        from .engine import StorageEngine
        engine = StorageEngine(config)
        engine.start(wait=10.0)
    refs = References(engine, repo, relay, storage_id, search_seconds=settings["ref_search"])
    try:
        if args.verify_refs:
            verified = {"verified": 0, "relocated": 0, "suspended": 0, "missing": 0, "unverifiable": 0, "other": 0}
            after = None
            seen = 0
            while seen < args.limit:
                page = repo.refs_page(after, 200)
                if not page:
                    break
                for ref in page:
                    seen += 1
                    after = ref["_id"]
                    try:
                        _, outcome = refs.resolve(ref, via="reconcile")
                        verified[outcome] += 1
                    except Exception as exc:  # noqa: BLE001 - counted, never repaired by force
                        code = getattr(exc, "code", "other")
                        key = {"reference_suspended": "suspended", "reference_missing": "missing",
                               "reference_unverifiable": "unverifiable"}.get(code, "other")
                        verified[key] += 1
    finally:
        if engine is not None:
            engine.stop()
    # interrupted transitions: inactive reference, still-active shares
    completed = 0
    problems = []
    for ref in db.file_refs.find({"state": {"$ne": "active"}}, {"_id": 1}):
        doc = repo.get_ref(ref["_id"])
        if doc is not None and repo.shares_for_ref(doc["ref_id"], ("active",)):
            completed += refs.suspend_shares(doc)
    for share in db.shares.find({"identity_binding": "ref", "state": {"$ne": "revoked"}}, {"ref_id": 1}):
        if db.file_refs.find_one({"_id": share.get("ref_id")}, {"_id": 1}) is None:
            problems.append({"share_id": share["_id"], "problem": "reference_absent"})
    for ref in db.file_refs.find({"storage_id": {"$ne": storage_id}}, {"_id": 1}):
        problems.append({"ref_id": ref["_id"], "problem": "reference_other_deployment"})
    legacy = [s["share_id"] for s in repo.legacy_pinned_shares()]
    orphans = [s["_id"] for s in db.spaces.find({"kind": "project"}, {"_id": 1, "project_id": 1})
               if db.projects.find_one({"_id": s["project_id"]}, {"_id": 1}) is None]
    for project in db.projects.find({}, {"members": 1}):
        ids = [m["principal_id"] for m in project["members"]]
        if len(ids) != len(set(ids)):
            problems.append({"project_id": project["_id"], "problem": "duplicate_member"})
        if not any(m["role"] == "owner" for m in project["members"]):
            problems.append({"project_id": project["_id"], "problem": "no_owner"})
    for share in db.shares.find({"$expr": {"$eq": ["$owner_principal_id", "$recipient_principal_id"]}}, {"_id": 1}):
        problems.append({"share_id": share["_id"], "problem": "self_share"})
    # RI-3d: trash operations still in progress (the service's background task finishes or
    # undoes them after a few minutes; reported here, never forced)
    trash_in_progress = [{"trash_id": t["_id"], "state": t["state"]}
                         for t in db.trash.find({"state": {"$in": ["pending", "restoring", "purging"]}}, {"state": 1})]
    relayed += relay.sweep(limit=100000)
    report.update({"trash_in_progress": trash_in_progress,"pending_before": before, "relayed": relayed, "pending_after": repo.pending_summary(),
                   "orphan_project_spaces": orphans, "problems": problems,
                   "ref_shares_suspended_on_completion": completed, "legacy_pinned_shares": legacy,
                   "refs_verified": verified,
                   "counts": {name: db[name].estimated_document_count()
                              for name in ("spaces", "projects", "shares", "file_refs", "principal_status", "outbox",
                                           "trash", "uploads")}})
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not problems and not legacy and report["pending_after"]["count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
