#!/usr/bin/env bash
# Lifecycle acceptance for the identity service (RI-1a, extended in RI-1b). DESTRUCTIVE to the identity
# state of the configured environment: it destroys and recreates it twice. Run it in a disposable
# acceptance environment (ri-acc-*). It refuses a realm that holds any account other than the
# synthetic ones (synth-*, t-*), so it can never destroy operator-created accounts.
#
#   identity/bin/ri-identity lifecycle-test --yes
#
#  1. persistence across a full restart (containers removed and recreated): users, ids,
#     principal_ids, status and an administrator's realm change survive; the realm file is NOT
#     re-imported; the audit journal is unchanged and consistent with Keycloak (research-admin
#     verify); the research-admin client's provisioned secret still works;
#  2. repeatable deployment: two deployments from empty state ('up' includes 'configure') yield an
#     identical normalized realm configuration (fingerprint), identical to the one before (which,
#     for a realm created by RI-1a and migrated by 'configure', proves the migration);
#  3. memory sampled while the acceptance suite runs on the final deployment.
#
# Leaves a freshly seeded, running deployment. Results in $RI_STATE_ROOT/reports/identity/.
set -euo pipefail
[[ "${1:-}" == "--yes" ]] || { echo "lifecycle-test destroys identity state; pass --yes" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RI="$HERE/bin/ri-identity --env $RI_ENV_FILE"
REPORTS="$(dirname "$RI_IDENTITY_STATE")/reports/identity"  # outside the identity state: survives destroy
PROJECT="$(grep -E '^RI_IDENTITY_PROJECT=' "$RI_ENV_FILE" | cut -d= -f2)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
log() { printf '[lifecycle %s] %s\n' "$(date -u +%T)" "$*"; }

snapshot_users() {  # username keycloak-id principal_id enabled, sorted
  python3 -I - "$1" <<'EOF'
import sys
sys.path.insert(0, __import__("os").environ["RI_IDENTITY_SCRIPTS"])
import kc
a = kc.Admin.bootstrap()
rows = sorted((u["username"], u["id"], u.get("attributes", {}).get("principal_id", ["-"])[0], str(u["enabled"]))
              for u in a.get(f"{kc.REALM}/users?max=1000&briefRepresentation=false"))
open(sys.argv[1], "w").write("".join(" ".join(r) + "\n" for r in rows))
EOF
}
set_display_name() {
  python3 -I - "$1" <<'EOF'
import sys
sys.path.insert(0, __import__("os").environ["RI_IDENTITY_SCRIPTS"])
import kc
kc.Admin.bootstrap().call("PUT", kc.REALM, {"displayName": sys.argv[1]})
EOF
}
display_name() {
  python3 -I - <<'EOF'
import sys
sys.path.insert(0, __import__("os").environ["RI_IDENTITY_SCRIPTS"])
import kc
print(kc.Admin.bootstrap().get(kc.REALM)["displayName"])
EOF
}
export RI_IDENTITY_SCRIPTS="$HERE/scripts"
mkdir -p -m 700 "$REPORTS"
OUT="$REPORTS/lifecycle-$(date -u +%Y%m%dT%H%M%SZ).txt"
exec > >(tee "$OUT") 2>&1

log "precondition: service running, configured and seeded; only synthetic accounts"
$RI status >/dev/null
python3 -I - <<'EOF'
import sys
sys.path.insert(0, __import__("os").environ["RI_IDENTITY_SCRIPTS"])
import kc
names = [u["username"] for u in kc.Admin.bootstrap().get(f"{kc.REALM}/users?max=10000")]
foreign = [n for n in names if not (n.startswith("synth-") or n.startswith("t-"))]
if foreign:
    sys.exit(f"[lifecycle] REFUSED: the realm holds non-synthetic accounts {foreign[:5]}; "
             "run the lifecycle test in a disposable acceptance environment")
EOF
$RI configure >/dev/null
$RI seed >/dev/null
$RI test --fingerprint "$TMP/f0.json" > "$TMP/f0"
log "fingerprint before: $(cat "$TMP/f0")"

log "1. persistence across restart"
snapshot_users "$TMP/users-before"
JOURNAL="$RI_IDENTITY_STATE/audit/journal.jsonl"
sha_before="$(sha256sum "$JOURNAL" | cut -d' ' -f1)"
set_display_name "Research (development) restart-marker"
$RI restart >/dev/null 2>&1
snapshot_users "$TMP/users-after"
if diff -u "$TMP/users-before" "$TMP/users-after"; then
  log "PASS users, ids, principal_ids and status identical after restart ($(wc -l < "$TMP/users-after") users)"
else
  log "FAIL users differ after restart"; exit 1
fi
[[ "$(display_name)" == "Research (development) restart-marker" ]] \
  && log "PASS administrator's realm change survived restart (realm file not re-imported)" \
  || { log "FAIL realm change lost: realm was re-imported or overwritten"; exit 1; }
docker logs "$PROJECT-keycloak" 2>&1 | grep -E "Realm 'research' already exists|Import finished|IGNORE_EXISTING" | tail -3 || true
set_display_name "Research (development)"
$RI test --only login_code_pkce > "$TMP/t1" && log "PASS login after restart" || { cat "$TMP/t1"; exit 1; }
[[ "$(sha256sum "$JOURNAL" | cut -d' ' -f1)" == "$sha_before" ]] && log "PASS audit journal unchanged by the restart" \
  || { log "FAIL audit journal changed across restart"; exit 1; }
"$HERE/bin/research-admin" --env "$RI_ENV_FILE" verify > "$TMP/v1" \
  && log "PASS research-admin verify after restart (admin client secret persisted): $(head -1 "$TMP/v1")" \
  || { cat "$TMP/v1"; log "FAIL verify after restart"; exit 1; }
$RI test --only disabled > "$TMP/t2" && log "PASS disabled account still refused after restart" || { cat "$TMP/t2"; exit 1; }

log "2. repeatable deployment from empty state (twice)"
for i in 1 2; do
  $RI destroy --yes >/dev/null 2>&1
  start=$EPOCHREALTIME
  $RI up >/dev/null 2>&1
  awk -v s="$start" -v e="$EPOCHREALTIME" -v i="$i" 'BEGIN { printf "[lifecycle] deployment %d healthy from empty state in %.1f s\n", i, e - s }'
  $RI test --fingerprint "$TMP/f$i.json" > "$TMP/f$i"
  log "fingerprint deployment $i: $(cat "$TMP/f$i")"
done
if [[ "$(cat "$TMP/f0")" == "$(cat "$TMP/f1")" && "$(cat "$TMP/f1")" == "$(cat "$TMP/f2")" ]]; then
  log "PASS identical normalized realm configuration across deployments"
else
  diff -u "$TMP/f0.json" "$TMP/f1.json" | head -60 || true
  diff -u "$TMP/f1.json" "$TMP/f2.json" | head -60 || true
  log "FAIL realm configuration differs"; exit 1
fi
cp "$TMP/f2.json" "$REPORTS/realm-fingerprint.json"

log "3. seed, then acceptance suite with memory sampling"
$RI seed
( while :; do docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "$PROJECT-keycloak" "$PROJECT-postgres"; sleep 1; done ) > "$TMP/mem" 2>/dev/null &
SAMPLER=$!
set +e; $RI test; rc=$?; set -e
kill "$SAMPLER" 2>/dev/null || true
python3 -I - "$TMP/mem" <<'EOF'
import re, sys
peak = {}
units = {"B": 1, "KiB": 2**10, "MiB": 2**20, "GiB": 2**30}
for line in open(sys.argv[1]):
    m = re.match(r"(\S+) ([\d.]+)(\w+) /", line)
    if m:
        v = float(m[2]) * units[m[3]] / 2**20
        peak[m[1]] = max(peak.get(m[1], 0), v)
for name, v in sorted(peak.items()):
    print(f"[lifecycle] peak memory during acceptance: {name} {v:.0f} MiB")
EOF
log "acceptance exit status $rc; report $OUT"
exit $rc
