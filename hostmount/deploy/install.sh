#!/bin/bash
# research-infra host mount service: install, status, uninstall (RI-5). Run with sudo, only with
# operator approval. Touches exactly:
#   /usr/local/lib/research-infra/hostmount/   root-owned code copy (releases/<commit>, current ->)
#   /etc/research-infra/hostmount.env          0600 root (the deployment env + RI_HOSTMOUNT_*)
#   /etc/research-infra/hostmount-storage.token 0600 root (storage client: read_mount_plans, read_events)
#   /etc/systemd/system/ri-hostmount.service
#   /var/lib/research-infra/hostmount/         registry and clients (created by the service, 0700)
#   $RI_VIEWS_ROOT (default /run/research-infra/views) and /run/research-infra/hostmount/ (runtime)
# It never changes mount propagation of existing mounts, firewall rules, NAS exports, Docker,
# JupyterHub or Spark Chat. The service is enabled and started only with --start.
#
#   sudo hostmount/deploy/install.sh install --env FILE --storage-token FILE [--start]
#   sudo hostmount/deploy/install.sh client-add NAME --peer-uid UID --token-file FILE [--owner-uid UID]
#   sudo hostmount/deploy/install.sh status
#   sudo hostmount/deploy/install.sh uninstall [--purge]
set -euo pipefail
umask 077
REPO=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
BASE=/usr/local/lib/research-infra/hostmount
ETC=/etc/research-infra
UNIT=/etc/systemd/system/ri-hostmount.service
STATE=/var/lib/research-infra/hostmount
PY=/usr/bin/python3
GIT=(git -c "safe.directory=$REPO" -C "$REPO")   # the checkout belongs to the operator, not root
die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
cmd=${1:-}; shift || true

case "$cmd" in
install)
  env_src= token_src= start=0
  while [ $# -gt 0 ]; do case "$1" in
    --env) env_src=$2; shift 2 ;; --storage-token) token_src=$2; shift 2 ;; --start) start=1; shift ;;
    *) die "unknown option $1" ;; esac; done
  [ -f "$env_src" ] && [ -f "$token_src" ] || die "--env and --storage-token files are required"
  $PY -I -c 'import jsonschema' || die "python3-jsonschema is required"
  rev=$("${GIT[@]}" rev-parse --short=12 HEAD)
  [ -z "$("${GIT[@]}" status --porcelain -- hostmount storage/research_storage clients/storage_client.py scripts/validate_contracts.py contracts)" ] \
    || die "uncommitted changes in the installed paths; commit first"
  rel=$BASE/releases/$rev
  if [ ! -d "$rel" ]; then
    mkdir -p "$BASE/releases"; chmod 0755 /usr/local/lib/research-infra "$BASE" "$BASE/releases"
    tmp=$(mktemp -d "$BASE/releases/.tmp.XXXXXX")
    "${GIT[@]}" archive "$rev" hostmount storage/research_storage clients/storage_client.py scripts/validate_contracts.py contracts \
      | tar -x -C "$tmp" --no-same-owner
    chown -R root:root "$tmp"; chmod -R u=rwX,go=rX "$tmp"; chmod 0755 "$tmp" "$tmp/hostmount/bin/ri-hostmount"
    mv -T "$tmp" "$rel"
  fi
  ln -sfn "releases/$rev" "$BASE/current.new" && mv -T "$BASE/current.new" "$BASE/current"
  install -d -m 0755 "$ETC"
  sed "s|^RI_HOSTMOUNT_STORAGE_TOKEN_FILE=.*|RI_HOSTMOUNT_STORAGE_TOKEN_FILE=$ETC/hostmount-storage.token|" "$env_src" > "$ETC/hostmount.env.new"
  grep -q '^RI_HOSTMOUNT_STORAGE_TOKEN_FILE=' "$ETC/hostmount.env.new" || echo "RI_HOSTMOUNT_STORAGE_TOKEN_FILE=$ETC/hostmount-storage.token" >> "$ETC/hostmount.env.new"
  install -m 0600 -o root -g root "$ETC/hostmount.env.new" "$ETC/hostmount.env"; rm -f "$ETC/hostmount.env.new"
  install -m 0600 -o root -g root "$token_src" "$ETC/hostmount-storage.token"
  $PY -I -c "import sys; sys.path[:0]=['$BASE/current/storage','$BASE/current/scripts']
from research_storage import config as c; c.load('$ETC/hostmount.env')" || die "configuration invalid"
  install -m 0644 -o root -g root "$rel/hostmount/deploy/ri-hostmount.service" "$UNIT"
  systemctl daemon-reload
  echo "installed $rev (not started)"
  # DEP-2: restart, not 'enable --now', so that a running service picks up the new code and binding.
  if [ "$start" = 1 ]; then systemctl enable ri-hostmount.service; systemctl restart ri-hostmount.service
    systemctl --no-pager status ri-hostmount.service | head -5; fi
  ;;
client-add)
  [ -x "$BASE/current/hostmount/bin/ri-hostmount" ] || die "not installed"
  exec $PY -I "$BASE/current/hostmount/bin/ri-hostmount" client-add --env "$ETC/hostmount.env" --capability views "$@"
  ;;
status)
  systemctl --no-pager status ri-hostmount.service 2>&1 | head -8 || true
  readlink "$BASE/current" 2>/dev/null || echo "not installed"
  grep -c " ${RI_VIEWS_ROOT:-/run/research-infra/views}" /proc/self/mountinfo || true
  ;;
uninstall)
  purge=0; [ "${1:-}" = --purge ] && purge=1
  systemctl disable --now ri-hostmount.service 2>/dev/null || true
  if [ -x "$BASE/current/hostmount/bin/ri-hostmount" ] && [ -f "$ETC/hostmount.env" ]; then
    $PY -I "$BASE/current/hostmount/bin/ri-hostmount" teardown --env "$ETC/hostmount.env"
  fi
  rm -f "$UNIT"; systemctl daemon-reload
  rm -rf "$BASE"; rmdir /usr/local/lib/research-infra 2>/dev/null || true
  rm -rf /run/research-infra/hostmount
  if [ "$purge" = 1 ]; then rm -f "$ETC/hostmount.env" "$ETC/hostmount-storage.token"; rm -rf "$STATE"
    rmdir "$ETC" /var/lib/research-infra 2>/dev/null || true; fi
  echo "uninstalled$([ $purge = 1 ] && echo ' (purged configuration and registry)')"
  ;;
*) die "usage: install --env FILE --storage-token FILE [--start] | client-add ... | status | uninstall [--purge]" ;;
esac
