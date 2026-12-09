#!/usr/bin/env bash
# Read-only snapshot of the existing applications' state, used to prove that a
# research-infra assignment left them unchanged.
#
#   scripts/production-snapshot.sh > before.txt
#   ... work ...
#   scripts/production-snapshot.sh | diff before.txt -   # no output = unchanged
#
# It records:
#   * repository HEADs and working-tree status;
#   * SHA-256 of installed configuration files (contents are never printed);
#   * systemd unit states;
#   * running containers with image IDs and start times (a restart changes StartedAt).
#
# It only reads: git, sha256sum, systemctl is-active, docker ps/inspect. It needs no sudo.
# Paths can be overridden through the environment for other hosts.
set -uo pipefail
REPOS="${RI_SNAPSHOT_REPOS:-$HOME/code/spark-chat-v2 $HOME/code/jupyterhub}"
CONFIG_FILES="${RI_SNAPSHOT_FILES:-$HOME/.config/spark-chat-v2/dev.env /etc/systemd/system/jupyterhub-dev.service}"
CONFIG_DIRS="${RI_SNAPSHOT_DIRS:-/opt/jupyterhub-dev/etc}"
UNITS="${RI_SNAPSHOT_UNITS:-jupyterhub-dev.service jupyterhub-dev-firewall.service}"

echo "# repositories"
for r in $REPOS; do
  echo "$r $(git -C "$r" rev-parse HEAD 2>&1) branch=$(git -C "$r" branch --show-current 2>&1)"
  git -C "$r" status --porcelain=v1 2>&1 | sed 's/^/  /'
done
echo "# configuration (sha256)"
for f in $CONFIG_FILES; do sha256sum "$f" 2>&1; done
for d in $CONFIG_DIRS; do find "$d" -maxdepth 1 -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum; done
echo "# units"
for u in $UNITS; do echo "$u $(systemctl is-active "$u" 2>&1)"; done
echo "# containers (name image-id started-at)"
docker ps -q 2>/dev/null | xargs -r docker inspect --format '{{.Name}} {{.Image}} {{.State.StartedAt}}' 2>&1 | sort
