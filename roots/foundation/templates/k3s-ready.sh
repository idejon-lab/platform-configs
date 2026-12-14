#!/bin/sh
# BLAST RADIUS: resource
# TICKET: local-development-source-review-required-before-apply
set -eu
cloud-init status --wait
test -f /var/lib/idejon-lab/k3s-ready
test "$(stat -c '%a:%U' /etc/rancher/k3s/k3s.yaml)" = "600:root"
systemctl is-active k3s
# Bounded wait. `kubectl wait --all` returns at once while no node is registered,
# so retry against a wall-clock deadline. kubectl durations need a unit.
_deadline=$(($(date +%s) + 360))
until _out=$(/usr/bin/timeout 30 /usr/local/bin/k3s kubectl wait --for=condition=Ready node --all --timeout=20s 2>&1); do
  if [ "$(date +%s)" -ge "$_deadline" ]; then
    printf 'ERROR: nodes not Ready after 360s\n%s\n' "$_out" >&2
    /usr/bin/timeout 30 /usr/local/bin/k3s kubectl get nodes >&2 || true
    exit 1
  fi
  sleep 5
done
# Enrollment runs separately and cannot grant itself job capacity.
