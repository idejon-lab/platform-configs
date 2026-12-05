#!/bin/sh
# BLAST RADIUS: resource
# TICKET: local-development-source-review-required-before-apply
set -eu
cloud-init status --wait
test -f /var/lib/idejon-lab/k3s-ready
test "$(stat -c '%a:%U' /etc/rancher/k3s/k3s.yaml)" = "600:root"
systemctl is-active k3s
# Bounded retry: tolerates API not ready / no nodes, requires condition=Ready.
_k3s=/usr/local/bin/k3s
_kwait=60  # per-attempt timeout
_kmax=6    # retry budget (~6 min)
_kat=0
wait_node_ready() {
  /usr/bin/timeout "$1" "$_k3s" kubectl wait --for=condition=Ready node --all --timeout="$1" 2>/dev/null
}
while [ $_kat -lt $_kmax ]; do
  if wait_node_ready "$_kwait"; then
    break
  fi
  _kat=$((_kat + 1))
  [ $_kat -lt $_kmax ] && sleep 5 || true
done
# Final guard: abort if we never reached Ready (not just timeout-exited).
if ! wait_node_ready 10; then
  echo "ERROR: Nodes did not reach Ready after $((_kmax * _kwait))s" >&2
  exit 1
fi
# Enrollment runs separately and cannot grant itself job capacity.
