#!/bin/sh
# BLAST RADIUS: resource
# TICKET: local-development-source-review-required-before-apply
set -eu
cloud-init status --wait
test -f /var/lib/idejon-lab/k3s-ready
test "$(stat -c '%a:%U' /etc/rancher/k3s/k3s.yaml)" = "600:root"
systemctl is-active k3s
timeout 300 /usr/local/bin/k3s kubectl wait --for=condition=Ready node --all --timeout=290s
/usr/local/bin/k3s secrets-encrypt status | grep -q 'Encryption Status: Enabled'
# Enrollment runs separately and cannot grant itself job capacity.
