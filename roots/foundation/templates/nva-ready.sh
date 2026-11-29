#!/bin/sh
# BLAST RADIUS: resource
# TICKET: local-development-source-review-required-before-apply
set -eu
cloud-init status --wait
test -f /var/lib/idejon-lab/nva-ready
systemctl is-active nftables wg-quick@wg0 dnsmasq
test "$(sysctl -n net.ipv4.ip_forward)" = 1
nft list chain ip idejon_nat postrouting >/dev/null
test -s /etc/wireguard/server.pub
# Use local resolver, proving the NVA can reach Azure private DNS before forced routing.
getent hosts management.azure.com >/dev/null
python3 - <<'PY'
import socket
query = bytes.fromhex('a17e01000001000000000000') + b'\x0amanagement\x05azure\x03com\x00\x00\x01\x00\x01'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(15)
    sock.sendto(query, ('127.0.0.1', 53))
    answer, _ = sock.recvfrom(4096)
    if len(answer) < 12 or answer[:2] != query[:2] or answer[3] & 15 or not int.from_bytes(answer[6:8], 'big'):
        raise SystemExit('NVA DNS proxy readiness failed')
PY
