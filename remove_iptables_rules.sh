#!/bin/bash
# remove_iptables_rules.sh - cleanly removes rules added by apply_iptables_rules.sh
set -e
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root: sudo ./remove_iptables_rules.sh"
  exit 1
fi

iptables -D INPUT -p tcp --dport 23 -j DROP 2>/dev/null || true
iptables -D INPUT -p tcp --dport 445 -j DROP 2>/dev/null || true
iptables -D INPUT -p tcp --dport 3389 -j DROP 2>/dev/null || true
iptables -D INPUT -s 203.0.113.0/24 -j DROP 2>/dev/null || true

echo "[*] Personal Firewall iptables rules removed."
iptables -L INPUT -n -v --line-numbers
