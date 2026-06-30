#!/bin/bash
# apply_iptables_rules.sh
# ------------------------
# Translates this project's rules.json into real iptables rules on a
# Linux host. Demonstrates how the same rule logic implemented in Python
# can be deployed at the OS/kernel level for production enforcement.
#
# Usage: sudo ./apply_iptables_rules.sh
#
# NOTE: Run only on a test VM/sandbox. This will modify the system's
# active firewall (INPUT chain). Review rules before applying on a
# production machine.

set -e

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root: sudo ./apply_iptables_rules.sh"
  exit 1
fi

echo "[*] Applying Personal Firewall rules via iptables..."

# Block Telnet (port 23)
iptables -A INPUT -p tcp --dport 23 -j DROP
echo "  [+] Blocked TCP/23 (Telnet)"

# Block SMB (port 445) - common ransomware propagation vector
iptables -A INPUT -p tcp --dport 445 -j DROP
echo "  [+] Blocked TCP/445 (SMB)"

# Block RDP (port 3389) from any source
iptables -A INPUT -p tcp --dport 3389 -j DROP
echo "  [+] Blocked TCP/3389 (RDP)"

# Block example malicious subnet (RFC5737 documentation range, safe for demo)
iptables -A INPUT -s 203.0.113.0/24 -j DROP
echo "  [+] Blocked source subnet 203.0.113.0/24"

echo "[*] Done. Current INPUT chain:"
iptables -L INPUT -n -v --line-numbers

echo ""
echo "[*] To remove these rules later, run: sudo ./remove_iptables_rules.sh"
