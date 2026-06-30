# Building a Personal Firewall

A custom personal firewall application built in Python that monitors,
filters, and logs network traffic based on configurable rules — plus a
native iptables deployment script for Linux. Built for my cybersecurity
internship project.

## Objective
Create a personal firewall that inspects network traffic (source/destination
IP, port, protocol) and blocks traffic matching defined security rules,
demonstrating both an application-layer implementation (Python/Scapy) and
an OS-level implementation (iptables).

## What's Included
| File | Description |
|---|---|
| `src/firewall_rules.py` | Rule engine: loads rules from `rules.json` and evaluates packets against them (supports CIDR ranges, ports, protocols). |
| `src/personal_firewall.py` | Main application. **Simulation mode** (default, no admin rights needed) generates realistic synthetic traffic to demonstrate filtering, logging and reporting. **Live mode** uses Scapy to sniff real traffic on a network interface and can enforce blocks via iptables. |
| `rules.json` | Sample rule set (blocks Telnet, SMB, RDP, and an example malicious subnet). |
| `src/apply_iptables_rules.sh` / `remove_iptables_rules.sh` | Deploys/removes the same logical rules as real kernel-level iptables rules on Linux. |
| `logs/firewall_log.csv` & `logs/firewall.log` | Generated automatically — full audit trail of every packet evaluated. |
| `docs/PROJECT_REPORT.md` | Full write-up of design, architecture, and test results. |

## How to Run

### Simulation mode (works anywhere, no special privileges)
```bash
pip install -r requirements.txt
cd src
python personal_firewall.py --mode simulate --count 30
```
This generates a realistic mix of benign traffic (HTTPS, DNS, SSH) and
rule-violating traffic (Telnet, SMB, RDP, malicious subnet), evaluates each
packet against `rules.json`, and writes a full audit log to
`logs/firewall_log.csv`.

### Live mode (real packet capture — Linux/macOS, requires root; Windows requires Npcap)
```bash
sudo python personal_firewall.py --mode live --iface eth0 --enforce
```
`--enforce` additionally inserts real iptables DROP rules for blocked
source IPs (Linux only).

### Native OS-level firewall (iptables)
```bash
cd src
sudo ./apply_iptables_rules.sh     # deploy
sudo ./remove_iptables_rules.sh    # clean up afterwards
```

## Rule Format (`rules.json`)
```json
{
  "action": "BLOCK",
  "dst_port": 23,
  "protocol": "TCP",
  "description": "Block Telnet (insecure, unencrypted remote login)"
}
```
Rules can match on any combination of `src_ip` (supports CIDR, e.g.
`"10.0.0.0/8"`), `dst_ip`, `dst_port`, and `protocol`. Unmatched fields act
as wildcards. Default policy is allow-by-default (any traffic not matching
a BLOCK rule is allowed) — easily inverted for a strict allow-list firewall.

## Skills Demonstrated
Network security fundamentals, packet/protocol analysis (TCP/UDP/ICMP),
rule-based filtering logic, logging and auditability, and OS-level firewall
enforcement (iptables).
