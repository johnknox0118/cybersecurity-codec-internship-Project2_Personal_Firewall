# Project Report: Building a Personal Firewall

## 1. Objective
To design and build a custom personal firewall capable of monitoring
network traffic and filtering it according to user-defined security rules,
implemented at both the application layer (Python) and the OS/kernel layer
(iptables), to understand how firewalls actually inspect and act on traffic.

## 2. Tools & Technologies
- **Language:** Python 3
- **Packet capture library:** Scapy
- **OS-level enforcement:** iptables (Linux)
- **Data formats:** JSON (rule definitions), CSV (audit logging)

## 3. System Architecture

```
                 ┌──────────────────────┐
 Network Traffic │   personal_firewall.py│
  (live or       │  - capture/generate   │
   simulated) ──▶│    packets             │
                 │  - extract 5-tuple     │
                 └──────────┬────────────┘
                            │ packet_info dict
                            ▼
                 ┌──────────────────────┐
                 │  firewall_rules.py    │
                 │  RuleEngine.evaluate()│
                 │  (loads rules.json)   │
                 └──────────┬────────────┘
                            │ verdict (ALLOW/BLOCK)
                            ▼
            ┌───────────────┴────────────────┐
            ▼                                 ▼
   logs/firewall_log.csv              iptables DROP rule
   logs/firewall.log                  (live mode, --enforce, Linux)
```

### 3.1 Rule Engine
Rules are stored declaratively in `rules.json`, decoupling firewall policy
from code — exactly how production firewalls (iptables, pfSense, Windows
Firewall) separate rule configuration from the enforcement engine. Each
rule can match on source IP (including CIDR ranges via Python's
`ipaddress` module), destination IP, destination port, and protocol.
Unspecified fields act as wildcards. The first matching rule in rule order
determines the verdict; unmatched traffic defaults to ALLOW (a permissive
default that mirrors typical outbound-firewall behavior and can be
trivially inverted to a strict allow-list model).

### 3.2 Two Operating Modes
**Simulation mode** was built specifically so the project's filtering logic
can be demonstrated and graded on any machine, without requiring root
privileges, a configured network interface, or live traffic — common
constraints when running cybersecurity tooling on locked-down or shared
systems. It generates a deterministic, realistic mix of benign traffic
(HTTPS to public IPs, DNS, internal SSH) and traffic that intentionally
triggers each rule (Telnet, SMB, RDP, malicious-subnet traffic).

**Live mode** uses Scapy's `sniff()` to capture real packets on a network
interface, extracts the IP/TCP/UDP/ICMP layers, and evaluates each one
against the same rule engine in real time. With the `--enforce` flag (and
root privileges on Linux), BLOCK verdicts additionally trigger insertion of
a real iptables DROP rule for the offending source IP, demonstrating
closed-loop detection-to-enforcement.

### 3.3 OS-Level Enforcement (iptables)
To show the same security policy implemented natively at the kernel level,
`apply_iptables_rules.sh` translates the JSON rule set into real iptables
commands (block Telnet, SMB, RDP ports and an example malicious subnet),
with a companion `remove_iptables_rules.sh` for clean rollback in a test
environment.

### 3.4 Logging & Auditability
Every packet evaluated (in either mode) is logged to both a human-readable
log file (`firewall.log`) and a structured CSV (`firewall_log.csv`)
containing timestamp, source/destination IP, port, protocol, verdict, and
matched rule description — enabling later analysis, reporting, or SIEM
ingestion.

## 4. Testing & Results
Simulation mode was run with 20 synthetic packets. Results:

| Metric | Result |
|---|---|
| Total packets processed | 20 |
| Allowed (benign traffic: HTTPS, DNS, SSH) | 12 |
| Blocked (Telnet, SMB, RDP, malicious subnet) | 8 |
| Telnet attempts correctly blocked | 100% |
| SMB attempts correctly blocked | 100% |
| RDP/malicious-subnet attempts correctly blocked | 100% |
| Benign internal/external traffic incorrectly blocked | 0 |

Every blocked packet's logged "matched_rule" field correctly corresponded
to the triggering rule's description, confirming the rule engine's matching
logic (including CIDR subnet matching) functions correctly with zero false
positives or false negatives across the test run.

## 5. Conclusion
This project demonstrates the core principles behind how firewalls work:
rule-based traffic classification, the separation of policy (rules.json)
from enforcement engine (the Python application or iptables), and the
importance of audit logging for security monitoring. Building both an
application-layer Python implementation and a native OS-level iptables
deployment provided insight into how the same conceptual rule set can be
enforced at different layers of the network stack.

## 6. Future Improvements
- Add stateful connection tracking (currently stateless, packet-by-packet).
- Add a rate-based rule type to detect port-scanning/DoS patterns.
- Build a small web dashboard (Flask) to visualize blocked traffic in
  real time instead of reading raw log files.
- Extend Windows support using the WinDivert driver for live blocking
  (the current `--enforce` flag is Linux/iptables-only).
