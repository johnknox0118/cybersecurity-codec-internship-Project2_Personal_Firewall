"""
firewall_rules.py
==================
Rule engine for the Personal Firewall project.

Rules are loaded from a JSON file (rules.json) and define which traffic
should be BLOCKED. Each rule can match on source IP, destination IP,
destination port, and/or protocol. This mirrors how real firewalls
(iptables, Windows Firewall, pfSense) evaluate rule sets.
"""

import json
import ipaddress
from pathlib import Path


class FirewallRule:
    def __init__(self, rule_dict):
        self.action = rule_dict.get("action", "BLOCK").upper()
        self.src_ip = rule_dict.get("src_ip")          # e.g. "192.168.1.50" or CIDR "10.0.0.0/8"
        self.dst_ip = rule_dict.get("dst_ip")
        self.dst_port = rule_dict.get("dst_port")        # int or None
        self.protocol = rule_dict.get("protocol")        # "TCP" / "UDP" / "ICMP" / None (any)
        self.description = rule_dict.get("description", "")

    def _ip_matches(self, rule_ip, packet_ip):
        if rule_ip is None or packet_ip is None:
            return rule_ip is None  # None in rule = wildcard match
        try:
            if "/" in rule_ip:
                return ipaddress.ip_address(packet_ip) in ipaddress.ip_network(rule_ip, strict=False)
            return rule_ip == packet_ip
        except ValueError:
            return False

    def matches(self, packet_info: dict) -> bool:
        """packet_info: dict with keys src_ip, dst_ip, dst_port, protocol"""
        if self.src_ip and not self._ip_matches(self.src_ip, packet_info.get("src_ip")):
            return False
        if self.dst_ip and not self._ip_matches(self.dst_ip, packet_info.get("dst_ip")):
            return False
        if self.dst_port and self.dst_port != packet_info.get("dst_port"):
            return False
        if self.protocol and self.protocol.upper() != (packet_info.get("protocol") or "").upper():
            return False
        return True

    def __repr__(self):
        return f"<Rule {self.action} src={self.src_ip} dst={self.dst_ip} port={self.dst_port} proto={self.protocol}>"


class RuleEngine:
    def __init__(self, rules_path="rules.json"):
        self.rules_path = Path(rules_path)
        self.rules = []
        self.load_rules()

    def load_rules(self):
        if not self.rules_path.exists():
            self.rules = []
            return
        data = json.loads(self.rules_path.read_text())
        self.rules = [FirewallRule(r) for r in data.get("rules", [])]

    def evaluate(self, packet_info: dict) -> tuple:
        """
        Returns (verdict, matched_rule) where verdict is 'BLOCK' or 'ALLOW'.
        Default policy: ALLOW if no rule matches (allow-list style firewalls
        would invert this default).
        """
        for rule in self.rules:
            if rule.matches(packet_info):
                return rule.action, rule
        return "ALLOW", None
