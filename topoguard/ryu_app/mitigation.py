#!/usr/bin/env python3
"""
TopoGuard-SDN — Ryu OpenFlow 1.3 Mitigation Engine (Stage 5)
------------------------------------------------------------
Installs and removes OpenFlow 1.3 rules via `ryu.app.ofctl_rest`:
  - Monitor (mirror sample to controller)
  - Rate-limit (OpenFlow 1.3 meter band + meter instruction)
  - Block (priority 40000 drop rule with automatic hard_timeout expiry)
  - Remove / Release block (/stats/flowentry/delete)
  - Closed-loop verification: checks live victim PPS before & after rule push.

SAFETY GUARANTEES:
  - Strictly enforces whitelist from config.yaml (NEVER blocks controller,
    victim host, or whitelisted management hosts).
  - Restricts all mitigation targets to the internal Mininet subnet (10.0.0.0/24).
  - Controller host/port are read strictly from config.yaml (never user input).
"""

import ipaddress
import time
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

import requests
import yaml


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config.yaml"


def load_config() -> dict:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


class MitigationSafetyError(ValueError):
    """Raised when a mitigation request violates whitelist or subnet safety rules."""


class RyuMitigationController:
    """Client for OpenFlow 1.3 rule enforcement via Ryu ofctl_rest."""

    def __init__(self, config: Optional[dict] = None):
        self.cfg = config or load_config()
        ctrl = self.cfg.get("controller", {})
        net = self.cfg.get("network", {})
        mit = self.cfg.get("mitigation", {})

        self.ryu_base_url = f"http://{ctrl.get('host', '127.0.0.1')}:{int(ctrl.get('rest_port', 8080))}"
        self.allowed_subnet = ipaddress.IPv4Network(net.get("subnet", "10.0.0.0/24"))
        self.victim_ip = str(net.get("victim_ip", "10.0.0.9"))
        self.controller_ip = str(net.get("controller_ip", "127.0.0.1"))
        self.whitelist: Set[str] = set(str(ip) for ip in net.get("whitelist", []))
        # Always protect controller and victim unconditionally
        self.whitelist.update({self.controller_ip, self.victim_ip, "127.0.0.1"})

        self.default_hard_timeout = int(mit.get("default_block_hard_timeout_sec", 120))
        self.default_rate_limit_kbps = int(mit.get("default_rate_limit_kbps", 500))
        self.default_meter_id = int(mit.get("default_meter_id", 10))
        self.verification_wait_sec = int(mit.get("verification_wait_sec", 6))
        self.verification_drop_ratio = float(mit.get("verification_drop_ratio", 0.40))

    def validate_target_ip(self, source_ip: str, action: str) -> None:
        """Verify IPv4 syntax, internal subnet scope, and non-whitelisted status."""
        try:
            ip_obj = ipaddress.IPv4Address(source_ip)
        except ValueError as exc:
            raise MitigationSafetyError(f"Invalid IPv4 address: {source_ip}") from exc

        if ip_obj not in self.allowed_subnet:
            raise MitigationSafetyError(
                f"Refused: {source_ip} is outside managed SDN subnet {self.allowed_subnet}."
            )

        if action in ("block", "rate_limit") and source_ip in self.whitelist:
            raise MitigationSafetyError(
                f"Safety block refused: {source_ip} is protected (controller, victim, or whitelisted)."
            )

    def check_ryu_health(self) -> Tuple[bool, list]:
        """Return (connected, list_of_dpids) from Ryu ofctl_rest."""
        try:
            resp = requests.get(f"{self.ryu_base_url}/stats/switches", timeout=2.0)
            if resp.status_code == 200:
                return True, resp.json()
            return False, []
        except requests.RequestException:
            return False, []

    def _post_ryu(self, endpoint: str, payload: dict) -> Tuple[bool, str]:
        url = f"{self.ryu_base_url}{endpoint}"
        try:
            resp = requests.post(url, json=payload, timeout=3.0)
            if 200 <= resp.status_code < 300:
                return True, f"Ryu accepted {endpoint} (HTTP {resp.status_code})"
            return False, f"Ryu rejected {endpoint}: HTTP {resp.status_code} {resp.text[:200]}"
        except requests.RequestException as exc:
            return False, f"Ryu controller unreachable at {self.ryu_base_url}: {exc}"

    def install_monitor_rule(
        self,
        dpid: int,
        source_ip: str,
        target_ip: Optional[str] = None,
        hard_timeout: Optional[int] = None,
    ) -> Dict:
        self.validate_target_ip(source_ip, "monitor")
        timeout = int(hard_timeout or self.default_hard_timeout)
        match = {"eth_type": 2048, "ipv4_src": source_ip}
        if target_ip:
            match["ipv4_dst"] = target_ip

        payload = {
            "dpid": int(dpid),
            "table_id": 0,
            "priority": 15000,
            "idle_timeout": min(60, timeout),
            "hard_timeout": timeout,
            "match": match,
            "actions": [
                {"type": "OUTPUT", "port": "CONTROLLER", "max_len": 128},
                {"type": "OUTPUT", "port": "NORMAL"},
            ],
        }
        ok, msg = self._post_ryu("/stats/flowentry/add", payload)
        return {"ok": ok, "message": msg, "endpoint": "/stats/flowentry/add", "payload": payload}

    def install_rate_limit_rule(
        self,
        dpid: int,
        source_ip: str,
        target_ip: Optional[str] = None,
        kbps: Optional[int] = None,
        meter_id: Optional[int] = None,
        hard_timeout: Optional[int] = None,
    ) -> Dict:
        self.validate_target_ip(source_ip, "rate_limit")
        timeout = int(hard_timeout or self.default_hard_timeout)
        rate = int(kbps or self.default_rate_limit_kbps)
        mid = int(meter_id or self.default_meter_id)

        # Step 1: Create OpenFlow 1.3 meter band (DROP packets exceeding rate kbps)
        meter_payload = {
            "dpid": int(dpid),
            "flags": "KBPS",
            "meter_id": mid,
            "bands": [{"type": "DROP", "rate": rate}],
        }
        self._post_ryu("/stats/meterentry/add", meter_payload)

        # Step 2: Bind flow entry to meter instruction with auto-expiry hard_timeout
        match = {"eth_type": 2048, "ipv4_src": source_ip}
        if target_ip:
            match["ipv4_dst"] = target_ip

        flow_payload = {
            "dpid": int(dpid),
            "table_id": 0,
            "priority": 30000,
            "idle_timeout": 0,
            "hard_timeout": timeout,
            "match": match,
            "instructions": [
                {"type": "METER", "meter_id": mid},
                {"type": "APPLY_ACTIONS", "actions": [{"type": "OUTPUT", "port": "NORMAL"}]},
            ],
        }
        ok, msg = self._post_ryu("/stats/flowentry/add", flow_payload)
        return {
            "ok": ok,
            "message": msg,
            "endpoint": "/stats/flowentry/add",
            "meter_payload": meter_payload,
            "payload": flow_payload,
        }

    def install_drop_rule(
        self,
        dpid: int,
        source_ip: str,
        target_ip: Optional[str] = None,
        hard_timeout: Optional[int] = None,
    ) -> Dict:
        self.validate_target_ip(source_ip, "block")
        timeout = int(hard_timeout or self.default_hard_timeout)
        match = {"eth_type": 2048, "ipv4_src": source_ip}
        if target_ip:
            match["ipv4_dst"] = target_ip

        payload = {
            "dpid": int(dpid),
            "table_id": 0,
            "priority": 40000,
            "idle_timeout": 0,
            "hard_timeout": timeout,
            "match": match,
            "actions": [],  # Empty actions list = DROP in OpenFlow 1.3
        }
        ok, msg = self._post_ryu("/stats/flowentry/add", payload)
        return {"ok": ok, "message": msg, "endpoint": "/stats/flowentry/add", "payload": payload}

    def remove_rule(self, dpid: int, source_ip: str) -> Dict:
        self.validate_target_ip(source_ip, "release")
        payload = {
            "dpid": int(dpid),
            "table_id": 0,
            "match": {"eth_type": 2048, "ipv4_src": source_ip},
        }
        ok, msg = self._post_ryu("/stats/flowentry/delete", payload)
        return {"ok": ok, "message": msg, "endpoint": "/stats/flowentry/delete", "payload": payload}

    def measure_victim_pps(self, victim_ip: Optional[str] = None, sample_sec: float = 2.0) -> Optional[float]:
        """Measure live incoming packets/sec to victim_ip across all switches via Ryu REST."""
        target = victim_ip or self.victim_ip
        connected, dpids = self.check_ryu_health()
        if not connected or not dpids:
            return None

        def _sum_victim_packets() -> int:
            total = 0
            for dpid in dpids:
                try:
                    resp = requests.get(f"{self.ryu_base_url}/stats/flow/{dpid}", timeout=2.0)
                    if resp.status_code != 200:
                        continue
                    flows = resp.json().get(str(dpid), [])
                    for f in flows:
                        if f.get("match", {}).get("ipv4_dst") == target:
                            total += int(f.get("packet_count", 0))
                except requests.RequestException:
                    continue
            return total

        p1 = _sum_victim_packets()
        t1 = time.monotonic()
        time.sleep(max(0.5, sample_sec))
        p2 = _sum_victim_packets()
        dt = max(time.monotonic() - t1, 0.1)
        return round(max(0.0, (p2 - p1) / dt), 2)

    def verify_mitigation_effect(
        self,
        before_pps: float,
        victim_ip: Optional[str] = None,
        wait_sec: Optional[int] = None,
    ) -> Dict:
        """Closed-loop check confirming whether traffic to the victim dropped after mitigation."""
        wait = int(wait_sec if wait_sec is not None else min(4, self.verification_wait_sec))
        time.sleep(max(0, wait))
        after_pps = self.measure_victim_pps(victim_ip=victim_ip, sample_sec=1.5)
        if after_pps is None:
            return {
                "verified": False,
                "reason": "Ryu controller unreachable during verification window.",
                "before_pps": before_pps,
                "after_pps": None,
                "drop_ratio": 0.0,
            }

        drop_ratio = (before_pps - after_pps) / max(before_pps, 1.0)
        verified = drop_ratio >= self.verification_drop_ratio or after_pps < 50.0
        return {
            "verified": bool(verified),
            "reason": (
                f"Victim traffic dropped by {drop_ratio * 100:.1f}% ({before_pps:.1f} -> {after_pps:.1f} pps)."
                if verified
                else f"Victim traffic drop ({drop_ratio * 100:.1f}%) below verification threshold."
            ),
            "before_pps": round(before_pps, 2),
            "after_pps": round(after_pps, 2),
            "drop_ratio": round(drop_ratio, 4),
        }
