#!/usr/bin/env python3
"""
TopoGuard-SDN — Ryu OpenFlow 1.3 Monitor & Flow-Stats Collector (Stage 2)
-------------------------------------------------------------------------
Combines:
  1. OpenFlow 1.3 L2/L3-aware learning switch (installs IPv4-granular flow entries
     so per-flow stats include src_ip, dst_ip, protocol, and port counters).
  2. Background polling thread requesting OFPFlowStats every `poll_interval_sec`
     (default: 3 s from config.yaml).
  3. Labelled CSV logger writing flow telemetry windows to `data/flows_raw.csv`.
  4. Live host IP-MAC-switch-port binding tracker written to `data/observed_bindings.json`
     for the Trust & Robustness module.

Run with Ryu REST API enabled (needed for Stage 4 & 5 mitigation):
  ryu-manager ryu.app.ofctl_rest ryu_app/monitor.py --ofp-tcp-listen-port 6653 --wsapi-port 8080

Switch ground-truth label during data collection without restarting Ryu:
  echo "0" > data/current_label.txt   # Normal traffic window
  echo "1" > data/current_label.txt   # Anomaly / high-load window
"""

import csv
import json
import os
import time
from pathlib import Path
from typing import Dict, Tuple

import yaml
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub
from ryu.lib.packet import arp, ether_types, ethernet, ipv4, tcp, udp
from ryu.ofproto import ofproto_v1_3


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config.yaml"

CSV_HEADERS = [
    "timestamp",
    "window_id",
    "dpid",
    "in_port",
    "eth_src",
    "eth_dst",
    "src_ip",
    "dst_ip",
    "protocol",
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_sec",
    "bytes_per_sec",
    "inter_arrival_ms",
    "label",
]


def load_config() -> dict:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


class TopoGuardMonitor(app_manager.RyuApp):
    """OpenFlow 1.3 learning switch with 3-second flow-stats polling and CSV logging."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cfg = load_config()
        mon_cfg = self.cfg.get("monitoring", {})

        env_poll = os.environ.get("TOPOGUARD_POLL_INTERVAL")
        self.poll_interval = int(env_poll) if (env_poll and env_poll.isdigit() and int(env_poll) > 0) else int(mon_cfg.get("poll_interval_sec", 3))
        self.idle_timeout = int(mon_cfg.get("flow_idle_timeout_sec", 30))
        self.hard_timeout = int(mon_cfg.get("flow_hard_timeout_sec", 0))

        self.data_dir = PROJECT_ROOT / mon_cfg.get("csv_output_dir", "data")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env_csv = os.environ.get("TOPOGUARD_FLOWS_CSV")
        self.csv_path = Path(env_csv) if env_csv else (PROJECT_ROOT / mon_cfg.get("raw_flows_csv", "data/flows_raw.csv"))
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        self.label_file = self.data_dir / "current_label.txt"
        env_bindings = os.environ.get("TOPOGUARD_BINDINGS_JSON")
        self.bindings_path = Path(env_bindings) if env_bindings else (self.data_dir / "observed_bindings.json")
        self.bindings_path.parent.mkdir(parents=True, exist_ok=True)
        self.live_flows_path = self.data_dir / "live_flows.json"

        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.datapaths: Dict[int, object] = {}
        self.observed_bindings: Dict[str, dict] = {}
        # Track previous (packet_count, byte_count, timestamp) per flow key for delta rate calculation
        self.prev_flow_counters: Dict[Tuple, Tuple[int, int, float]] = {}
        self.window_flows_by_dpid: Dict[int, list] = {}
        self.window_id = 0

        self._ensure_csv_header()
        if not self.label_file.exists():
            self.label_file.write_text("0\n", encoding="utf-8")

        self.monitor_thread = hub.spawn(self._monitor_loop)
        self.logger.info(
            "TopoGuardMonitor started (poll=%ss, csv=%s)",
            self.poll_interval,
            self.csv_path,
        )

    def _ensure_csv_header(self) -> None:
        if not self.csv_path.exists() or self.csv_path.stat().st_size == 0:
            with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(CSV_HEADERS)

    def _read_current_label(self) -> int:
        env_label = os.environ.get("TOPOGUARD_LABEL")
        if env_label in ("0", "1"):
            return int(env_label)
        try:
            text = self.label_file.read_text(encoding="utf-8").strip()
            return 1 if text == "1" else 0
        except OSError:
            return 0

    # ---------- OpenFlow 1.3 Switch Lifecycle & Learning Switch ----------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table-miss flow entry: send unmatched packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, priority=0, match=match, actions=actions, idle_timeout=0)
        self.logger.info("Connected switch dpid=%016x", datapath.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                self.logger.warning("Disconnected switch dpid=%016x", datapath.id)
                del self.datapaths[datapath.id]

    def add_flow(
        self,
        datapath,
        priority: int,
        match,
        actions,
        buffer_id=None,
        idle_timeout: int = None,
        hard_timeout: int = None,
    ):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        idle = self.idle_timeout if idle_timeout is None else idle_timeout
        hard = self.hard_timeout if hard_timeout is None else hard_timeout

        kwargs = {
            "datapath": datapath,
            "priority": priority,
            "match": match,
            "instructions": inst,
            "idle_timeout": idle,
            "hard_timeout": hard,
        }
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs["buffer_id"] = buffer_id
        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = ethernet.ethernet
        from ryu.lib.packet import packet as ryu_packet

        parsed = ryu_packet.Packet(msg.data)
        eth = parsed.get_protocol(pkt)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        # Record observed IP-MAC-switch-port bindings for Trust Module
        ip_pkt = parsed.get_protocol(ipv4.ipv4)
        arp_pkt = parsed.get_protocol(arp.arp)
        observed_ip = ip_pkt.src if ip_pkt else (arp_pkt.src_ip if arp_pkt else None)
        if observed_ip and observed_ip.startswith("10.0.0."):
            self.observed_bindings[observed_ip] = {
                "ip": observed_ip,
                "mac": eth.src,
                "dpid": dpid,
                "switch_id": f"s{dpid}",
                "in_port": in_port,
                "last_seen": time.time(),
            }

        out_port = (
            self.mac_to_port[dpid][eth.dst]
            if eth.dst in self.mac_to_port[dpid]
            else ofproto.OFPP_FLOOD
        )
        actions = [parser.OFPActionOutput(out_port)]

        # Install IPv4-granular flow rules when destination port is known so stats capture L3/L4 fields
        if out_port != ofproto.OFPP_FLOOD:
            if ip_pkt is not None:
                match_kwargs = {
                    "in_port": in_port,
                    "eth_type": ether_types.ETH_TYPE_IP,
                    "eth_src": eth.src,
                    "eth_dst": eth.dst,
                    "ipv4_src": ip_pkt.src,
                    "ipv4_dst": ip_pkt.dst,
                    "ip_proto": ip_pkt.proto,
                }
                tcp_pkt = parsed.get_protocol(tcp.tcp)
                udp_pkt = parsed.get_protocol(udp.udp)
                if tcp_pkt is not None:
                    match_kwargs["tcp_dst"] = tcp_pkt.dst_port
                elif udp_pkt is not None:
                    match_kwargs["udp_dst"] = udp_pkt.dst_port
                match = parser.OFPMatch(**match_kwargs)
                priority = 10
            else:
                match = parser.OFPMatch(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst)
                priority = 5

            self.add_flow(datapath, priority=priority, match=match, actions=actions, buffer_id=msg.buffer_id)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                return

        data = None if msg.buffer_id != ofproto.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # ---------- Periodic Flow-Stats Polling & CSV Logging ----------

    def _monitor_loop(self):
        while True:
            self.window_id += 1
            active_dpids = set(self.datapaths.keys())
            # Drop stale switch snapshots if a switch disconnected
            for stale_dpid in list(self.window_flows_by_dpid.keys()):
                if stale_dpid not in active_dpids:
                    self.window_flows_by_dpid.pop(stale_dpid, None)
            for dp in list(self.datapaths.values()):
                try:
                    self._request_flow_stats(dp)
                except Exception as exc:
                    self.logger.error("Flow stats request failed on dpid=%s: %s", dp.id, exc)
            self._persist_bindings()
            hub.sleep(self.poll_interval)

    def _request_flow_stats(self, datapath):
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    def _persist_bindings(self) -> None:
        try:
            with open(self.bindings_path, "w", encoding="utf-8") as f:
                json.dump(self.observed_bindings, f, indent=2)
        except OSError as exc:
            self.logger.warning("Failed to write observed bindings: %s", exc)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        now = time.time()
        label = self._read_current_label()

        rows = []
        for stat in body:
            # Skip table-miss entry (priority 0)
            if stat.priority == 0:
                continue

            match = stat.match
            in_port = match.get("in_port", 0)
            eth_src = match.get("eth_src", "00:00:00:00:00:00")
            eth_dst = match.get("eth_dst", "00:00:00:00:00:00")
            src_ip = match.get("ipv4_src", "0.0.0.0")
            dst_ip = match.get("ipv4_dst", "0.0.0.0")
            ip_proto = match.get("ip_proto", 0)

            duration_sec = stat.duration_sec + (stat.duration_nsec / 1e9)
            duration_safe = max(duration_sec, 0.001)

            flow_key = (dpid, in_port, src_ip, dst_ip, ip_proto)
            prev = self.prev_flow_counters.get(flow_key)
            if prev is not None and stat.packet_count >= prev[0]:
                dt = max(now - prev[2], 0.001)
                delta_pkts = stat.packet_count - prev[0]
                delta_bytes = stat.byte_count - prev[1]
                pps = delta_pkts / dt
                bps = delta_bytes / dt
                iat_ms = (dt * 1000.0 / delta_pkts) if delta_pkts > 0 else (dt * 1000.0)
            else:
                pps = stat.packet_count / duration_safe
                bps = stat.byte_count / duration_safe
                iat_ms = (duration_safe * 1000.0 / stat.packet_count) if stat.packet_count > 0 else 1000.0

            self.prev_flow_counters[flow_key] = (stat.packet_count, stat.byte_count, now)

            row = [
                round(now, 3),
                self.window_id,
                dpid,
                in_port,
                eth_src,
                eth_dst,
                src_ip,
                dst_ip,
                ip_proto,
                stat.packet_count,
                stat.byte_count,
                round(duration_sec, 4),
                round(pps, 3),
                round(bps, 3),
                round(iat_ms, 3),
                label,
            ]
            rows.append(row)

        self.window_flows_by_dpid[dpid] = [dict(zip(CSV_HEADERS, r)) for r in rows]
        combined_live = [
            item
            for dp_rows in self.window_flows_by_dpid.values()
            for item in dp_rows
        ]

        try:
            if rows:
                with open(self.csv_path, "a", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerows(rows)
            tmp_live = self.live_flows_path.with_suffix(".json.tmp")
            with open(tmp_live, "w", encoding="utf-8") as f:
                json.dump(combined_live[-200:], f)
            tmp_live.replace(self.live_flows_path)
        except OSError as exc:
            self.logger.error("Failed writing flow telemetry: %s", exc)
