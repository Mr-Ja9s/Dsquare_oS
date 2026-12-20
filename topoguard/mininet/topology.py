#!/usr/bin/env python3
"""
TopoGuard-SDN — Mininet Virtual SDN Topology (Stage 1)
------------------------------------------------------
Default topology ('standard'):
  - 1 Remote Ryu Controller at 127.0.0.1:6653 (OpenFlow 1.3)
  - 3 OpenFlow 1.3 Switches: s1 (core), s2 (west edge), s3 (east edge)
    Loop-free tree: s2 <--> s1 <--> s3 (avoids ARP broadcast storms before STP)
  - 8 standard hosts (h1..h8, 10.0.0.1..10.0.0.8)
  - 1 dedicated victim host (h9, 10.0.0.9) running HTTP (:80) and iperf3 (:5201)

Alternate topology ('alt') for cross-topology generalization testing:
  - 4 OpenFlow 1.3 Switches (s1..s4) with redistributed hosts.

Usage:
  sudo python3 mininet/topology.py
  sudo python3 mininet/topology.py --topo alt --controller-ip 127.0.0.1 --controller-port 6653
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
META_OUTPUT_PATH = DATA_DIR / "topology_meta.json"


class TopoGuardStandardTopo(Topo):
    """3 switches (s1, s2, s3), 8 hosts (h1..h8), and 1 victim host (h9)."""

    def build(self) -> None:
        # OpenFlow 1.3 switches with deterministic DPIDs
        s1 = self.addSwitch("s1", dpid="0000000000000001", protocols="OpenFlow13")
        s2 = self.addSwitch("s2", dpid="0000000000000002", protocols="OpenFlow13")
        s3 = self.addSwitch("s3", dpid="0000000000000003", protocols="OpenFlow13")

        # Inter-switch backbone links (explicit ports for deterministic topology tracking)
        self.addLink(s1, s2, port1=1, port2=1, cls=TCLink, bw=100, delay="2ms")
        self.addLink(s1, s3, port1=2, port2=1, cls=TCLink, bw=100, delay="2ms")

        # West edge (s2): h1..h5 (ports 2..6)
        west_hosts = [
            ("h1", "10.0.0.1/24", "00:00:00:00:00:01", 2),
            ("h2", "10.0.0.2/24", "00:00:00:00:00:02", 3),
            ("h3", "10.0.0.3/24", "00:00:00:00:00:03", 4),
            ("h4", "10.0.0.4/24", "00:00:00:00:00:04", 5),
            ("h5", "10.0.0.5/24", "00:00:00:00:00:05", 6),
        ]
        for name, ip, mac, sw_port in west_hosts:
            host = self.addHost(name, ip=ip, mac=mac)
            self.addLink(host, s2, port1=0, port2=sw_port, cls=TCLink, bw=50, delay="1ms")

        # East edge (s3): h6..h8 (ports 2..4) + dedicated victim h9 (port 5)
        east_hosts = [
            ("h6", "10.0.0.6/24", "00:00:00:00:00:06", 2),
            ("h7", "10.0.0.7/24", "00:00:00:00:00:07", 3),
            ("h8", "10.0.0.8/24", "00:00:00:00:00:08", 4),
            ("h9", "10.0.0.9/24", "00:00:00:00:00:09", 5),  # Victim server
        ]
        for name, ip, mac, sw_port in east_hosts:
            host = self.addHost(name, ip=ip, mac=mac)
            self.addLink(host, s3, port1=0, port2=sw_port, cls=TCLink, bw=50, delay="1ms")


class TopoGuardAltTopo(Topo):
    """Alternate 4-switch topology for cross-topology ML generalization evaluation."""

    def build(self) -> None:
        s1 = self.addSwitch("s1", dpid="0000000000000001", protocols="OpenFlow13")
        s2 = self.addSwitch("s2", dpid="0000000000000002", protocols="OpenFlow13")
        s3 = self.addSwitch("s3", dpid="0000000000000003", protocols="OpenFlow13")
        s4 = self.addSwitch("s4", dpid="0000000000000004", protocols="OpenFlow13")

        self.addLink(s1, s2, port1=1, port2=1, cls=TCLink, bw=100, delay="2ms")
        self.addLink(s1, s3, port1=2, port2=1, cls=TCLink, bw=100, delay="2ms")
        self.addLink(s3, s4, port1=2, port2=1, cls=TCLink, bw=100, delay="2ms")

        host_map = [
            ("h1", "10.0.0.1/24", "00:00:00:00:00:01", s2, 2),
            ("h2", "10.0.0.2/24", "00:00:00:00:00:02", s2, 3),
            ("h3", "10.0.0.3/24", "00:00:00:00:00:03", s2, 4),
            ("h4", "10.0.0.4/24", "00:00:00:00:00:04", s3, 3),
            ("h5", "10.0.0.5/24", "00:00:00:00:00:05", s3, 4),
            ("h6", "10.0.0.6/24", "00:00:00:00:00:06", s4, 2),
            ("h7", "10.0.0.7/24", "00:00:00:00:00:07", s4, 3),
            ("h8", "10.0.0.8/24", "00:00:00:00:00:08", s4, 4),
            ("h9", "10.0.0.9/24", "00:00:00:00:00:09", s4, 5),  # Victim server
        ]
        for name, ip, mac, sw, sw_port in host_map:
            host = self.addHost(name, ip=ip, mac=mac)
            self.addLink(host, sw, port1=0, port2=sw_port, cls=TCLink, bw=50, delay="1ms")


def export_topology_metadata(
    net: Mininet,
    topo_name: str,
    controller_ip: str,
    controller_port: int,
    output_path: Optional[Path] = None,
) -> Path:
    """Persist expected IP-MAC-switch-port bindings for trust scoring and API metadata."""
    target_path = output_path if output_path is not None else META_OUTPUT_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    switches_meta: List[Dict] = []
    hosts_meta: List[Dict] = []
    links_meta: List[Dict] = []

    for sw in net.switches:
        switches_meta.append(
            {
                "id": sw.name,
                "dpid": sw.dpid,
                "dpid_int": int(sw.dpid, 16),
                "ports": [intf.name for intf in sw.intfList() if intf.name != "lo"],
            }
        )

    for link in net.links:
        n1, n2 = link.intf1.node, link.intf2.node
        links_meta.append(
            {
                "source": n1.name,
                "target": n2.name,
                "source_intf": link.intf1.name,
                "target_intf": link.intf2.name,
            }
        )

    for host in net.hosts:
        # Determine attached switch and switch port from the host's first link
        sw_id = "unknown"
        sw_port = 0
        for link in net.links:
            if link.intf1.node == host:
                sw_id = link.intf2.node.name
                sw_port = link.intf2.node.ports[link.intf2]
                break
            if link.intf2.node == host:
                sw_id = link.intf1.node.name
                sw_port = link.intf1.node.ports[link.intf1]
                break

        hosts_meta.append(
            {
                "id": host.name,
                "ip": host.IP(),
                "mac": host.MAC(),
                "switch_id": sw_id,
                "switch_port": sw_port,
                "role": "victim" if host.name == "h9" else ("core_service" if host.name == "h1" else "host"),
            }
        )

    payload = {
        "topology": topo_name,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "controller": {"ip": controller_ip, "port": controller_port},
        "victim_host": "h9",
        "victim_ip": "10.0.0.9",
        "switches": switches_meta,
        "hosts": hosts_meta,
        "links": links_meta,
    }

    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    info(f"*** Wrote topology metadata to {target_path}\n")
    return target_path


def start_victim_services(net: Mininet) -> None:
    """Start lightweight HTTP (:80) and iperf3 (:5201) servers on h9 (victim) and h1."""
    victim = net.get("h9")
    h1 = net.get("h1")

    info("*** Starting HTTP (:80) and iperf3 (:5201) servers on victim h9 (10.0.0.9)\n")
    victim.cmd("python3 -m http.server 80 --directory /tmp >/tmp/h9_http.log 2>&1 &")
    victim.cmd("iperf3 -s -D >/tmp/h9_iperf3.log 2>&1")

    info("*** Starting secondary HTTP (:8080) and iperf3 (:5201) servers on h1 (10.0.0.1)\n")
    h1.cmd("python3 -m http.server 8080 --directory /tmp >/tmp/h1_http.log 2>&1 &")
    h1.cmd("iperf3 -s -D >/tmp/h1_iperf3.log 2>&1")


def stop_host_services(net: Mininet) -> None:
    for hname in ("h9", "h1"):
        host = net.get(hname)
        if host is not None:
            host.cmd("pkill -f 'http.server' 2>/dev/null || true")
            host.cmd("pkill -f 'iperf3 -s' 2>/dev/null || true")


def run_headless_benign_collection(
    net: Mininet,
    duration_sec: int,
    traffic_hosts: List[str],
    target_ip: str = "10.0.0.9",
    secondary_target_ip: str = "10.0.0.1",
) -> None:
    """Run genuine benign traffic_normal.py inside selected Mininet hosts for a fixed duration."""
    traffic_script = PROJECT_ROOT / "mininet" / "traffic_normal.py"
    info(f"*** Running headless benign connectivity warmup (pingAll) before {duration_sec}s collection\n")
    net.pingAll(timeout="1")

    procs = []
    for hname in traffic_hosts:
        host = net.get(hname)
        if host is None or hname in ("h9",):
            continue
        cmd = [
            sys.executable,
            str(traffic_script),
            "--target",
            target_ip,
            "--secondary-target",
            secondary_target_ip,
            "--duration",
            str(duration_sec),
        ]
        info(f"*** Starting benign traffic generator on {hname}: {' '.join(cmd)}\n")
        procs.append((hname, host.popen(cmd)))

    deadline = time.time() + duration_sec + 5
    for hname, proc in procs:
        remaining = max(1.0, deadline - time.time())
        try:
            proc.wait(timeout=remaining)
        except Exception:
            proc.terminate()
            info(f"*** Terminated benign traffic generator on {hname} after timeout\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TopoGuard-SDN Mininet Topology")
    parser.add_argument(
        "--topo",
        choices=["standard", "alt", "small", "medium"],
        default="standard",
        help="Topology layout: 'standard'/'small' (3 switches, 9 hosts) or 'alt'/'medium' (4 switches, 9 hosts).",
    )
    parser.add_argument("--controller-ip", default="127.0.0.1", help="Remote Ryu controller IP.")
    parser.add_argument("--controller-port", type=int, default=6653, help="Remote Ryu OpenFlow port.")
    parser.add_argument(
        "--meta-out",
        default=None,
        help="Optional custom output path for topology metadata JSON (defaults to data/topology_meta.json).",
    )
    parser.add_argument(
        "--headless-duration",
        type=int,
        default=0,
        help="If > 0, run non-interactive benign traffic collection for N seconds and exit cleanly.",
    )
    parser.add_argument(
        "--traffic-hosts",
        nargs="+",
        default=["h2", "h3", "h4"],
        help="Mininet hosts used for benign traffic in --headless-duration mode.",
    )
    parser.add_argument(
        "--target-ip",
        default="10.0.0.9",
        help="Primary benign traffic destination IP inside 10.0.0.0/24.",
    )
    parser.add_argument(
        "--secondary-target-ip",
        default="10.0.0.1",
        help="Secondary benign traffic destination IP inside 10.0.0.0/24.",
    )
    parser.add_argument(
        "--no-services",
        action="store_true",
        help="Skip auto-starting HTTP and iperf3 servers on h9 and h1.",
    )
    return parser.parse_args()


def main() -> None:
    if os.geteuid() != 0:
        print("ERROR: Mininet must be run with sudo (root privileges).", file=sys.stderr)
        sys.exit(1)

    args = parse_args()
    setLogLevel("info")

    topo_canonical = "standard" if args.topo in ("standard", "small") else "alt"
    topo = TopoGuardStandardTopo() if topo_canonical == "standard" else TopoGuardAltTopo()
    controller = RemoteController("c0", ip=args.controller_ip, port=args.controller_port)

    net = Mininet(
        topo=topo,
        controller=controller,
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=False,
    )

    try:
        info(f"*** Starting TopoGuard-SDN ({topo_canonical}) with remote controller {args.controller_ip}:{args.controller_port}\n")
        net.start()

        # Verify OpenFlow 1.3 protocol on all switches
        for sw in net.switches:
            sw.cmd(f"ovs-vsctl set bridge {sw.name} protocols=OpenFlow13")

        meta_out = Path(args.meta_out) if args.meta_out else None
        export_topology_metadata(net, topo_canonical, args.controller_ip, args.controller_port, output_path=meta_out)
        if meta_out is not None and meta_out.resolve() != META_OUTPUT_PATH.resolve():
            export_topology_metadata(net, topo_canonical, args.controller_ip, args.controller_port)

        if not args.no_services:
            start_victim_services(net)

        if args.headless_duration > 0:
            run_headless_benign_collection(
                net=net,
                duration_sec=args.headless_duration,
                traffic_hosts=args.traffic_hosts,
                target_ip=args.target_ip,
                secondary_target_ip=args.secondary_target_ip,
            )
        else:
            info("*** Network ready. Quick checks inside Mininet CLI:\n")
            info("    mininet> pingall\n")
            info("    mininet> h2 python3 mininet/traffic_normal.py --duration 60 &\n")
            info("    # For offline attack/robustness benchmarks, use ml/dataset_ingestion.py or ml/synthetic_features.py\n")
            CLI(net)
    finally:
        info("*** Stopping host services and tearing down Mininet\n")
        stop_host_services(net)
        net.stop()


if __name__ == "__main__":
    main()
