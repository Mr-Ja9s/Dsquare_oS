#!/usr/bin/env python3
"""
TopoGuard-SDN — Normal Baseline Traffic Generator (Stage 1)
-----------------------------------------------------------
Runs inside a Mininet virtual host to generate realistic mixed baseline traffic:
  1. ICMP echo requests (ping)
  2. Short iperf3 TCP/UDP transfers
  3. Periodic HTTP GET requests to internal Mininet servers

Strictly restricted to the isolated Mininet 10.0.0.0/24 subnet.
"""

import argparse
import ipaddress
import random
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import List


ALLOWED_SUBNET = ipaddress.IPv4Network("10.0.0.0/24")


def get_local_mininet_ips() -> List[str]:
    """Return local IPv4 addresses belonging to the Mininet 10.0.0.0/24 subnet."""
    try:
        output = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True)
    except Exception:
        return []
    found: List[str] = []
    for line in output.splitlines():
        for token in line.split():
            if "/" in token:
                ip_part = token.split("/")[0]
                try:
                    addr = ipaddress.IPv4Address(ip_part)
                    if addr in ALLOWED_SUBNET:
                        found.append(ip_part)
                except ValueError:
                    pass
    return found


def verify_mininet_scope(targets: List[str]) -> str:
    """Verify execution is inside a Mininet host and targets are internal 10.0.0.0/24 IPs."""
    local_ips = get_local_mininet_ips()
    if not local_ips:
        print(
            "ABORT: No 10.0.0.0/24 Mininet interface found. "
            "Run inside a Mininet host (e.g., `mininet> h2 python3 mininet/traffic_normal.py`).",
            file=sys.stderr,
        )
        sys.exit(1)

    for target in targets:
        try:
            ip_obj = ipaddress.IPv4Address(target)
        except ValueError:
            print(f"ABORT: Invalid IPv4 address '{target}'.", file=sys.stderr)
            sys.exit(1)
        if ip_obj not in ALLOWED_SUBNET:
            print(
                f"ABORT: Target {target} is outside Mininet subnet {ALLOWED_SUBNET}.",
                file=sys.stderr,
            )
            sys.exit(1)

    return local_ips[0]


def run_ping_sample(target: str) -> None:
    count = random.randint(2, 5)
    interval = round(random.uniform(0.25, 0.55), 2)
    subprocess.run(
        ["ping", "-c", str(count), "-i", str(interval), "-W", "1", target],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def run_http_sample(target: str, port: int) -> None:
    url = f"http://{target}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": "TopoGuard-LabClient/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            resp.read(4096)
    except (urllib.error.URLError, socket.timeout, ConnectionError, OSError):
        pass


def run_iperf3_sample(target: str) -> None:
    if shutil.which("iperf3") is None:
        return
    duration = random.randint(2, 4)
    use_udp = random.random() < 0.30
    bw_mbps = round(random.uniform(0.5, 4.0), 1)
    cmd = [
        "iperf3",
        "-c",
        target,
        "-t",
        str(duration),
        "-b",
        f"{bw_mbps}M",
        "--connect-timeout",
        "1500",
    ]
    if use_udp:
        cmd.append("-u")
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TopoGuard-SDN Normal Traffic Generator")
    parser.add_argument("--target", default="10.0.0.9", help="Primary internal target IP.")
    parser.add_argument("--secondary-target", default="10.0.0.1", help="Secondary internal peer IP.")
    parser.add_argument("--duration", type=int, default=120, help="Run duration in seconds.")
    parser.add_argument("--min-sleep", type=float, default=0.8, help="Min sleep between bursts.")
    parser.add_argument("--max-sleep", type=float, default=3.2, help="Max sleep between bursts.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    targets = [args.target, args.secondary_target]
    local_ip = verify_mininet_scope(targets)
    peers = [t for t in targets if t != local_ip] or [args.target]

    print(f"[NORMAL] Host {local_ip} generating baseline traffic -> {peers} for {args.duration}s", flush=True)

    deadline = time.time() + args.duration
    bursts = 0

    try:
        while time.time() < deadline:
            dst = random.choice(peers)
            choice = random.random()
            if choice < 0.45:
                run_http_sample(dst, 80 if dst == "10.0.0.9" else 8080)
            elif choice < 0.80:
                run_ping_sample(dst)
            else:
                run_iperf3_sample(dst)

            bursts += 1
            wait_sec = random.uniform(args.min_sleep, args.max_sleep)
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            time.sleep(min(wait_sec, remaining))
    except KeyboardInterrupt:
        pass

    print(f"[NORMAL] Host {local_ip} completed {bursts} baseline bursts.", flush=True)


if __name__ == "__main__":
    main()
