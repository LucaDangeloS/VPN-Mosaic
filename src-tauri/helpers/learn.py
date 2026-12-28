"""Record the internal destinations Windows reaches through a full tunnel.

Runs inside the profile's network namespace while the desktop app is in learn mode. It reads
packets that arrive from Windows on the relay link (never the tunnel itself) and counts the
private and carrier-grade NAT destinations that this VPN routes. learned-routes.json maps
address -> packets. Each new address costs one route lookup; known ones cost nothing.
"""

import ipaddress
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

ETH_P_IP = 0x0800
PACKET_OUTGOING = 4
CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
LIMIT = 4096


def learnable(address):
    return (address.is_private or address in CGNAT) and not (
        address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified)


def tunnel_routes(address, device="vr-tunnel"):
    try:
        output = subprocess.run(["ip", "-4", "route", "get", str(address)], capture_output=True,
                                text=True, timeout=2, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return f" dev {device} " in f" {output} "


def save(path, counts):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(counts), encoding="utf-8")
    temporary.replace(path)


def main():
    link, ignored = sys.argv[1], {ipaddress.IPv4Address(value) for value in sys.argv[2:]}
    output = Path("learned-routes.json")
    try:
        counts = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        counts = {}
    rejected = set()
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP)) as sniffer:
        sniffer.bind((link, ETH_P_IP))
        sniffer.settimeout(1.0)
        Path("learner-ready").touch()
        saved_at, dirty = time.monotonic(), False
        while True:
            try:
                packet, address = sniffer.recvfrom(65535)
                if address[2] != PACKET_OUTGOING and len(packet) >= 20 and packet[0] >> 4 == 4:
                    destination = ipaddress.IPv4Address(packet[16:20])
                    key = str(destination)
                    if key in counts:
                        counts[key] += 1
                        dirty = True
                    elif (learnable(destination) and destination not in ignored and key not in rejected
                          and len(counts) < LIMIT):
                        # Traffic the VPN does not route (it falls back to WSL) teaches nothing.
                        if tunnel_routes(destination):
                            counts[key] = 1
                            dirty = True
                        elif len(rejected) < LIMIT:
                            rejected.add(key)
            except socket.timeout:
                pass
            if dirty and time.monotonic() - saved_at >= 2:
                save(output, counts)
                saved_at, dirty = time.monotonic(), False


if __name__ == "__main__":
    main()
