"""Answer the names no VPN domain rule covers, while no VPN carries all traffic.

Windows sends them here through a catch-all NRPT rule (which also lists the system DNS servers,
so Windows still resolves if this process is gone). Names in the Windows hosts file
(sessions/windows-hosts.txt) are answered from it first. Then two waves:
  1. the system DNS servers only: the VPNs never see names the internet can answer;
  2. when wave 1 has no answer, the relays of the enabled VPNs, all at once. The first VPN in
     the user's order with an answer wins; its relay already translated the addresses.
A name the system DNS said does not exist and a VPN answered is recorded in that VPN's session
folder (chain-names.txt): session.ps1 then sends it straight to that VPN's relay, because Windows
also asks the system DNS servers listed after this resolver when an answer is slow, and caches
their "no such name".
"""

import concurrent.futures
import ipaddress
import json
import re
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

from dns import (FOUND_LIMIT, FOUND_NAME, HOST_NAME, HOSTS_NAME, LENGTH, HostsFile, LimitedThreads,
                 error_reply, question, read_exact, read_found)

RELAY_PORT = 5300   # dns.CHAIN_PORT
# Connection slots vpn1 to vpn250 (planner::Profile); the name becomes part of a file path.
PROFILE = re.compile(r"vpn[1-9][0-9]{0,2}")
# Server failure, non-existent name, refused: ask the next level.
NO_ANSWER = (2, 3, 5)
NO_SUCH_NAME = 3
SYSTEM_TIMEOUT = 0.5
RELAY_TIMEOUT = 0.8


def exchange(server, port, query, tcp, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as connection:
        connection.settimeout(timeout)
        connection.connect((server, port))
        if tcp:
            connection.sendall(LENGTH.pack(len(query)) + query)
            size, = LENGTH.unpack(read_exact(connection, LENGTH.size))
            return read_exact(connection, size)
        connection.sendall(query)
        return connection.recv(65535)


def ipv4(text):
    try:
        address = ipaddress.IPv4Address(text.strip())
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        return None
    return str(address)


class Chain:
    def __init__(self, sessions, runtime, listen, send=exchange):
        self.sessions = Path(sessions)
        self.runtime = Path(runtime)
        self.listen = listen
        self.send = send
        self.hosts = HostsFile(self.sessions / HOSTS_NAME)
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=16)
        self.found_lock = threading.Lock()

    def system_servers(self):
        try:
            lines = (self.sessions / "system-dns.txt").read_text(encoding="ascii").splitlines()
        except OSError:
            return []
        servers = [address for address in map(ipv4, lines) if address and address != self.listen]
        return servers[:3]

    def relays(self):
        """(profile, relay address) of the enabled VPNs that are connected, in the user's order."""
        try:
            order = json.loads((self.sessions / "dns-chain.json").read_text(encoding="utf-8"))["order"]
        except (OSError, ValueError, KeyError, TypeError):
            return []
        found = []
        for profile in order if isinstance(order, list) else []:
            if not isinstance(profile, str) or not PROFILE.fullmatch(profile) or int(profile[3:]) > 250:
                continue
            try:
                address = ipv4((self.runtime / f"relay-{profile}").read_text(encoding="ascii"))
            except OSError:
                continue
            if address:
                found.append((profile, address))
        return found

    def remember(self, profile, name):
        """Record a name only this VPN knows in its session folder, for session.ps1 and dns.py."""
        if not HOST_NAME.fullmatch(name):
            return
        path = self.sessions / profile / FOUND_NAME
        with self.found_lock:
            if not path.parent.is_dir():
                return
            names = read_found(path)
            if name in names or len(names) >= FOUND_LIMIT:
                return
            names.add(name)
            temporary = path.with_suffix(".tmp")
            try:
                temporary.write_text("".join(f"{known}\n" for known in sorted(names)), encoding="ascii")
                temporary.replace(path)
            except OSError:
                pass

    def ask(self, server, port, query, name, end, tcp, timeout):
        """The reply's rcode and the reply, or None when it is missing or not for this query."""
        try:
            reply = self.send(server, port, query, tcp, timeout)
            reply_name, reply_end = question(reply)
        except (OSError, EOFError, ValueError, struct.error):
            return None
        if (reply[:2] != query[:2] or not reply[2] & 0x80 or reply_name != name
                or reply[reply_end - 4:reply_end] != query[end - 4:end]):
            return None
        return reply[3] & 15, reply

    def query(self, query, tcp=False):
        try:
            name, end = question(query)
            if query[2] & 0x80:
                return None
        except (ValueError, struct.error):
            return None
        # Wave 0: the Windows hosts file, before any DNS server.
        local = self.hosts.answer(query, name, end)
        if local:
            return local
        first = None
        for server in self.system_servers():
            first = self.ask(server, 53, query, name, end, tcp, SYSTEM_TIMEOUT)
            if first:
                break
        if first and first[0] not in NO_ANSWER:
            return first[1]
        relays = self.relays()
        if relays:
            deadline = time.monotonic() + RELAY_TIMEOUT
            pending = [(profile, self.pool.submit(self.ask, relay, RELAY_PORT, query, name, end, tcp, RELAY_TIMEOUT))
                       for profile, relay in relays]
            for profile, future in pending:
                try:
                    answer = future.result(timeout=max(0.0, deadline - time.monotonic()) + 0.05)
                except concurrent.futures.TimeoutError:
                    continue
                if answer and answer[0] not in NO_ANSWER:
                    # Only names the internet says do not exist: never a public name, never one
                    # the system DNS was merely too slow for.
                    if first and first[0] == NO_SUCH_NAME and struct.unpack_from("!H", answer[1], 6)[0]:
                        self.remember(profile, name)
                    return answer[1]
        return first[1] if first else error_reply(query, end, 2)


class UDPServer(LimitedThreads, socketserver.UDPServer):
    max_packet_size = 65535


class TCPServer(LimitedThreads, socketserver.TCPServer):
    allow_reuse_address = True


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, listener = self.request
        reply = self.server.chain.query(query)
        if reply:
            listener.sendto(reply, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            while True:
                size, = LENGTH.unpack(read_exact(self.request, LENGTH.size))
                reply = self.server.chain.query(read_exact(self.request, size), tcp=True)
                if reply is None:
                    return
                self.request.sendall(LENGTH.pack(len(reply)) + reply)
        except (OSError, EOFError):
            return


def serve(listen, runtime):
    chain = Chain(Path(__file__).resolve().parent.parent, runtime, listen)
    workers = threading.BoundedSemaphore(64)
    with UDPServer((listen, 53), UDPHandler) as udp, TCPServer((listen, 53), TCPHandler) as tcp:
        udp.chain = tcp.chain = chain
        udp.workers = tcp.workers = workers
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        (Path(runtime) / "chain-ready").touch()
        tcp.serve_forever()


if __name__ == "__main__":
    address = ipv4(sys.argv[1]) if len(sys.argv) == 3 else None
    if not address:
        sys.exit("usage: chain.py LISTEN-ADDRESS RUNTIME-DIRECTORY")
    serve(address, sys.argv[2])
