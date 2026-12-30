"""Forward a profile's DNS zones from inside its WSL network namespace."""

import ipaddress
import json
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
from pathlib import Path


HEADER = struct.Struct("!HHHHHH")
RECORD = struct.Struct("!HHIH")
LENGTH = struct.Struct("!H")


def read_name(packet, offset):
    labels = []
    end = None
    visited = set()
    while True:
        if offset in visited or offset >= len(packet) or len(visited) > 127:
            raise ValueError("Invalid DNS name")
        visited.add(offset)
        length = packet[offset]
        if length == 0:
            return b".".join(labels).decode("ascii").lower(), end or offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            end = end or offset + 2
            offset = ((length & 0x3F) << 8) | packet[offset + 1]
            continue
        if length > 63 or offset + 1 + length > len(packet):
            raise ValueError("Invalid DNS label")
        labels.append(packet[offset + 1:offset + 1 + length])
        offset += length + 1


def question(packet):
    _, flags, count, *_ = HEADER.unpack_from(packet)
    if count != 1 or flags & 0x7800:
        raise ValueError("Expected one standard DNS question")
    name, end = read_name(packet, HEADER.size)
    if end + 4 > len(packet):
        raise ValueError("Truncated DNS question")
    return name, end + 4


def error_reply(query, end, code):
    id_, flags, *_ = HEADER.unpack_from(query)
    return HEADER.pack(id_, 0x8080 | (flags & 0x0110) | code, 1, 0, 0, 0) + query[HEADER.size:end]


def rewrite_addresses(reply, end, translations):
    if not translations:
        return reply
    _, flags, _, answers, authority, additional = HEADER.unpack_from(reply)
    # Return a truncated UDP reply intact so the client can try TCP.
    if flags & 0x0200:
        return reply
    offset = end
    rewrites = []
    signature = bool(flags & 0x0020)
    for _ in range(answers + authority + additional):
        _, offset = read_name(reply, offset)
        kind, cls, _, rdlength = RECORD.unpack_from(reply, offset)
        offset += RECORD.size
        if offset + rdlength > len(reply):
            raise ValueError("Truncated DNS record")
        if kind in (24, 46, 250):
            signature = True
        if kind == 1 and cls == 1 and rdlength == 4:
            address = ipaddress.IPv4Address(reply[offset:offset + 4])
            for original, alias in translations:
                if address in original:
                    replacement = int(alias.network_address) + int(address) - int(original.network_address)
                    rewrites.append((offset, ipaddress.IPv4Address(replacement).packed))
                    break
        offset += rdlength
    if rewrites and signature:
        raise ValueError("Translating the DNS address would invalidate authentication")
    if not rewrites:
        return reply
    output = bytearray(reply)
    for offset, replacement in rewrites:
        output[offset:offset + 4] = replacement
    return bytes(output)


HOSTS_NAME = "windows-hosts.txt"   # sessions/, copied from the Windows hosts file by session.ps1
# Names the DNS chain (chain.py) got from this VPN alone, written by chain.py. session.ps1 gives
# them an NRPT rule to this relay, so Windows stops racing them against the public DNS servers
# listed after the chain (a public "no such name" is cached and breaks the name for minutes).
FOUND_NAME = "chain-names.txt"
FOUND_LIMIT = 64
HOST_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))+")


def read_found(path):
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError):
        return set()
    return {line.strip() for line in lines if HOST_NAME.fullmatch(line.strip())}
HOSTS_TTL = 60


class HostsFile:
    """The Windows hosts file, answered before any DNS server, as Windows itself does.

    Clients that query the relays directly (rather than through the Windows resolver) would
    otherwise skip it. Names in it get their addresses only: other record types get an empty
    answer, so no DNS server overrides the user's entry.
    """

    def __init__(self, path, recheck=2.0, clock=time.monotonic):
        self.path = Path(path)
        self.recheck = recheck
        self.clock = clock
        self.checked = None
        self.stamp = None
        self.names = {}
        self.lock = threading.Lock()

    def parse(self, text):
        names = {}
        for line in text.splitlines():
            fields = line.split("#", 1)[0].split()
            if len(fields) < 2:
                continue
            try:
                address = ipaddress.ip_address(fields[0].split("%", 1)[0])
            except ValueError:
                continue
            for name in fields[1:]:
                name = name.rstrip(".").lower()
                if name and len(name) <= 253:
                    entry = names.setdefault(name, [])
                    if address not in entry:
                        entry.append(address)
        return names

    def current(self):
        with self.lock:
            now = self.clock()
            if self.checked is not None and now - self.checked < self.recheck:
                return self.names
            self.checked = now
            try:
                stamp = self.path.stat()
                stamp = (stamp.st_mtime_ns, stamp.st_size)
            except OSError:
                self.stamp, self.names = None, {}
                return self.names
            if stamp != self.stamp:
                try:
                    self.names = self.parse(self.path.read_text(encoding="utf-8", errors="replace"))
                    self.stamp = stamp
                except OSError:
                    pass
            return self.names

    def answer(self, query, name, end):
        """A reply from the hosts file, or None when the name is not in it."""
        addresses = self.current().get(name)
        if not addresses:
            return None
        kind, cls = struct.unpack_from("!HH", query, end - 4)
        wanted = {1: 4, 28: 6}.get(kind) if cls == 1 else None
        records = [address for address in addresses if address.version == wanted]
        id_, flags, *_ = HEADER.unpack_from(query)
        reply = bytearray(HEADER.pack(id_, 0x8480 | (flags & 0x0100), 1, len(records), 0, 0))
        reply += query[HEADER.size:end]
        for address in records:
            reply += b"\xc0\x0c" + RECORD.pack(kind, 1, HOSTS_TTL, len(address.packed)) + address.packed
        return bytes(reply)


def read_exact(connection, length):
    chunks = bytearray()
    while len(chunks) < length:
        chunk = connection.recv(length - len(chunks))
        if not chunk:
            raise EOFError
        chunks.extend(chunk)
    return bytes(chunks)


def send_upstream(server, query, tcp):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as connection:
        connection.settimeout(2.0)
        connection.connect((server, 53))
        if tcp:
            connection.sendall(LENGTH.pack(len(query)) + query)
            size, = LENGTH.unpack(read_exact(connection, LENGTH.size))
            return read_exact(connection, size)
        connection.sendall(query)
        return connection.recv(65535)


def ipv4_answers(reply, offset):
    """IPv4 addresses in the answer section, as the upstream server sent them."""
    _, _, _, answers, _, _ = HEADER.unpack_from(reply)
    found = []
    for _ in range(answers):
        _, offset = read_name(reply, offset)
        kind, cls, _, rdlength = RECORD.unpack_from(reply, offset)
        offset += RECORD.size
        if kind == 1 and cls == 1 and rdlength == 4:
            found.append(ipaddress.IPv4Address(reply[offset:offset + 4]))
        offset += rdlength
    return found


def learnable(address):
    """Internal destinations worth a split route: private and carrier-grade NAT space."""
    return (address.is_private or address in CGNAT) and not (
        address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified)


CGNAT = ipaddress.IPv4Network("100.64.0.0/10")


def tunnel_routes(address, device="vr-tunnel"):
    """True when this namespace sends the address through the VPN (not back to WSL)."""
    try:
        output = subprocess.run(["ip", "-4", "route", "get", str(address)], capture_output=True,
                                text=True, timeout=2, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return f" dev {device} " in f" {output} "


def translations_of(request):
    return sorted([
        (ipaddress.IPv4Network(row["original"]), ipaddress.IPv4Network(row["alias"]))
        for row in request["mappings"] if row["alias"]
    ], key=lambda pair: pair[0].prefixlen, reverse=True)


class Resolver:
    def __init__(self, request, folder=Path("."), routed=tunnel_routes, hosts=None):
        self.hosts = hosts or HostsFile(folder.resolve().parent / HOSTS_NAME)
        self.suffixes = request["dns"]["suffixes"]
        self.servers = request["dns"]["servers"]
        self.translations = translations_of(request)
        self.request_file = folder / "request.json"
        self.request_stamp = self.stamp()
        self.mode_file = folder / "tunnel-mode.txt"
        self.learned_file = folder / "learned-dns.json"
        self.learned = {}
        self.found_file = folder / FOUND_NAME
        self.found_stamp = None
        self.found = set()
        self.routed = routed
        self.route_cache = {}
        self.lock = threading.Lock()

    def stamp(self):
        try:
            return self.request_file.stat().st_mtime_ns
        except OSError:
            return None

    def reload(self):
        """The app re-plans translations while connected; pick up the new request.json."""
        stamp = self.stamp()
        if stamp == self.request_stamp:
            return
        self.request_stamp = stamp
        try:
            self.translations = translations_of(json.loads(self.request_file.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def mode(self):
        """split, full or learn, as chosen in the desktop app for the running session."""
        try:
            return self.mode_file.read_text(encoding="ascii").strip()
        except OSError:
            return "split"

    def tunnel_owns(self, address):
        if address not in self.route_cache:
            if len(self.route_cache) >= 4096:
                self.route_cache.clear()
            self.route_cache[address] = self.routed(address)
        return self.route_cache[address]

    def learn(self, name, reply, end):
        try:
            addresses = sorted({str(address) for address in ipv4_answers(reply, end)
                                if learnable(address) and self.tunnel_owns(address)})
        except (ValueError, struct.error):
            return
        if not addresses:
            return
        with self.lock:
            if self.learned.get(name) == addresses or (name not in self.learned and len(self.learned) >= 4096):
                return
            self.learned[name] = addresses
            temporary = self.learned_file.with_suffix(".tmp")
            temporary.write_text(json.dumps(self.learned), encoding="utf-8")
            temporary.replace(self.learned_file)

    def found_names(self):
        try:
            stamp = self.found_file.stat().st_mtime_ns
        except OSError:
            stamp = None
        if stamp != self.found_stamp:
            self.found_stamp = stamp
            self.found = read_found(self.found_file) if stamp else set()
        return self.found

    def query(self, query, tcp=False, any_name=False):
        try:
            name, end = question(query)
            if query[2] & 0x80:
                return None
        except (ValueError, struct.error):
            return None
        # The Windows hosts file comes before every DNS server and mode.
        local = self.hosts.answer(query, name, end)
        if local:
            return local
        mode = self.mode()
        self.reload()
        owned = any(name == suffix or name.endswith("." + suffix) for suffix in self.suffixes) or name in self.found_names()
        # In full tunnel mode Windows sends every name here, through a catch-all NRPT rule. The
        # DNS chain (chain.py) asks on CHAIN_PORT, only for names the system DNS could not answer.
        if not owned and mode not in ("full", "learn") and not any_name:
            return error_reply(query, end, 5)
        for server in self.servers:
            try:
                reply = send_upstream(server, query, tcp)
                reply_name, reply_end = question(reply)
                if (reply[:2] != query[:2] or not reply[2] & 0x80
                        or reply_name != name or reply[reply_end - 4:reply_end] != query[end - 4:end]):
                    continue
                if reply[3] & 15 == 2:
                    continue
                # Internal answers teach routes in every mode: in split mode they are names under
                # this VPN's suffixes, or names the DNS chain found on this VPN (chain-names.txt).
                if (mode == "learn" or owned) and reply[3] & 15 == 0:
                    self.learn(name, reply, reply_end)
                return rewrite_addresses(reply, reply_end, self.translations)
            except (OSError, EOFError, ValueError, struct.error):
                continue
        return error_reply(query, end, 2)


CHAIN_PORT = 5300


class LimitedThreads(socketserver.ThreadingMixIn):
    daemon_threads = True
    chain = False

    def process_request(self, request, client_address):
        if self.workers.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.workers.release()


class UDPServer(LimitedThreads, socketserver.UDPServer):
    max_packet_size = 65535


class TCPServer(LimitedThreads, socketserver.TCPServer):
    allow_reuse_address = True


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, listener = self.request
        reply = self.server.resolver.query(query, any_name=self.server.chain)
        if reply:
            listener.sendto(reply, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            while True:
                size, = LENGTH.unpack(read_exact(self.request, LENGTH.size))
                reply = self.server.resolver.query(read_exact(self.request, size), tcp=True, any_name=self.server.chain)
                if reply is None:
                    return
                self.request.sendall(LENGTH.pack(len(reply)) + reply)
        except (OSError, EOFError):
            return


def serve(request):
    address = str(ipaddress.IPv4Interface(request["dns"]["address"]).ip)
    resolver = Resolver(request)
    workers = threading.BoundedSemaphore(32)
    with UDPServer((address, 53), UDPHandler) as udp, TCPServer((address, 53), TCPHandler) as tcp, \
            UDPServer((address, CHAIN_PORT), UDPHandler) as chain_udp, TCPServer((address, CHAIN_PORT), TCPHandler) as chain_tcp:
        for server in (udp, tcp, chain_udp, chain_tcp):
            server.resolver = resolver
            server.workers = workers
        chain_udp.chain = chain_tcp.chain = True
        for server in (udp, chain_udp, chain_tcp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        Path("dns-ready").touch()
        tcp.serve_forever()


if __name__ == "__main__":
    serve(json.loads(Path("request.json").read_text(encoding="utf-8")))
