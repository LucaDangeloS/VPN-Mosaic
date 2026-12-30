"""OpenVPN inside a single VPNMosaic namespace. No user-supplied scripts or log output.

Usage: openvpn.py <resolver file> "<ip> <port> <udp|tcp>"...

The client is driven over its management interface, on a socket only root can reach. That is how
it asks for the key passphrase, the account and one-time codes, and how it reports a sign-in page.
The servers are tried in order. The native engine (native/engine/openvpn.rs) follows the same rules.
"""
import base64
import ipaddress
import json
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

STOPPED = "OpenVPN stopped. Check the profile and client version."


class Next(Exception):
    """This server did not work out; the next one may."""


def ask(label):
    # The desktop app shows a line ending in ":" without a newline as a prompt.
    print(label + ": ", end="", flush=True)
    value = sys.stdin.readline().rstrip("\r\n")
    print(flush=True)
    if not value or len(value.encode()) > 127 or any(ord(c) < 32 for c in value):
        raise SystemExit("Invalid OpenVPN credentials.")
    return value


def ask_code(text):
    # Always starts the same, so the app never takes a server's wording for a password prompt.
    text = "".join(c if 32 < ord(c) < 127 else " " for c in text[:160]).strip().rstrip(": ")
    return ask(f"One-time code ({text})" if text else "One-time code")


def encode(value):
    return base64.b64encode(value.encode()).decode()


def quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def sign_in_url(url):
    return len(url) <= 2048 and re.fullmatch(r"https://[A-Za-z0-9][!#-;=?-\[\]_a-z~]*", url) is not None


def pushed_dns(line, servers, suffixes):
    if "PUSH_REPLY," not in line:
        return
    for option in line.split("PUSH_REPLY,", 1)[1].rstrip("'\r\n").split(","):
        parts = option.split()
        if len(parts) != 3 or parts[0] != "dhcp-option":
            continue
        _, kind, value = parts
        if kind == "DNS":
            try:
                addr = ipaddress.IPv4Address(value)
            except ValueError:
                continue
            if not (addr.is_loopback or addr.is_multicast or addr.is_unspecified) and str(addr) not in servers and len(servers) < 4:
                servers.append(str(addr))
        elif kind in ("DOMAIN", "DOMAIN-SEARCH") and re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", value):
            if value not in suffixes and len(suffixes) < 12:
                suffixes.append(value)


class Session:
    """One attempt with one server. Passwords outlive it (the next server gets them); codes do not."""

    def __init__(self, remote, resolver, secrets):
        self.address, self.port, self.transport = remote
        self.resolver = resolver
        self.secrets = secrets
        self.servers, self.suffixes = [], []
        self.challenge = None  # (state, user) of a CRV1 challenge the client is reconnecting for
        self.code = ""
        self.connected = False
        self.control = None

    def send(self, line):
        try:
            self.control.sendall(line.encode() + b"\n")
        except OSError:
            pass  # The client is gone: its closed output ends the attempt.

    def secret(self, name, label):
        if not self.secrets.get(name):
            self.secrets[name] = ask(label)
        return self.secrets[name]

    def account(self, details):
        if self.connected:
            raise SystemExit("The VPN asked to sign in again.")
        if self.challenge:
            state, username = self.challenge
            password = f"CRV1::{state}::{self.code}"
            self.challenge = None
        else:
            username = self.secret("username", "VPN username")
            password = self.secret("password", "VPN password")
            static = re.search(r" SC:(\d+),(.*)$", details)
            if static:
                code = ask_code(static[2])
                # Bit 1 (OpenVPN 2.7): the code goes right after the password.
                password = password + code if int(static[1]) & 2 else f"SCRV1:{encode(password)}:{encode(code)}"
        self.send(f'username "Auth" {quote(username)}')
        self.send(f'password "Auth" {quote(password)}')

    def failed(self, details):
        if details.startswith("'Private Key'"):
            raise SystemExit("The OpenVPN key passphrase is not correct.")
        # CRV1:<flags>:<state>:<user, base64>:<text>. The client reconnects and asks again.
        found = re.search(r"\['CRV1:([^:]*):([^:]+):([^:]*):(.*)'\]", details)
        if not found:
            raise SystemExit("OpenVPN authentication failed.")
        try:
            username = base64.b64decode(found[3], validate=True).decode()
        except ValueError:
            raise SystemExit("OpenVPN authentication failed.") from None
        if any(ord(c) < 32 for c in username + found[2]):
            raise SystemExit("OpenVPN authentication failed.")
        self.code = ask_code(found[4]) if "R" in found[1].split(",") else ""
        self.challenge = found[2], username

    def on_control(self, line):
        if line.startswith(">HOLD:"):
            self.send("state on")
            self.send("hold release")
        elif line.startswith(">PASSWORD:Need 'Private Key'"):
            self.send(f'password "Private Key" {quote(self.secret("passphrase", "OpenVPN key passphrase"))}')
        elif line.startswith(">PASSWORD:Need 'Auth'"):
            self.account(line)
        elif line.startswith(">PASSWORD:Verification Failed: "):
            self.failed(line.split(": ", 1)[1])
        elif line.startswith(">INFOMSG:CR_TEXT:"):
            self.send("cr-response " + encode(ask_code(line.split(":", 3)[-1])))
        elif line.startswith((">INFOMSG:OPEN_URL:", ">INFOMSG:WEB_AUTH:")):
            url = line.split(":", 2 if "OPEN_URL" in line else 3)[-1]
            if not sign_in_url(url):
                raise SystemExit("The VPN server sent an invalid sign-in page.")
            print("Complete VPN sign-in in the Windows browser.", flush=True)
            Path("browser-url.tmp").write_text(url, encoding="ascii")
            Path("browser-url.tmp").replace("browser-url")
        elif line.startswith(">STATE:") and line.split(",")[1:2] == ["RECONNECTING"] and not self.challenge:
            # Every attempt starts with fresh credentials, so a lost tunnel ends the session.
            raise SystemExit("The VPN connection was lost.") if self.connected else Next

    def on_log(self, line):
        # The client may log auth tokens, certificate details and server-controlled text. Only
        # validated DNS values and fixed messages leave this process.
        if line.startswith("PUSH: Received control message: "):
            pushed_dns(line, self.servers, self.suffixes)
        elif "VERIFY ERROR:" in line or "VERIFY X509NAME ERROR" in line:
            raise SystemExit("OpenVPN certificate verification failed.")
        elif line.strip() == "Initialization Sequence Completed" and not self.connected:
            self.connected = True
            data = "".join(f"nameserver {ip}\n" for ip in self.servers)
            if self.suffixes:
                data += "search " + " ".join(self.suffixes) + "\n"
            Path(self.resolver).write_text(data + f"# OpenVPN ready {self.address}\n", encoding="ascii")
            print("OpenVPN connected.", flush=True)

    def run(self, config):
        protocol = "tcp4-client" if self.transport == "tcp" else "udp4"
        with tempfile.TemporaryDirectory(prefix="vpnmosaic-") as folder, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            path = folder + "/control"
            listener.bind(path)
            listener.listen(1)
            command = ["openvpn", "--config", "stdin", "--remote", self.address, self.port, protocol,
                       "--dev", "vr-tunnel", "--dev-type", "tun", "--disable-dco", "--script-security", "1",
                       "--management", path, "unix", "--management-client", "--management-hold",
                       "--management-query-passwords", "--auth-retry", "interact",
                       "--connect-timeout", "15", "--connect-retry", "1", "1",
                       "--verb", "4", "--suppress-timestamps",
                       "--pull-filter", "ignore", "ifconfig-ipv6", "--pull-filter", "ignore", "route-ipv6"]
            child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                child.stdin.write(config.encode())
                child.stdin.close()
                self.follow(child, listener)
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                if self.control:
                    self.control.close()
                child.stdout.close()

    def follow(self, child, listener):
        with selectors.DefaultSelector() as events:
            events.register(listener, selectors.EVENT_READ)
            events.register(child.stdout, selectors.EVENT_READ, self.on_log)
            tails = {}
            while True:
                for key, _ in events.select():
                    if key.fileobj is listener:
                        self.control, _ = listener.accept()
                        events.unregister(listener)
                        events.register(self.control, selectors.EVENT_READ, self.on_control)
                        continue
                    data = key.fileobj.recv(65536) if key.fileobj is self.control else key.fileobj.read1(65536)
                    if not data:
                        events.unregister(key.fileobj)
                        if key.fileobj is child.stdout:
                            if self.connected:
                                raise SystemExit(STOPPED)
                            raise Next
                        continue
                    *lines, tails[key.fd] = (tails.get(key.fd, b"") + data).split(b"\n")
                    for line in lines:
                        key.data(line.decode("utf-8", "replace").rstrip("\r"))


def stop(*_):
    raise SystemExit(143)


def main():
    resolver, *remotes = sys.argv[1:]
    remotes = [remote.split() for remote in remotes]
    for address, port, transport in remotes:
        if str(ipaddress.IPv4Address(address)) != address or not 0 < int(port) < 65536 or transport not in ("udp", "tcp"):
            raise ValueError
    with open("request.json", encoding="utf-8") as file:
        connection = json.load(file)["connection"]
    # Only the controller sends the reconstructed config via its private stdin.
    config = json.loads(sys.stdin.readline(160000))["config"]
    secrets = {"username": connection.get("username")}
    signal.signal(signal.SIGTERM, stop)
    for index, remote in enumerate(remotes):
        try:
            Session(remote, resolver, secrets).run(config)
        except Next:
            if index + 1 < len(remotes):
                print(f"Server {index + 1} of {len(remotes)} did not answer. Trying the next one.", flush=True)
    raise SystemExit("No OpenVPN server accepted the connection. Check the network and the profile.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError):
        raise SystemExit("Could not start OpenVPN. Check the profile and client version.") from None
