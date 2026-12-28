"""OpenVPN inside a single VPNMosaic namespace. No user-supplied scripts or log output."""
import ipaddress
import json
import re
import signal
import subprocess
import sys
from pathlib import Path


def answer(label):
    print(label + ": ", end="", flush=True)
    value = sys.stdin.readline().rstrip("\r\n")
    print(flush=True)
    if not value or len(value.encode()) > 127 or "<" in value or any(ord(c) < 32 for c in value):
        raise SystemExit("Invalid OpenVPN credentials.")
    return value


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


def main():
    gateway, port, resolver = sys.argv[1:]
    gateway = str(ipaddress.IPv4Address(gateway))
    with open("request.json", encoding="utf-8") as file:
        connection = json.load(file)["connection"]
    # Only the controller sends the reconstructed config via its private stdin.
    payload = json.loads(sys.stdin.readline(160000))
    config = payload["config"]
    if payload["password"]:
        username = connection.get("username") or answer("VPN username")
        if "<" in username or any(ord(c) < 32 for c in username) or len(username.encode()) > 127:
            raise SystemExit("Invalid OpenVPN credentials.")
        password = answer("VPN password")
        config += f"<auth-user-pass>\n{username}\n{password}\n</auth-user-pass>\n"
    command = ["openvpn", "--config", "stdin", "--remote", gateway, port,
               "--dev", "vr-tunnel", "--dev-type", "tun", "--disable-dco",
               "--script-security", "1", "--connect-retry-max", "1", "--auth-retry", "none",
               "--remap-usr1", "SIGTERM", "--verb", "4", "--suppress-timestamps",
               "--pull-filter", "ignore", "ifconfig-ipv6", "--pull-filter", "ignore", "route-ipv6"]
    servers, suffixes = [], []
    error = "OpenVPN stopped. Check the profile and client version."
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") as child:
        signal.signal(signal.SIGTERM, lambda *_: child.terminate())
        try:
            child.stdin.write(config)
            child.stdin.close()
            del config, payload
            # The client may log auth tokens, certificate details and server-controlled
            # text. Only publish validated DNS values and fixed messages to the app.
            for line in child.stdout:
                if line.startswith("PUSH: Received control message: "):
                    pushed_dns(line, servers, suffixes)
                if line.startswith("AUTH: Received control message: AUTH_FAILED"):
                    error = "OpenVPN authentication failed."
                elif "VERIFY ERROR:" in line or "VERIFY X509NAME ERROR" in line:
                    error = "OpenVPN certificate verification failed."
                elif line.strip() == "Initialization Sequence Completed":
                    data = "".join(f"nameserver {ip}\n" for ip in servers)
                    if suffixes:
                        data += "search " + " ".join(suffixes) + "\n"
                    Path(resolver).write_text(data + "# OpenVPN ready\n", encoding="ascii")
                    print("OpenVPN connected.", flush=True)
        finally:
            if child.poll() is None:
                child.terminate()
        child.wait()
    if not Path("linux-stop").exists():
        raise SystemExit(error)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError):
        raise SystemExit("Could not start OpenVPN. Check the profile and client version.") from None
