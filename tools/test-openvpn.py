"""Real OpenVPN client/server inside disposable WSL namespaces, using in-memory test credentials.

Without arguments, runs every scenario at the same time, each in its own namespaces. Run as root.
"""
import base64
import datetime
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "src-tauri" / "helpers"


def identity(name, issuer=None, purpose=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, not issuer, not issuer, False, False), True))
    if purpose:
        cert = cert.add_extension(x509.ExtendedKeyUsage([purpose]), False)
    return cert.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def credentials(ca, peer, passphrase=None):
    pem = serialization.Encoding.PEM
    cert = peer[0].public_bytes(pem).decode()
    key = peer[1].private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()).decode()
    return f"<ca>\n{ca[0].public_bytes(pem).decode()}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n"


def run(*cmd):
    sp.run(cmd, check=True)


# Quotes and backslashes must survive the management interface.
PASSPHRASE = 'key "\\ pass'
# name: transport, what the user is asked and answers in order, whether it ends connected
SCENARIOS = {
    "certificate": ("udp", [], True),
    # The first two servers are dead (nothing listens; no such host): the third one answers.
    "failover": ("udp", [], True),
    "encrypted-key": ("udp", [("OpenVPN key passphrase", PASSPHRASE)], True),
    "wrong-passphrase": ("udp", [("OpenVPN key passphrase", "nope")], False),
    "wrong-name": ("tcp", [("VPN username", "ana"), ("VPN password", "pass word")], False),
    "password": ("tcp", [("VPN username", "ana"), ("VPN password", "pass word")], True),
    "wrong-password": ("tcp", [("VPN username", "ana"), ("VPN password", "bad")], False),
    "static-challenge": ("tcp", [("VPN username", "ana"), ("VPN password", "pass word"), ("One-time code (Token please)", "123456")], True),
    # The server refuses the password with a CRV1 challenge; the client reconnects with the code.
    "dynamic-challenge": ("udp", [("VPN username", "ana"), ("VPN password", "pass word"), ("One-time code (VPN password)", "654321")], True),
    # The server keeps the sign-in pending and asks over the control channel.
    "pending-code": ("udp", [("VPN username", "ana"), ("VPN password", "pass word"), ("One-time code (Enter it)", "777")], True),
    "browser": ("udp", [("VPN username", "ana"), ("VPN password", "pass word")], True),
}
LOGIN_PAGE = "https://idp.example/auth?state=a%20b&x=1"


def authority(scenario, work, control):
    """The server's side of a sign-in, over its management interface."""
    encode = lambda text: base64.b64encode(text.encode()).decode()
    link = socket.socket(socket.AF_UNIX)
    link.connect(control)
    say = lambda line: link.sendall(line.encode() + b"\n")
    kind, ids, env = "", "", {}
    for line in link.makefile(encoding="utf-8", errors="replace"):
        line = line.rstrip("\r\n")
        if line.startswith(">CLIENT:ENV,") and line != ">CLIENT:ENV,END":
            name, _, value = line[12:].partition("=")
            env[name] = value
        elif line.startswith(">CLIENT:") and not line.startswith(">CLIENT:ENV"):
            kind, *fields = line[8:].split(",")
            ids, env, response = " ".join(fields[:2]), {}, fields[2:]
        elif line == ">CLIENT:ENV,END" and kind in ("CONNECT", "REAUTH", "CR_RESPONSE"):
            good = env.get("username") == "ana"
            password = env.get("password")
            if kind == "CR_RESPONSE":
                good = response == [encode("777")]
            elif scenario == "static-challenge":
                good = good and password == f"SCRV1:{encode('pass word')}:{encode('123456')}"
            elif scenario == "dynamic-challenge" and password == "pass word":
                say(f'client-deny {ids} "challenge" "CRV1:R,E:st4te:{encode("ana")}:VPN password:"')
                continue
            elif scenario == "dynamic-challenge":
                good = good and password == "CRV1::st4te::654321"
            else:
                good = good and password == "pass word"
            if good and kind == "CONNECT" and scenario in ("pending-code", "browser"):
                assert "crtext" in env.get("IV_SSO", ""), env
                page = "CR_TEXT:R,E:Enter it" if scenario == "pending-code" else f"WEB_AUTH::{LOGIN_PAGE}"
                say(f'client-pending-auth {ids} "{page}" 30')
                if scenario == "pending-code":
                    continue
                while not (work / "browser-url").exists():
                    time.sleep(.05)
                assert (work / "browser-url").read_text() == LOGIN_PAGE
            say(f"client-auth-nt {ids}" if good else f'client-deny {ids} "refused"')


def converse(tunnel, dialogue, transcript):
    """Plays the desktop app: answers each question, which is a line ending in ": " so far."""
    tail = ""
    while chunk := os.read(tunnel.stdout.fileno(), 4096).decode(errors="replace"):
        transcript.append(chunk)
        tail = (tail + chunk).rsplit("\n", 1)[-1]
        if tail.endswith(": "):
            question, answer = dialogue.pop(0) if dialogue else ("nothing", "")
            if tail[:-2] != question:
                transcript.append(f"[expected {question}]")
                tunnel.kill()
                return
            tunnel.stdin.write(answer.encode() + b"\n")
            tunnel.stdin.flush()
            tail = ""


def exercise(work, scenario):
    transport, dialogue, succeeds = SCENARIOS[scenario]
    dialogue = list(dialogue)
    tcp = transport == "tcp"
    ca = identity("test-ca")
    server = credentials(ca, identity("server.example", ca, ExtendedKeyUsageOID.SERVER_AUTH))
    passphrase = PASSPHRASE.encode() if scenario in ("encrypted-key", "wrong-passphrase") else None
    client = credentials(ca, identity("test-client", ca, ExtendedKeyUsageOID.CLIENT_AUTH), passphrase)
    account = any(question == "VPN password" for question, _ in dialogue)
    for name in ["openvpn.py", "dns.py", "chain.py", "learn.py"]:
        shutil.copy(HELPERS / name, work)
    run("ip", "netns", "add", "ovpn-peer")
    run("ip", "link", "add", "test-out", "type", "veth", "peer", "name", "test-in", "netns", "ovpn-peer")
    run("ip", "addr", "add", "172.20.100.2/24", "dev", "test-out")
    run("ip", "link", "set", "test-out", "up")
    run("ip", "-n", "ovpn-peer", "addr", "add", "172.20.100.1/24", "dev", "test-in")
    run("ip", "-n", "ovpn-peer", "link", "set", "test-in", "up")
    run("ip", "-n", "ovpn-peer", "link", "set", "lo", "up")
    run("ip", "-n", "ovpn-peer", "addr", "add", "10.77.0.1/32", "dev", "lo")
    run("ip", "route", "add", "default", "via", "172.20.100.1")
    control = str(work / "server-control")
    options = f"management {control} unix\nmanagement-client-auth\n" if account else ""
    proc = sp.Popen(["ip", "netns", "exec", "ovpn-peer", "openvpn", "--config", "stdin"],
                    stdin=sp.PIPE, stdout=sp.DEVNULL, text=True)
    try:
        protocol = "tcp4-server" if tcp else "udp4"
        proc.stdin.write(server + options + f'dev tun\nproto {protocol}\nserver 10.33.0.0 255.255.255.0\ntopology subnet\ndh none\n'
                         'push "route 10.77.0.0 255.255.255.0"\npush "dhcp-option DNS 10.77.0.1"\n'
                         'push "dhcp-option DOMAIN lab.example"\n')
        proc.stdin.close()
        time.sleep(1)
        assert proc.poll() is None, "test gateway failed"
        if account:
            threading.Thread(target=authority, args=(scenario, work, control), daemon=True).start()
        remotes = [{"host": "172.20.100.1", "port": 1194, "transport": transport}]
        if scenario == "failover":
            remotes = [{"host": "172.20.100.1", "port": 1190, "transport": "tcp"},
                       {"host": "missing.invalid", "port": 1194, "transport": "udp"}] + remotes
        request = {"profile": "vpn38", "pin": None, "connection": {"host": remotes[0]["host"], "port": remotes[0]["port"],
                   "authentication": "password", "autoDetect": True, "kind": "openvpn",
                   "ovpn": {"hash": "a" * 64, "transport": remotes[0]["transport"], "remotes": remotes}}}
        (work / "request.json").write_text(json.dumps(request))
        expected = "other.example" if scenario == "wrong-name" else "server.example"
        config = "client\nnobind\nremote-cert-tls server\nsetenv IV_SSO webauth,openurl,crtext\n" \
            f"verify-x509-name {expected} name\n" + client
        if account:
            config += "auth-user-pass\n"
        if scenario == "static-challenge":
            config += 'static-challenge "Token please" 1\n'
        transcript = []
        with sp.Popen(["bash", str(HELPERS / "session.sh"), "vpn38"], cwd=work, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT) as tunnel:
            try:
                tunnel.stdin.write(json.dumps({"config": config}).encode() + b"\n")
                tunnel.stdin.flush()
                talk = threading.Thread(target=converse, args=(tunnel, dialogue, transcript), daemon=True)
                talk.start()
                for _ in range(200):
                    if tunnel.poll() is not None or (work / "linux-ready.txt").exists():
                        break
                    if (work / "detected.json").exists() and not (work / "plan-ready").exists():
                        detected = json.loads((work / "detected.json").read_text())
                        assert "10.77.0.0/24" in detected["networks"], detected
                        assert detected["servers"] == ["10.77.0.1"] and detected["suffixes"] == ["lab.example"], detected
                        (work / "routes.tsv").write_text("10.77.0.0/24\t10.77.0.0/24\n")
                        (work / "plan-ready").touch()
                    time.sleep(.15)
                ready = (work / "linux-ready.txt").exists()
                assert ready == succeeds, f"ready: {ready}\n" + "".join(transcript)
                if ready:
                    assert (work / "gateway-ip.txt").read_text().strip() == "172.20.100.1"
                    run("ip", "netns", "exec", "vpnrelay-vpn38", "ping", "-q", "-c", "1", "-W", "3", "10.77.0.1")
            finally:
                (work / "linux-stop").touch()
                try:
                    tunnel.wait(timeout=15)
                except sp.TimeoutExpired:
                    tunnel.kill()
                    raise
        talk.join(5)
        output = "".join(transcript)
        reason = {"wrong-passphrase": "key passphrase is not correct", "wrong-password": "OpenVPN authentication failed",
                  "wrong-name": "certificate verification failed"}.get(scenario)
        assert not reason or reason in output, output
        assert succeeds == (tunnel.returncode == 0), output
        assert not dialogue, f"never asked: {dialogue}\n{output}"
        assert not any(secret in output for secret in ("pass word", "123456", "654321", "st4te")), output
        assert "vpnrelay-vpn38" not in sp.check_output(["ip", "netns", "list"], text=True)
        assert "172.20.100.1" not in sp.check_output(["iptables", "-t", "nat", "-S"], text=True)
        assert not list(Path("/tmp").glob("vpnmosaic-*")), "control socket left behind"
        print(f"PASS: OpenVPN {scenario} ({transport})")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    if len(sys.argv) < 2:
        jobs = {name: sp.Popen(["unshare", "--mount", "--net", "--propagation", "private", sys.executable, "-B", __file__, name],
                               stdout=sp.PIPE, stderr=sp.STDOUT, text=True) for name in SCENARIOS}
        failed = 0
        for name, job in jobs.items():
            output = job.communicate()[0]
            failed += job.returncode != 0
            print(output.splitlines()[-1] if job.returncode == 0 else f"FAIL: OpenVPN {name}\n{output}", flush=True)
        raise SystemExit(failed)
    if os.geteuid() or any(os.readlink("/proc/self/ns/" + n) == os.readlink("/proc/1/ns/" + n) for n in ("net", "mnt")):
        raise SystemExit("Use unshare --mount --net --propagation private.")
    for place in ("/run", "/tmp"):
        run("mount", "-t", "tmpfs", "tmpfs", place)
    run("mount", "-t", "sysfs", "sysfs", "/sys")
    with tempfile.TemporaryDirectory(dir="/run") as work:
        exercise(Path(work), sys.argv[1])


if __name__ == "__main__":
    main()
