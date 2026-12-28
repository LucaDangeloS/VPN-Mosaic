"""Real OpenVPN client/server inside disposable WSL namespaces, using in-memory test credentials."""
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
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


def credentials(ca, peer):
    pem = serialization.Encoding.PEM
    cert = peer[0].public_bytes(pem).decode()
    key = peer[1].private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return f"<ca>\n{ca[0].public_bytes(pem).decode()}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n"


def run(*cmd):
    sp.run(cmd, check=True)


def exercise(work, tcp):
    ca = identity("test-ca")
    server = credentials(ca, identity("server.example", ca, ExtendedKeyUsageOID.SERVER_AUTH))
    client = credentials(ca, identity("test-client", ca, ExtendedKeyUsageOID.CLIENT_AUTH))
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
    proc = sp.Popen(["ip", "netns", "exec", "ovpn-peer", "openvpn", "--config", "stdin"],
                    stdin=sp.PIPE, stdout=sp.DEVNULL, text=True)
    try:
        transport = "tcp4-server" if tcp else "udp4"
        proc.stdin.write(server + f'dev tun\nproto {transport}\nserver 10.33.0.0 255.255.255.0\ntopology subnet\ndh none\n'
                         'push "route 10.77.0.0 255.255.255.0"\npush "dhcp-option DNS 10.77.0.1"\n'
                         'push "dhcp-option DOMAIN lab.example"\n')
        proc.stdin.close()
        time.sleep(1)
        assert proc.poll() is None, "test gateway failed"
        request = {"profile": "vpn38", "pin": None, "connection": {"host": "172.20.100.1", "port": 1194,
                   "authentication": "password", "autoDetect": True, "kind": "openvpn",
                   "ovpn": {"hash": "a" * 64, "transport": "tcp" if tcp else "udp"}}}
        (work / "request.json").write_text(json.dumps(request))
        protocol = "tcp4-client" if tcp else "udp4"
        config = f"client\nnobind\nremote-cert-tls server\nverify-x509-name server.example name\nproto {protocol}\n" + client
        with sp.Popen(["bash", str(HELPERS / "session.sh"), "vpn38"], cwd=work, stdin=sp.PIPE, text=True) as tunnel:
            try:
                tunnel.stdin.write(json.dumps({"config": config, "password": tcp}) + "\n")
                if tcp:
                    tunnel.stdin.write("test-user\nfixture-only\n")
                tunnel.stdin.flush()
                for _ in range(160):
                    assert tunnel.poll() is None, "OpenVPN session exited early"
                    if (work / "detected.json").exists():
                        detected = json.loads((work / "detected.json").read_text())
                        assert "10.77.0.0/24" in detected["networks"], detected
                        assert detected["servers"] == ["10.77.0.1"] and detected["suffixes"] == ["lab.example"], detected
                        (work / "routes.tsv").write_text("10.77.0.0/24\t10.77.0.0/24\n")
                        (work / "plan-ready").touch()
                    if (work / "linux-ready.txt").exists():
                        break
                    time.sleep(.15)
                assert (work / "linux-ready.txt").exists(), "OpenVPN did not become ready"
                run("ip", "netns", "exec", "vpnrelay-vpn38", "ping", "-c", "1", "-W", "3", "10.77.0.1")
            finally:
                (work / "linux-stop").touch()
                try:
                    tunnel.wait(timeout=10)
                except sp.TimeoutExpired:
                    tunnel.kill()
                    raise
        assert tunnel.returncode == 0
        assert "vpnrelay-vpn38" not in sp.check_output(["ip", "netns", "list"], text=True)
        print(f"PASS: OpenVPN {protocol} handshake, pushed routes and DNS, data and cleanup")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    if os.geteuid() or any(os.readlink("/proc/self/ns/" + n) == os.readlink("/proc/1/ns/" + n) for n in ("net", "mnt")):
        raise SystemExit("Use unshare --mount --net --propagation private.")
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    run("mount", "-t", "sysfs", "sysfs", "/sys")
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(work), "--tcp" in os.sys.argv)
