#!/bin/bash
set -euo pipefail

# The launcher puts both mounts and network operations in disposable namespaces.
if [[ $EUID -ne 0 ||
    $(readlink /proc/self/ns/net) == "$(readlink /proc/1/ns/net)" ||
    $(readlink /proc/self/ns/mnt) == "$(readlink /proc/1/ns/mnt)" ]]; then
    echo "Run the managed WSL test through dev.ps1 -Test." >&2
    exit 1
fi

project=$PWD
openfortivpn_bin=$(command -v openfortivpn)
work=$(mktemp -d)
sessions=()
servers=()
cleanup() {
    touch "$work/primary/linux-stop" "$work/secondary/linux-stop" "$work/saml/linux-stop" \
        "$work/auto/linux-stop" "$work/noplan/linux-stop" "$work/crashed/linux-stop" "$work/survivor/linux-stop" 2>/dev/null || true
    for pid in "${servers[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${sessions[@]}"; do wait "$pid" 2>/dev/null || true; done
    rm -rf -- "$work"
}
trap cleanup EXIT
mount -t tmpfs -o mode=755 tmpfs /run
# The inherited sysfs lists the host's interfaces, not the test veths.
# Bind the counter check to the disposable network namespace.
mount -t sysfs sysfs /sys
mkdir "$work"/{primary,secondary,bin}
export PATH="$work/bin:$PATH"

cat > "$work/bin/getent" <<'STUB'
#!/bin/bash
printf '203.0.113.9 STREAM mocked-gateway\n'
STUB
cat > "$work/bin/openfortivpn" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ ${1:-} != --help ]] || { echo '  --saml-login[=<port>] --use-resolvconf=[01]'; exit 0; }
set_dns=false
for argument in "$@"; do [[ $argument != --set-dns=1 ]] || set_dns=true; done
for argument in "$@"; do
    if [[ $argument == --saml-login=* ]]; then
        # Accept one browser callback on the namespace loopback, like OpenFortiVPN.
        python3 - "${argument#*=}" "$MOCK_SAML_ID" <<'PY'
import http.server, sys, urllib.parse
class Callback(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        session = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["id"][0]
        with open(sys.argv[2], "w", encoding="ascii") as file:
            file.write(session)
        self.send_response(200)
        self.end_headers()
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Callback)
server.timeout = 20
server.handle_request()
PY
        [[ -s $MOCK_SAML_ID ]] || exit 1
    fi
done
ip link add vr-tunnel type veth peer name server-tun netns "$MOCK_REMOTE"
ip addr add "$MOCK_TRANSIT.1/30" dev vr-tunnel
ip link set vr-tunnel up
ip -n "$MOCK_REMOTE" addr add "$MOCK_TRANSIT.2/30" dev server-tun
ip -n "$MOCK_REMOTE" link set server-tun up
ip route add 192.168.56.0/24 via "$MOCK_TRANSIT.2" dev vr-tunnel
ip route add 192.168.110.2/32 via "$MOCK_TRANSIT.2" dev vr-tunnel
ip route replace default via "$MOCK_TRANSIT.2" dev vr-tunnel
if [[ $set_dns == true ]]; then
    # Like OpenFortiVPN: append the gateway's nameservers and search domains (private bind mount).
    printf 'nameserver 192.168.56.2\nnameserver 8.8.8.8\nsearch auto.test corp.auto.test\n' >> /etc/resolv.conf
fi
trap 'exit 0' TERM
while :; do sleep .2; done
STUB
chmod +x "$work/bin/"*

ip netns add test-uplink
ip link add eth-proof type veth peer name mock-gateway netns test-uplink
ip addr add 172.20.100.2/24 dev eth-proof
ip link set eth-proof up
ip -n test-uplink addr add 172.20.100.1/24 dev mock-gateway
ip -n test-uplink link set mock-gateway up
for destination in 192.168.56.0/24 10.250.0.0/24 192.168.110.2/32 10.250.10.1/32 10.250.10.2/32; do
    ip -n test-uplink route add "$destination" via 172.20.100.2 dev mock-gateway
done
ip route add default via 172.20.100.1
sysctl -qw net.ipv4.ip_forward=0

cat > "$work/upstream.py" <<'STUB'
import socket, struct
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("192.168.56.2", 53))
while True:
    query, client = server.recvfrom(1024)
    header = struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("192.168.56.2"))
    server.sendto(query[:2] + header + query[12:] + record, client)
STUB
for name in primary secondary; do
    ip netns add "remote-$name"
    ip -n "remote-$name" link set lo up
    ip -n "remote-$name" addr add 192.168.56.2/32 dev lo
    ip -n "remote-$name" addr add 192.168.110.2/32 dev lo
    printf '%s\n' "$name" > "$work/$name/index.html"
    ip netns exec "remote-$name" python3 -m http.server 8080 --bind 0.0.0.0 --directory "$work/$name" > "$work/$name/http.log" 2>&1 &
    servers+=("$!")
    ip netns exec "remote-$name" python3 "$work/upstream.py" > "$work/$name/dns.log" 2>&1 &
    servers+=("$!")
    cp "$project/src-tauri/helpers/dns.py" "$project/src-tauri/helpers/chain.py" "$work/$name/"
    printf 'test-user\n' > "$work/$name/input"
done
# The "system DNS" (the Wi-Fi's, on Windows): knows public.test, nothing internal.
cat > "$work/system.py" <<'STUB'
import socket, struct
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("172.20.100.1", 53))
while True:
    query, client = server.recvfrom(1024)
    if b"\x06public\x04test\x00" in query:
        record = struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("203.0.113.5"))
        server.sendto(query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:] + record, client)
    else:
        server.sendto(query[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + query[12:], client)
STUB
ip netns exec test-uplink python3 "$work/system.py" > "$work/system.log" 2>&1 &
servers+=("$!")
printf '172.20.100.1\n' > "$work/system-dns.txt"
printf '{"order":["vpn2","vpn1"]}' > "$work/dns-chain.json"

cat > "$work/primary/request.json" <<'PLAN'
{"connection":{"host":"one.example","port":443,"username":"test-user","keepAlive":true},"pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","dns":{"suffixes":["primary.test"],"servers":["192.168.56.2"],"address":"10.250.10.1/32"},"mappings":[{"original":"192.168.56.0/24","alias":null}]}
PLAN
cat > "$work/secondary/request.json" <<'PLAN'
{"connection":{"host":"two.example","port":8443,"username":"test-user"},"pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","dns":{"suffixes":["secondary.test"],"servers":["192.168.56.2"],"address":"10.250.10.2/32"},"mappings":[{"original":"192.168.56.0/24","alias":"10.250.0.0/24"}]}
PLAN
printf '192.168.56.0/24\t192.168.56.0/24\n' > "$work/primary/routes.tsv"
printf '192.168.56.0/24\t10.250.0.0/24\n192.168.110.2/32\t192.168.110.2/32\n' > "$work/secondary/routes.tsv"
(
    cd "$work/primary"
    VPNRELAY_KEEPALIVE_SECONDS=1 MOCK_REMOTE=remote-primary MOCK_TRANSIT=198.18.11 bash "$project/src-tauri/helpers/session.sh" vpn1 < input
) > "$work/primary/session.log" 2>&1 &
sessions+=("$!")
(
    cd "$work/secondary"
    MOCK_REMOTE=remote-secondary MOCK_TRANSIT=198.18.12 bash "$project/src-tauri/helpers/session.sh" vpn2 < input
) > "$work/secondary/session.log" 2>&1 &
sessions+=("$!")

for profile in primary secondary; do
    for tries in {1..200}; do
        [[ ! -e "$work/$profile/linux-ended" ]] || break
        [[ ! -e "$work/$profile/linux-ready.txt" ]] || break
        sleep .1
    done
    if [[ ! -f $work/$profile/linux-ready.txt ]]; then
        cat "$work/$profile/session.log" >&2
        exit 1
    fi
done

sleep 2.5
echoes() { ip netns exec "$1" nstat -az IcmpInEchos | awk '$1 == "IcmpInEchos" { print $2 }'; }
(( $(echoes remote-primary) >= 2 && $(echoes remote-secondary) == 0 )) ||
    { echo "FAIL: keep-alive pings: primary $(echoes remote-primary), secondary $(echoes remote-secondary)" >&2; exit 1; }
echo 'PASS: keep-alive pings an idle tunnel only when enabled'

# Turned off while connected (the app writes keep-alive.txt): the pings stop.
printf '0' > "$work/primary/keep-alive.txt"
sleep .5
before=$(echoes remote-primary)
sleep 2.5
(( $(echoes remote-primary) == before )) && grep -q 'Keep alive off.' "$work/primary/session.log" ||
    { echo "FAIL: keep-alive still pings after it was turned off live" >&2; exit 1; }
echo 'PASS: keep-alive follows a live change'

check_http() {
    local expected=$1 endpoint=$2 got
    got=""
    for try in {1..20}; do
        if got=$(ip netns exec test-uplink curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 "http://$endpoint:8080/" 2>/dev/null); then break; fi
        sleep .3
    done
    if [[ -z $got ]]; then
        ip -4 route
        for ns in vpnrelay-vpn1 vpnrelay-vpn2 vpnrelay-vpn37 remote-primary remote-secondary; do
            ip -n "$ns" -br addr
            ip -n "$ns" -4 route
        done
        cat "$work/"*/session.log "$work/"*/http.log
        exit 1
    fi
    [[ $got == "$expected" ]]
    echo "PASS: $endpoint -> $expected"
}
check_http primary 192.168.56.2
check_http secondary 10.250.0.2
check_http secondary 192.168.110.2
# The traffic graphs read traffic.txt: a timestamp, then bytes received and sent by the relay veth.
for tries in {1..50}; do
    if [[ -s $work/primary/traffic.txt ]] && read -r stamp down up < "$work/primary/traffic.txt" &&
        [[ ${stamp/,/.} =~ ^[0-9]+\.[0-9]+$ && $down =~ ^[0-9]+$ && $up =~ ^[0-9]+$ ]] && (( down > 0 && up > 0 )); then
        break
    fi
    if (( tries == 50 )); then
        echo "FAIL: traffic counters: $(cat "$work/primary/traffic.txt" 2>&1)" >&2
        exit 1
    fi
    sleep .1
done
echo 'PASS: traffic counters are sampled'
ip netns exec test-uplink python3 - <<'PY'
import socket, struct
for ip, suffix, expected in (("10.250.10.1", "primary", "192.168.56.2"), ("10.250.10.2", "secondary", "10.250.0.2")):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((ip, 53))
        def lookup(name):
            labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            sock.send(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01")
            return sock.recv(1024)
        response = lookup("console." + suffix + ".test")
        assert response[3] & 15 == 0 and socket.inet_ntoa(response[-4:]) == expected, response
        assert lookup("console.public.test")[3] & 15 == 5
        print(f"PASS: split DNS {suffix} -> {expected}, foreign suffix refused")
PY
[[ $(cat "$work/primary/chain-address.txt") == 172.20.100.2 && $(cat "$work/secondary/chain-address.txt") == 172.20.100.2 ]]
chain_lookup() {   # from the Windows side, as Windows asks it
    ip netns exec test-uplink python3 - "$1" <<'PY'
import socket, struct, sys
labels = b"".join(bytes([len(label)]) + label.encode() for label in sys.argv[1].split("."))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.connect(("172.20.100.2", 53))
    sock.send(struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01")
    response = sock.recv(1024)
print(socket.inet_ntoa(response[-4:]) if response[3] & 15 == 0 else f"rcode{response[3] & 15}")
PY
}
[[ $(chain_lookup www.public.test) == 203.0.113.5 ]] || { echo "FAIL: system DNS answer: $(chain_lookup www.public.test)" >&2; exit 1; }
[[ $(chain_lookup intranet.internal) == 10.250.0.2 ]] || { echo "FAIL: first VPN in order: $(chain_lookup intranet.internal)" >&2; exit 1; }
printf '{"order":["vpn1","vpn2"]}' > "$work/dns-chain.json"
[[ $(chain_lookup intranet.internal) == 192.168.56.2 ]] || { echo "FAIL: reordered VPNs: $(chain_lookup intranet.internal)" >&2; exit 1; }
printf '{"order":[]}' > "$work/dns-chain.json"
[[ $(chain_lookup intranet.internal) == rcode3 ]] || { echo "FAIL: disabled VPNs answered: $(chain_lookup intranet.internal)" >&2; exit 1; }
echo 'PASS: DNS chain asks the system DNS first, then the enabled VPNs in order'
touch "$work/primary/linux-stop"
wait "${sessions[0]}"
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
check_http secondary 10.250.0.2
touch "$work/secondary/linux-stop"
wait "${sessions[1]}"
[[ $(sysctl -n net.ipv4.ip_forward) == 0 ]]
[[ -z $(ip route show 10.250.0.0/24) ]]
[[ -z $(ip route show 192.168.110.2/32) ]]
! ip netns list | grep -q '^vpnrelay-'
[[ ! -e /run/vpnrelay-desktop/chain.pid ]] && python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("172.20.100.2", 53))' 2>/dev/null ||
    { echo 'FAIL: the DNS chain outlived the last session' >&2; exit 1; }
echo 'PASS: both profiles clean up their own routes and restore forwarding after the last disconnect'

# Browser SSO: session.ps1 receives the IdP redirect on Windows and forwards the ID.
mkdir "$work/saml"
cp "$project/src-tauri/helpers/saml-callback.py" "$work/saml/"
cat > "$work/saml/request.json" <<'PLAN'
{"connection":{"host":"two.example","port":8443,"username":"","authentication":"saml","samlPort":8020},"pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","dns":null,"mappings":[{"original":"192.168.110.2/32","alias":null}]}
PLAN
printf '192.168.110.2/32\t192.168.110.2/32\n' > "$work/saml/routes.tsv"
(
    cd "$work/saml"
    MOCK_REMOTE=remote-secondary MOCK_TRANSIT=198.18.13 MOCK_SAML_ID="$work/saml/received-id" \
        bash "$project/src-tauri/helpers/session.sh" vpn2 < /dev/null
) > "$work/saml/session.log" 2>&1 &
sessions+=("$!")
for tries in {1..100}; do [[ ! -e $work/saml/saml-ready ]] || break; sleep .1; done
[[ -e $work/saml/saml-ready ]] || { cat "$work/saml/session.log" >&2; exit 1; }
[[ ! -e $work/saml/received-id ]]
touch "$work/saml/saml-start"
(cd "$work/saml" && ip netns exec vpnrelay-vpn2 python3 ./saml-callback.py 8020 <<< 'Abc-123-session') ||
    { cat "$work/saml/session.log" >&2; exit 1; }
for tries in {1..100}; do [[ ! -e $work/saml/linux-ready.txt ]] || break; sleep .1; done
[[ -f $work/saml/linux-ready.txt ]] || { cat "$work/saml/session.log" >&2; exit 1; }
[[ $(cat "$work/saml/received-id") == Abc-123-session ]]
check_http secondary 192.168.110.2
if (cd "$work/saml" && ip netns exec vpnrelay-vpn2 python3 ./saml-callback.py 8020 <<< 'bad id;'); then
    echo 'FAIL: the WSL callback accepted a malformed session ID' >&2
    exit 1
fi
touch "$work/saml/linux-stop"
wait "${sessions[2]}"
if ip netns list | grep -q '^vpnrelay-'; then echo 'FAIL: SAML namespace left behind' >&2; exit 1; fi
echo 'PASS: browser SSO waits for the callback, delivers the session ID inside the namespace, and cleans up'

# Auto-detection: the tunnel reports pushed routes and DNS; the test plays the desktop app's planner.
mkdir "$work/auto"
cp "$project/src-tauri/helpers/dns.py" "$project/src-tauri/helpers/learn.py" "$work/auto/"
resolver_before=$(cat /etc/resolv.conf 2>/dev/null || true)
cat > "$work/auto/request.json" <<'PLAN'
{"connection":{"host":"one.example","port":443,"username":"test-user","autoDetect":true},"pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","dns":null,"mappings":[]}
PLAN
: > "$work/auto/routes.tsv"
(
    cd "$work/auto"
    MOCK_REMOTE=remote-primary MOCK_TRANSIT=198.18.14 bash "$project/src-tauri/helpers/session.sh" vpn1 < "$work/primary/input"
) > "$work/auto/session.log" 2>&1 &
sessions+=("$!")
for tries in {1..150}; do [[ ! -e $work/auto/detected.json ]] || break; sleep .1; done
[[ -e $work/auto/detected.json ]] || { cat "$work/auto/session.log" >&2; exit 1; }
[[ ! -e $work/auto/linux-ready.txt ]]
python3 - "$work/auto/detected.json" <<'PY'
import json, sys
detected = json.load(open(sys.argv[1]))
assert sorted(detected["networks"]) == ["192.168.110.2/32", "192.168.56.0/24"], detected
# The mock is a full tunnel, so every pushed server is reachable through it.
assert detected["servers"] == ["192.168.56.2", "8.8.8.8"], detected
assert detected["suffixes"] == ["auto.test", "corp.auto.test"], detected
assert detected["fullTunnel"] is True, detected
print("PASS: pushed routes, DNS servers, search domains and full tunnel are detected")
PY
[[ $(cat /etc/resolv.conf 2>/dev/null || true) == "$resolver_before" ]] ||
    { echo 'FAIL: DNS detection changed the WSL resolver' >&2; exit 1; }
printf '192.168.56.0/24\t10.250.0.0/24\n192.168.110.2/32\t192.168.110.2/32\n' > "$work/auto/routes.tsv"
cat > "$work/auto/request.json" <<'PLAN'
{"connection":{"host":"one.example","port":443,"username":"test-user","autoDetect":true},"pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","dns":{"suffixes":["auto.test"],"servers":["192.168.56.2"],"address":"10.250.10.1/32"},"mappings":[{"original":"192.168.56.0/24","alias":"10.250.0.0/24"},{"original":"192.168.110.2/32","alias":null}]}
PLAN
touch "$work/auto/plan-ready"
for tries in {1..100}; do [[ ! -e $work/auto/linux-ready.txt ]] || break; sleep .1; done
[[ -f $work/auto/linux-ready.txt ]] || { cat "$work/auto/session.log" >&2; exit 1; }
check_http primary 10.250.0.2
check_http primary 192.168.110.2
ip netns exec test-uplink python3 - <<'PY'
import socket, struct
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.connect(("10.250.10.1", 53))
    labels = b"".join(bytes([len(label)]) + label.encode() for label in "console.auto.test".split("."))
    sock.send(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01")
    response = sock.recv(1024)
    assert response[3] & 15 == 0 and socket.inet_ntoa(response[-4:]) == "10.250.0.2", response
print("PASS: detected DNS suffix resolves through the planned relay and alias")
PY

# Full tunnel / learn: Windows would send everything (0.0.0.0/1, 128.0.0.0/1) to WSL. The test host
# routes one unplanned network that way; only full/learn mode may carry it into the VPN.
ip -n remote-primary addr add 10.99.5.5/32 dev lo
ip -n test-uplink route add 10.99.0.0/16 via 172.20.100.2 dev mock-gateway
unplanned_reachable() {
    ip netns exec test-uplink curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 http://10.99.5.5:8080/ >/dev/null 2>&1
}
wait_mode() {
    for tries in {1..40}; do [[ $(cat "$work/auto/linux-mode.txt" 2>/dev/null) == "$1" ]] && return 0; sleep .1; done
    echo "FAIL: the session did not switch to $1" >&2; cat "$work/auto/session.log" >&2; exit 1
}
if unplanned_reachable; then echo 'FAIL: split mode carried an unplanned network' >&2; exit 1; fi
# A split-only gateway (no internet route in the tunnel): full is refused and nothing is switched.
default_route=$(ip -n vpnrelay-vpn1 -4 route show default)
ip -n vpnrelay-vpn1 route del default
printf 'full' > "$work/auto/tunnel-mode.txt"
for tries in {1..40}; do [[ $(cat "$work/auto/linux-mode.txt" 2>/dev/null) == refused ]] && break; sleep .1; done
[[ $(cat "$work/auto/linux-mode.txt") == refused && $(cat "$work/auto/tunnel-mode.txt") == split && -z $(ip rule show priority 21011) ]] ||
    { echo 'FAIL: full mode was not refused without an internet route' >&2; cat "$work/auto/session.log" >&2; exit 1; }
ip -n vpnrelay-vpn1 route add $default_route
printf 'split\n' > "$work/auto/linux-mode.txt"   # what the Windows helper does after reporting it
echo 'PASS: a VPN without an internet route refuses full mode and leaves routing alone'
printf 'learn' > "$work/auto/tunnel-mode.txt"
wait_mode learn
check_http primary 10.99.5.5
ip netns exec test-uplink python3 - <<'PY'
import socket, struct
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.connect(("10.250.10.1", 53))
    labels = b"".join(bytes([len(label)]) + label.encode() for label in "wiki.learn.example".split("."))
    sock.send(struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01")
    response = sock.recv(1024)
    assert response[3] & 15 == 0, response  # any name resolves in full/learn mode
print("PASS: learn mode carries unplanned traffic and all DNS through the VPN")
PY
for tries in {1..50}; do
    grep -q '"10.99.5.5"' "$work/auto/learned-routes.json" 2>/dev/null && grep -q 'wiki.learn.example' "$work/auto/learned-dns.json" 2>/dev/null && break
    sleep .2
done
grep -q '"10.99.5.5"' "$work/auto/learned-routes.json" || { echo 'FAIL: the destination was not learned' >&2; exit 1; }
grep -q '"wiki.learn.example": \["192.168.56.2"\]' "$work/auto/learned-dns.json" ||
    { echo 'FAIL: the DNS name was not learned' >&2; cat "$work/auto/learned-dns.json" >&2; exit 1; }
echo 'PASS: learned destinations and internal names are recorded'
printf 'split' > "$work/auto/tunnel-mode.txt"
wait_mode split
if unplanned_reachable; then echo 'FAIL: split mode still carries all traffic' >&2; exit 1; fi
[[ -z $(ip rule show priority 21011) ]] || { echo 'FAIL: full tunnel rule left behind' >&2; exit 1; }
check_http primary 10.250.0.2
printf 'full' > "$work/auto/tunnel-mode.txt"
wait_mode full
check_http primary 10.99.5.5
echo 'PASS: split keeps only planned routes; full carries everything again'

# Off: the tunnel stays up while WSL publishes nothing, also after a re-plan; split restores it.
planned_reachable() {
    ip netns exec test-uplink curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 http://10.250.0.2:8080/ >/dev/null 2>&1
}
published_before=$(sort "$work/auto/linux-routes.txt")
printf 'off' > "$work/auto/tunnel-mode.txt"
wait_mode off
off_is_off() {
    if planned_reachable || unplanned_reachable; then echo "FAIL: off still carries traffic $1" >&2; exit 1; fi
    [[ ! -s $work/auto/linux-routes.txt && ! -e /run/vpnrelay-desktop/relay-vpn1 && -z $(ip route show 10.250.10.1/32) &&
        -z $(ip route show 10.250.0.0/24) && -z $(ip rule show priority 21011) ]] ||
        { echo "FAIL: off left routes or the DNS relay published $1" >&2; exit 1; }
}
off_is_off 'after the switch'
printf '40' > "$work/auto/plan-update"
for tries in {1..40}; do [[ $(cat "$work/auto/linux-plan.txt" 2>/dev/null) == 40 ]] && break; sleep .1; done
[[ $(cat "$work/auto/linux-plan.txt" 2>/dev/null) == 40 ]] || { echo 'FAIL: no plan acknowledgement while off' >&2; exit 1; }
off_is_off 'after a re-plan'
[[ -n $(ip -n vpnrelay-vpn1 -4 addr show dev vr-tunnel) && ! -e $work/auto/linux-ending ]] ||
    { echo 'FAIL: off ended the tunnel' >&2; exit 1; }
ip -n vpnrelay-vpn1 route del default
printf 'full' > "$work/auto/tunnel-mode.txt"
wait_mode refused
[[ $(sort "$work/auto/linux-routes.txt") == "$published_before" ]] || { echo 'FAIL: refused full did not return to split' >&2; exit 1; }
ip -n vpnrelay-vpn1 route add $default_route
printf 'off' > "$work/auto/tunnel-mode.txt"
wait_mode off
printf 'split' > "$work/auto/tunnel-mode.txt"
wait_mode split
[[ $(sort "$work/auto/linux-routes.txt") == "$published_before" && -e /run/vpnrelay-desktop/relay-vpn1 ]] ||
    { echo 'FAIL: split did not restore the routes' >&2; exit 1; }
check_http primary 10.250.0.2
echo 'PASS: off carries nothing and keeps the tunnel; split restores routes and DNS'

# Live re-plan, as the app does when another VPN appears or learning merges ranges: 192.168.56.0/24
# moves from alias 10.250.0.0/24 to 172.30.0.0/24, 10.99.0.0/16 is added natively, and one planned
# range (the Windows gateway, which the namespace routes back to WSL) is not routed by this VPN.
unrouted_net=$(ip -n vpnrelay-vpn1 -4 route show dev vr-uplink |
    awk '$2 == "via" && $1 != "default" {print ($1 ~ /\//) ? $1 : $1 "/32"; exit}')
printf '192.168.56.0/24\t172.30.0.0/24\n192.168.110.2/32\t192.168.110.2/32\n10.99.0.0/16\t10.99.0.0/16\n%s\t%s\n' \
    "$unrouted_net" "$unrouted_net" > "$work/auto/routes.tsv"
python3 - "$work/auto/request.json" <<'PY'
import json, sys
path = sys.argv[1]
request = json.load(open(path))
request["mappings"] = [
    {"profile": "vpn1", "original": "192.168.56.0/24", "alias": "172.30.0.0/24", "conflicts": [], "blocked": None},
    {"profile": "vpn1", "original": "192.168.110.2/32", "alias": None, "conflicts": [], "blocked": None},
]
json.dump(request, open(path, "w"))
PY
ip -n test-uplink route add 172.30.0.0/24 via 172.20.100.2 dev mock-gateway  # session.ps1 follows linux-routes.txt
printf '41' > "$work/auto/plan-update"
for tries in {1..40}; do [[ $(cat "$work/auto/linux-plan.txt" 2>/dev/null) == 41 ]] && break; sleep .1; done
[[ $(cat "$work/auto/linux-plan.txt" 2>/dev/null) == 41 ]] || { echo 'FAIL: the new plan was not acknowledged' >&2; cat "$work/auto/session.log" >&2; exit 1; }
check_http primary 172.30.0.2
check_http primary 10.99.5.5
check_http primary 192.168.110.2
if [[ -n $(ip route show 10.250.0.0/24) ]] || ip netns exec vpnrelay-vpn1 iptables -t nat -S PREROUTING | grep -qF 10.250.0.0/24; then
    echo 'FAIL: the old alias was left published' >&2; exit 1
fi
grep -qxF "$unrouted_net" "$work/auto/unrouted.txt" && ! grep -qxF "$unrouted_net" "$work/auto/linux-routes.txt" &&
    grep -qxF 172.30.0.0/24 "$work/auto/linux-routes.txt" ||
    { echo 'FAIL: published or unrouted lists are wrong' >&2; cat "$work/auto/linux-routes.txt" "$work/auto/unrouted.txt" >&2; exit 1; }
ip netns exec test-uplink python3 - <<'PY'
import socket, struct
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.connect(("10.250.10.1", 53))
    labels = b"".join(bytes([len(label)]) + label.encode() for label in "console.auto.test".split("."))
    sock.send(struct.pack("!HHHHHH", 3, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01")
    response = sock.recv(1024)
    assert socket.inet_ntoa(response[-4:]) == "172.30.0.2", socket.inet_ntoa(response[-4:])
PY
echo 'PASS: a live re-plan moves aliases, adds ranges, reports unrouted ones and updates DNS translation'
touch "$work/auto/linux-stop"
wait "${sessions[3]}"
if ip netns list | grep -q '^vpnrelay-'; then echo 'FAIL: auto-detect namespace left behind' >&2; exit 1; fi
[[ -z $(ip rule show priority 21010) && -z $(ip route show table 21010 2>/dev/null) ]] ||
    { echo 'FAIL: disconnecting in full mode left policy routing behind' >&2; exit 1; }
[[ -z $(ip -4 route show dev vr1-host 2>/dev/null) ]] || { echo "FAIL: re-planned routes left behind" >&2; exit 1; }
[[ -z $(ip route show 10.250.0.0/24) ]]

# Without an answer from the app, the session fails instead of exposing unplanned routes.
mkdir "$work/noplan"
cp "$work/auto/request.json" "$work/noplan/request.json"
: > "$work/noplan/routes.tsv"
(
    cd "$work/noplan"
    MOCK_REMOTE=remote-primary MOCK_TRANSIT=198.18.15 bash "$project/src-tauri/helpers/session.sh" vpn1 < "$work/primary/input"
) > "$work/noplan/session.log" 2>&1 &
noplan=$!
for tries in {1..150}; do [[ ! -e $work/noplan/detected.json ]] || break; sleep .1; done
printf 'Detected route collides with a reserved alias.' > "$work/noplan/plan-failed"
if wait "$noplan"; then echo 'FAIL: a failed plan did not stop the session' >&2; exit 1; fi
grep -q 'could not plan the detected routes' "$work/noplan/session.log"
[[ ! -e $work/noplan/linux-ready.txt ]]
echo 'PASS: auto-detected sessions publish routes only after the app plans them, and clean up'
# Crash recovery: a session killed outright (no cleanup trap) leaves its objects behind.
# cleanup.sh must remove them and leave the other, live session alone.
start_session() {  # folder fixture profile transit
    mkdir -p "$work/$1"
    cp "$project/src-tauri/helpers/dns.py" "$project/src-tauri/helpers/learn.py" "$work/$1/"
    cp "$work/$2/request.json" "$work/$2/routes.tsv" "$work/$1/"
    (
        cd "$work/$1"
        MOCK_REMOTE="remote-$2" MOCK_TRANSIT="$4" exec bash "$project/src-tauri/helpers/session.sh" "$3" < "$work/primary/input"
    ) > "$work/$1/session.log" 2>&1 &
    sessions+=("$!")
    for tries in {1..150}; do [[ ! -e $work/$1/linux-ready.txt ]] || return 0; sleep .1; done
    cat "$work/$1/session.log" >&2
    exit 1
}
# Any slot works: vpn37 owns vr37-host, transit 169.254.231.144/30 and policy table 21370.
start_session crashed secondary vpn37 198.18.16
crashed_pid=${sessions[-1]}
start_session survivor primary vpn1 198.18.17
ip link show vr37-host >/dev/null && ip -n vpnrelay-vpn37 -4 -br addr show vr-uplink | grep -qF 169.254.231.146/30 ||
    { echo 'FAIL: slot 37 did not get its own link and transit' >&2; exit 1; }
printf 'full' > "$work/crashed/tunnel-mode.txt"
for tries in {1..40}; do [[ $(cat "$work/crashed/linux-mode.txt" 2>/dev/null) == full ]] && break; sleep .1; done
# Only crash our own fixture. The network namespace does not isolate PIDs.
kill -KILL "$crashed_pid"
# Short-lived helpers can exit between enumeration and kill.
ip netns pids vpnrelay-vpn37 | while read -r pid; do
    kill -KILL "$pid" 2>/dev/null || [[ ! -e /proc/$pid ]]
done
sleep .3
[[ -n $(ip rule show priority 21371) && -n $(ip route show 10.250.0.0/24) ]] && ip netns list | grep -q '^vpnrelay-vpn37' ||
    { echo 'FAIL: the simulated crash left nothing to clean' >&2; exit 1; }
report=$(bash "$project/src-tauri/helpers/cleanup.sh")
echo "$report"
[[ $report == vpn37:* && $report != *vpn1:* ]] || { echo 'FAIL: unexpected cleanup report' >&2; exit 1; }
if ip netns list | grep -q '^vpnrelay-vpn37' || ip link show vr37-host >/dev/null 2>&1 ||
    [[ -n $(ip rule show priority 21370) || -n $(ip rule show priority 21371) || -n $(ip route show 10.250.0.0/24) ]] ||
    iptables -t nat -S POSTROUTING | grep -qF -- '-s 169.254.231.146/32'; then
    echo 'FAIL: cleanup left crashed-session objects behind' >&2; exit 1
fi
check_http primary 192.168.56.2
[[ -z $(bash "$project/src-tauri/helpers/cleanup.sh") ]] || { echo 'FAIL: cleanup touched a live session' >&2; exit 1; }
echo 'PASS: cleanup removes a crashed session (namespace, link, routes, policy, NAT) and spares the live one'
touch "$work/survivor/linux-stop"
wait "${sessions[-1]}" || true

# The pre-0.3 link can own slot 2's policy rules. Leave them to the older app.
ip netns add vpnrelay-legacy
ip link add vrp-host type veth peer name vr-uplink netns vpnrelay-legacy
ip rule add iif eth-proof lookup main suppress_prefixlength 0 priority 21020
ip rule add iif eth-proof lookup 21020 priority 21021
# Another program's rule in VPNRelay's priority range stays.
ip rule add iif eth-proof lookup 777 priority 21031
report=$(bash "$project/src-tauri/helpers/cleanup.sh")
echo "$report"
if [[ $report == vpn2:* ]] || ! ip link show vrp-host >/dev/null 2>&1 ||
    [[ -z $(ip rule show priority 21020) || -z $(ip rule show priority 21021) || -z $(ip rule show priority 21031) ]]; then
    echo 'FAIL: cleanup touched pre-0.3 or foreign networking' >&2; exit 1
fi
ip netns del vpnrelay-legacy
ip rule del priority 21020
ip rule del priority 21021
ip rule del priority 21031
echo 'PASS: cleanup leaves pre-0.3 and foreign rules alone'

ip -n test-uplink link set lo up
ip netns exec test-uplink python3 "$project/tools/test-gateway-pin.py" "$openfortivpn_bin"
