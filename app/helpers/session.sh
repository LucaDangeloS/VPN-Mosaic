#!/bin/bash
set -euo pipefail

# The slot (vpn1 to vpn250, planner::Profile) fixes everything this session owns in WSL: the
# namespace, the relay veth, its transit /30 in 169.254.231.0-169.254.234.255 and the full-tunnel
# policy table. cleanup.sh derives the same values.
if [[ ${1:-} =~ ^vpn([1-9][0-9]{0,2})$ ]] && (( BASH_REMATCH[1] <= 250 )); then
    slot=${BASH_REMATCH[1]}
else
    echo "Unknown VPN profile." >&2
    exit 1
fi
profile=$1
namespace=vpnrelay-$profile
host_link=vr$slot-host
transit_offset=$(( (slot - 1) * 4 ))
transit_net=169.254.$((231 + transit_offset / 256))
transit=$transit_net.$((transit_offset % 256 + 1))
peer=$transit_net.$((transit_offset % 256 + 2))
full_table=$((21000 + slot * 10))

[[ $EUID -eq 0 ]] || { echo "Run the managed session as root (wsl.exe --user root)." >&2; exit 1; }
[[ ! -e linux-stop ]] || exit 0
for tool in ip iptables flock sysctl getent unshare mount python3; do
    command -v "$tool" >/dev/null || { echo "Required WSL command missing: $tool" >&2; exit 1; }
done
config=$(python3 -c '
import json
with open("request.json", encoding="utf-8") as file:
    request = json.load(file)
connection = request["connection"]
if any(isinstance(v, str) and any(c in v for c in "\r\n\0") for v in connection.values()):
    raise SystemExit("Invalid connection settings.")
proof = connection["ovpn"]["hash"] if connection.get("kind") == "openvpn" else request["pin"]
print(connection["host"], connection["port"], proof,
      connection.get("username", ""), connection.get("authentication", "password"),
      connection.get("samlPort", 8020), "1" if connection.get("autoDetect") is True else "0",
      "1" if connection.get("keepAlive") is True else "0", connection.get("kind", "fortinet"),
      sep="\n")
# OpenVPN servers in the order to try them. Connections saved before 0.8 have only the first.
source = connection.get("ovpn") or {}
remotes = source.get("remotes") or [
    {"host": connection["host"], "port": connection["port"], "transport": source.get("transport")}]
if source.get("random"):
    import random
    random.shuffle(remotes)
for remote in remotes[:16]:
    print(remote["host"], int(remote["port"]), remote["transport"])
')
mapfile -t connection <<< "$config"
gateway=${connection[0]:-}
port=${connection[1]:-}
pin=${connection[2]:-}
username=${connection[3]:-}
authentication=${connection[4]:-}
saml_port=${connection[5]:-}
auto_detect=${connection[6]:-0}
keep_alive=${connection[7]:-0}
kind=${connection[8]:-fortinet}
declare -a servers=()   # "host port transport" of each OpenVPN server
case "$kind" in
    fortinet) tool=openfortivpn ;;
    openvpn)
        tool=openvpn
        servers=("${connection[@]:9}")
        [[ $authentication == password && ${#servers[@]} -gt 0 ]] || exit 1
        for server in "${servers[@]}"; do
            [[ $server =~ ^[A-Za-z0-9][A-Za-z0-9.-]*\ [0-9]{1,5}\ (udp|tcp)$ ]] ||
                { echo "Invalid OpenVPN server." >&2; exit 1; }
        done
        ;;
    *) echo "This VPN type is not supported yet." >&2; exit 1 ;;
esac
command -v "$tool" >/dev/null || { echo "Required WSL command missing: $tool" >&2; exit 1; }
# Some gateways drop idle sessions: with keep-alive on, one ping goes into the tunnel this often.
keep_alive_every=300
[[ ${VPNRELAY_KEEPALIVE_SECONDS:-} =~ ^[0-9]{1,4}$ ]] && (( 10#$VPNRELAY_KEEPALIVE_SECONDS > 0 )) &&
    keep_alive_every=$((10#$VPNRELAY_KEEPALIVE_SECONDS))
keep_alive_at=0
if [[ ! $gateway =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ || ! $port =~ ^[0-9]{1,5}$ ||
      ! $pin =~ ^[0-9a-f]{64}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
    echo "Invalid gateway settings or unapproved certificate." >&2
    exit 1
fi

runtime=/run/vpnrelay-desktop
install -d -m 0700 "$runtime"
exec 8>"$runtime/$namespace.lock"
flock -n 8 || { echo "This managed profile is already running." >&2; exit 1; }

namespace_created=false
link_created=false
registered=false
declare -a transport_nat=()   # "ip port transport" of each gateway this namespace may reach
vpn_pid=""
dns_pid=""
hosts_file=""
resolv_file=""
empty_ca_dir=""
declare -A applied=()   # published destination -> original, as routed and translated now
vpn_path=vr-tunnel
peer_link=vr-uplink
tunnel_mode=split
traffic_off=false
full_active=false
learn_pid=""

in_namespace() {
    ip netns exec "$namespace" "$@"
}

gateway_nat() {  # -A|-D ip port transport
    iptables -w 2 -t nat "$1" POSTROUTING -s "$peer/32" -d "$2/32" -o "$uplink" -p "$4" --dport "$3" -j MASQUERADE
}

# Full tunnel: everything Windows forwards to WSL that the main table only knows through its
# default route goes to this profile's namespace. Traffic to WSL itself and to other profiles'
# routes still uses the main table (suppress_prefixlength 0 skips only its default route).
full_routing() {
    if [[ $1 == add && $full_active == false ]]; then
        ip route replace default via "$peer" dev "$host_link" table "$full_table"
        ip rule add iif "$uplink" lookup main suppress_prefixlength 0 priority "$full_table"
        ip rule add iif "$uplink" lookup "$full_table" priority $((full_table + 1))
        full_active=true
    elif [[ $1 == del && $full_active == true ]]; then
        ip rule del priority $((full_table + 1))
        ip rule del priority "$full_table"
        ip route flush table "$full_table"
        full_active=false
    fi
}

# One ICMP echo into the tunnel: to the VPN's DNS server, else the base address of a route the
# gateway pushed (not a host), else a public address when it carries everything. The reply is irrelevant.
keep_alive_ping() {
    local target=${dns_servers[0]:-}
    if [[ -z $target ]]; then
        target=$(in_namespace ip -4 route show dev "$vpn_path" 2>/dev/null |
            awk '$1 != "default" && $0 !~ /scope link/ { sub(/\/.*/, "", $1); print $1; exit }')
    fi
    [[ -n $target ]] || target=1.1.1.1
    in_namespace timeout 3 ping -n -q -c 1 -W 2 "$target" >/dev/null 2>&1 &
}

stop_learning() {
    if [[ -n $learn_pid ]]; then
        kill -TERM "$learn_pid" 2>/dev/null || true
        wait "$learn_pid" 2>/dev/null || true
        learn_pid=""
    fi
    rm -f -- learner-ready
}

# The DNS relay's route, and the file that lists the relay for the DNS chain.
publish_dns() {
    [[ -n $dns_address && $dns_published == false ]] || return 0
    ip route replace "$dns_address" via "$peer" dev "$host_link"
    dns_published=true
    printf '%s\n' "${dns_address%/*}" > "$runtime/relay-$profile"
}

withdraw_dns() {
    [[ $dns_published == true ]] || return 0
    rm -f -- "$runtime/relay-$profile"
    ip route del "$dns_address" via "$peer" dev "$host_link" || true
    dns_published=false
}

# Off: the tunnel stays up, but WSL has no route into it. Without this, a range of this VPN would
# still be reached while another VPN sends all Windows traffic to WSL.
set_traffic() {  # on|off
    if [[ $1 == off && $traffic_off == false ]]; then
        traffic_off=true
        withdraw_dns
        apply_routes
    elif [[ $1 == on && $traffic_off == true ]]; then
        traffic_off=false
        publish_dns
        apply_routes
    fi
}

# The desktop app writes off, split, full or learn to tunnel-mode.txt while the session runs.
apply_mode() {
    local wanted=$1
    [[ $wanted == off || $wanted == full || $wanted == learn ]] || wanted=split
    [[ $wanted != "$tunnel_mode" ]] || return 0
    # A split-only gateway drops internet traffic: sending everything to it cuts Windows off.
    # Windows switches only after this acknowledgement, so a refusal never touches its routes.
    if [[ $wanted == full || $wanted == learn ]] && ! in_namespace ip -4 route get 1.1.1.1 2>/dev/null | grep -q " dev $vpn_path "; then
        echo "This VPN has no internet route: staying in split."
        set_traffic on
        tunnel_mode=split
        printf '%s\n' split > tunnel-mode.txt
        printf '%s\n' refused > linux-mode.txt
        return 0
    fi
    if [[ $wanted == off ]]; then set_traffic off; else set_traffic on; fi
    if [[ $wanted == full || $wanted == learn ]]; then full_routing add; else full_routing del; fi
    if [[ $wanted == learn && -z $learn_pid ]]; then
        local -a ignored=()
        [[ -z $dns_address ]] || ignored+=("${dns_address%/*}")
        rm -f -- learner-ready
        ip netns exec "$namespace" python3 ./learn.py "$peer_link" "${ignored[@]}" 8>&- &
        learn_pid=$!
        # Acknowledge learn mode only once the capture socket is listening.
        local tries
        for tries in {1..30}; do
            [[ ! -e learner-ready ]] && kill -0 "$learn_pid" 2>/dev/null || break
            sleep .1
        done
        if [[ ! -e learner-ready ]]; then
            echo "The traffic learner did not start; staying in full tunnel mode." >&2
            stop_learning
            wanted=full
        fi
    elif [[ $wanted != learn ]]; then
        stop_learning
    fi
    tunnel_mode=$wanted
    printf '%s\n' "$wanted" > linux-mode.txt
    echo "Tunnel mode: $wanted"
}

# One DNS chain resolver (chain.py) serves every session from the WSL root namespace, on the
# address Windows reaches WSL at. The first session starts it; the last one stops it.
chain_start() {
    [[ -f chain.py ]] || return 0
    (
        flock 9
        pid=$(cat "$runtime/chain.pid" 2>/dev/null || true)
        if ! [[ $pid =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null; then
            rm -f -- "$runtime/chain-ready"
            setsid python3 -B ./chain.py "$wsl_address" "$runtime" < /dev/null > chain.log 2>&1 8>&- 9>&- &
            printf '%s\n' "$!" > "$runtime/chain.pid"
            for attempt in {1..30}; do
                [[ ! -e $runtime/chain-ready ]] || break
                sleep .1
            done
        fi
        [[ -e $runtime/chain-ready ]]
    ) 9>"$runtime/chain.lock" && printf '%s\n' "$wsl_address" > chain-address.txt ||
        echo "The DNS chain did not start; Windows keeps its own DNS for other names." >&2
}

chain_stop() {
    (
        flock 9
        compgen -G "$runtime/*.active" >/dev/null && exit 0
        pid=$(cat "$runtime/chain.pid" 2>/dev/null || true)
        [[ ! $pid =~ ^[0-9]+$ ]] || kill -TERM "$pid" 2>/dev/null || true
        rm -f -- "$runtime/chain.pid" "$runtime/chain-ready"
    ) 9>"$runtime/chain.lock"
}

forwarding() {
    local action=$1
    (
        flock 9
        if [[ $action == add ]]; then
            if ! compgen -G "$runtime/*.active" >/dev/null; then
                sysctl -n net.ipv4.ip_forward > "$runtime/original-forwarding"
            fi
            touch "$runtime/$namespace.active"
            sysctl -qw net.ipv4.ip_forward=1
        else
            rm -f -- "$runtime/$namespace.active"
            if ! compgen -G "$runtime/*.active" >/dev/null && [[ -f $runtime/original-forwarding ]]; then
                sysctl -qw "net.ipv4.ip_forward=$(cat "$runtime/original-forwarding")"
                rm -f -- "$runtime/original-forwarding"
            fi
        fi
    ) 9>"$runtime/forwarding.lock"
}

cleanup() {
    local status=$?
    set +e
    printf '%s\n' "$status" > linux-ending
    rm -f -- "$runtime/relay-$profile" chain-address.txt
    stop_learning
    full_routing del
    if [[ -n $dns_pid ]]; then
        kill -TERM "$dns_pid" 2>/dev/null
        wait "$dns_pid" 2>/dev/null
    fi
    if [[ -n $vpn_pid ]]; then
        kill -TERM "$vpn_pid" 2>/dev/null
        wait "$vpn_pid" 2>/dev/null
    fi
    # Keep the destination in the isolated namespace while Windows removes its route.
    if (( ${#applied[@]} > 0 )) || [[ $dns_published == true ]]; then
        for attempt in {1..75}; do
            [[ ! -e linux-stop ]] || break
            sleep .2
        done
    fi
    for destination in "${!applied[@]}"; do
        ip route del "$destination" via "$peer" dev "$host_link"
    done
    if [[ $dns_published == true ]]; then
        ip route del "$dns_address" via "$peer" dev "$host_link"
    fi
    local target
    for target in "${transport_nat[@]}"; do
        gateway_nat -D $target
    done
    if [[ $link_created == true ]]; then
        ip link del "$host_link"
    fi
    if [[ $namespace_created == true ]]; then
        ip netns del "$namespace"
    fi
    if [[ $registered == true ]]; then
        forwarding remove
        chain_stop
    fi
    if [[ -n $hosts_file ]]; then
        rm -f -- "$hosts_file"
    fi
    if [[ -n $resolv_file ]]; then
        rm -f -- "$resolv_file"
    fi
    if [[ -n $empty_ca_dir ]]; then
        rmdir -- "$empty_ca_dir"
    fi
    exec 8>&-
    printf '%s\n' "$status" > linux-ended
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

for legacy_link in vpnrelay0 vra-host vrp-host; do
    if ip link show "$legacy_link" >/dev/null 2>&1; then
        echo "Stop older VPNMosaic sessions before starting managed sessions." >&2
        exit 1
    fi
done

default_route=$(ip -4 route show default | head -n 1)
if [[ $default_route =~ [[:space:]]via[[:space:]]([^[:space:]]+)[[:space:]]dev[[:space:]]([^[:space:]]+) ]]; then
    windows_gateway=${BASH_REMATCH[1]}
    uplink=${BASH_REMATCH[2]}
else
    echo "Could not identify the Windows gateway for the WSL NAT network." >&2
    exit 1
fi
route_to_windows=$(ip -4 route get "$windows_gateway")
if [[ $route_to_windows =~ [[:space:]]src[[:space:]]([0-9.]+) ]]; then
    wsl_address=${BASH_REMATCH[1]}
else
    echo "Could not identify the Windows-facing WSL IPv4 address." >&2
    exit 1
fi
address_of() {
    getent ahostsv4 "$1" | awk 'NR == 1 {address=$1} END {print address}' || true
}
# The namespace has no DNS: every server is resolved here.
declare -a gateways=()   # "ip port transport"
if [[ $kind == openvpn ]]; then
    for server in "${servers[@]}"; do
        read -r name number protocol <<< "$server"
        address=$(address_of "$name")
        if [[ $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            gateways+=("$address $number $protocol")
        else
            echo "Could not resolve $name."
        fi
    done
else
    address=$(address_of "$gateway")
    [[ ! $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || gateways+=("$address $port tcp")
fi
(( ${#gateways[@]} > 0 )) || { echo "Could not resolve $gateway." >&2; exit 1; }
gateway_ip=${gateways[0]%% *}

if [[ $kind == fortinet ]]; then
    help=$(openfortivpn --help 2>&1 || true)
    # DNS detection lets OpenFortiVPN write the gateway's nameservers and search domains to a private
    # resolv.conf. Without --use-resolvconf=0 it could call resolvconf and change the WSL resolver.
    dns_detect=false
    if [[ $auto_detect == 1 ]]; then
        if [[ $help == *--use-resolvconf* ]]; then
            dns_detect=true
        else
            echo "This OpenFortiVPN cannot report gateway DNS (no --use-resolvconf). Detecting routes only."
        fi
    fi

    case "$authentication" in
        password)
            if [[ -z $username ]]; then
                # The desktop app shows a line ending in ": " without a newline as a prompt.
                printf 'VPN username for %s: ' "$gateway"
                read -r username || true
                printf '\n'
            fi
            [[ -n ${username//[[:space:]]/} ]] || { echo "A VPN username is required." >&2; exit 1; }
            auth_args=(--username="$username" --no-ftm-push)
            ;;
        saml)
            if [[ ! $saml_port =~ ^[0-9]{1,5}$ ]] || (( 10#$saml_port < 1 || 10#$saml_port > 65535 )); then
                echo "Invalid browser callback port." >&2
                exit 1
            fi
            [[ $help == *--saml-login* ]] || { echo "This OpenFortiVPN does not support --saml-login. Upgrade it in WSL." >&2; exit 1; }
            auth_args=(--saml-login="$saml_port")
            ;;
        *) echo "Unknown VPN authentication method." >&2; exit 1 ;;
    esac
fi
[[ ! -e linux-stop ]] || exit 0

ip netns add "$namespace"
namespace_created=true
ip link add "$host_link" type veth peer name "$peer_link" netns "$namespace"
link_created=true
ip addr add "$transit/30" dev "$host_link"
ip link set "$host_link" up
ip -n "$namespace" link set lo up
ip -n "$namespace" addr add "$peer/30" dev "$peer_link"
ip -n "$namespace" link set "$peer_link" up
ip -n "$namespace" route add default via "$transit"
# A full-tunnel VPN replaces the default route. Replies to Windows must return
# to the WSL side of the relay even after that replacement.
ip -n "$namespace" route add "$windows_gateway/32" via "$transit" dev "$peer_link"

registered=true
forwarding add
for target in "${gateways[@]}"; do
    gateway_nat -A $target
    transport_nat+=("$target")
done

# The namespace routes between the uplink and the tunnel. New namespaces copy ip_forward from
# WSL's initial one, which may be off: set it here (namespace-local, WSL itself is untouched).
in_namespace sysctl -qw net.ipv4.ip_forward=1
in_namespace iptables -w 2 -P FORWARD DROP
in_namespace iptables -w 2 -A FORWARD -i "$peer_link" -o "$vpn_path" -j ACCEPT
in_namespace iptables -w 2 -A FORWARD -i "$vpn_path" -o "$peer_link" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
in_namespace iptables -w 2 -t nat -A POSTROUTING -o "$vpn_path" -j MASQUERADE

cidr_pattern='^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[012])$'
declare -a plan_pairs=()   # "original destination" pairs from routes.tsv
dns_address=""
dns_published=false
dns_servers=()

# Read the planned translations. Invalid plans leave the current one in place.
read_routes() {
    local original destination
    local -a pairs=()
    while IFS=$'\t' read -r original destination; do
        [[ $original =~ $cidr_pattern && $destination =~ $cidr_pattern && ${original##*/} == "${destination##*/}" ]] ||
            { echo "Invalid route mapping." >&2; return 1; }
        pairs+=("$original $destination")
    done < routes.tsv
    plan_pairs=("${pairs[@]}")
}

routed_by_tunnel() {
    local resolved
    resolved=$(ip -n "$namespace" -4 route get "${1%/*}" 2>/dev/null || true)
    [[ " $resolved " == *" dev $vpn_path "* ]]
}

# Converge the published routes and translations on the plan. Only ranges this VPN actually
# routes are published; the rest are listed in unrouted.txt for the app to drop or report.
apply_routes() {
    local pair original destination
    local -A wanted=()
    local -a unrouted=()
    for pair in "${plan_pairs[@]}"; do
        read -r original destination <<< "$pair"
        if routed_by_tunnel "$original"; then wanted[$destination]=$original; else unrouted+=("$original"); fi
    done
    # Traffic off: the plan stays current, but nothing is published.
    [[ $traffic_off == false ]] || wanted=()
    for destination in "${!applied[@]}"; do
        if [[ ${wanted[$destination]:-} != "${applied[$destination]}" ]]; then
            original=${applied[$destination]}
            if [[ $original != "$destination" ]]; then
                in_namespace iptables -w 2 -t nat -D PREROUTING -i "$peer_link" -d "$destination" -j NETMAP --to "$original" || true
            fi
            ip route del "$destination" via "$peer" dev "$host_link" || true
            unset 'applied[$destination]'
        fi
    done
    for destination in "${!wanted[@]}"; do
        [[ -z ${applied[$destination]:-} ]] || continue
        original=${wanted[$destination]}
        if [[ $original != "$destination" ]]; then
            in_namespace iptables -w 2 -t nat -A PREROUTING -i "$peer_link" -d "$destination" -j NETMAP --to "$original"
        fi
        ip route replace "$destination" via "$peer" dev "$host_link"
        applied[$destination]=$original
    done
    printf '%s\n' "${unrouted[@]}" > unrouted.tmp && mv -f -- unrouted.tmp unrouted.txt
    {
        printf '%s\n' "${!applied[@]}"
        [[ $dns_published == false ]] || printf '%s\n' "$dns_address"
    } | sed '/^$/d' > linux-routes.tmp && mv -f -- linux-routes.tmp linux-routes.txt
    if (( ${#unrouted[@]} > 0 )); then
        echo "Not routed by this VPN, so not published: ${unrouted[*]}"
    fi
}

# Read the planned translations and the split DNS plan.
load_plan() {
    read_routes || exit 1
    local dns_options
    dns_options=$(python3 -c '
import json
with open("request.json", encoding="utf-8") as file:
    config = json.load(file).get("dns")
if config:
    print(config["address"])
    print(*config["servers"], sep="\n")
')
    if [[ -n $dns_options ]]; then
        mapfile -t dns_lines <<< "$dns_options"
        dns_address=${dns_lines[0]}
        dns_servers=("${dns_lines[@]:1}")
        [[ $dns_address =~ $cidr_pattern && $dns_address == */32 && ${#dns_servers[@]} -gt 0 ]] ||
            { echo "Invalid split DNS configuration." >&2; exit 1; }
    fi
}

# Report what the gateway pushed: routes on the tunnel and DNS from the private resolv.conf.
report_detection() {
    local -a found=() servers=()
    local key value _ route
    mapfile -t found < <(ip -n "$namespace" -4 -o route show dev "$vpn_path" | awk '!/ proto kernel / {print $1}')
    while read -r key value _; do
        [[ $key == nameserver && $value =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        # Only a server that the tunnel routes can be reached through this profile.
        route=$(ip -n "$namespace" -4 route get "$value" 2>/dev/null || true)
        if [[ " $route " == *" dev $vpn_path "* ]]; then servers+=("$value"); fi
    done < "$resolv_file"
    VR_SERVERS="${servers[*]}" python3 - "$resolv_file" "${found[@]}" > detected.tmp <<'PY'
import ipaddress, json, os, sys
networks, full_tunnel = [], False
for entry in sys.argv[2:]:
    if entry == "default":
        full_tunnel = True
        continue
    try:
        network = ipaddress.IPv4Network(entry if "/" in entry else entry + "/32", strict=False)
    except ValueError:
        continue
    if network.prefixlen <= 1:  # --half-internet-routes
        full_tunnel = True
    elif str(network) not in networks:
        networks.append(str(network))
suffixes = []
with open(sys.argv[1], encoding="utf-8", errors="replace") as file:
    for line in file:
        words = line.split()
        if words[:1] == ["search"]:
            suffixes.extend(word for word in words[1:] if word not in suffixes)
servers = os.environ.get("VR_SERVERS", "").split()
print(json.dumps({"networks": networks, "servers": servers, "suffixes": suffixes, "fullTunnel": full_tunnel}))
PY
    mv -f -- detected.tmp detected.json
    echo "Gateway pushed ${#found[@]} route(s) and ${#servers[@]} reachable DNS server(s). Waiting for the VPNMosaic plan…"
}

# The desktop app answers detected.json with plan-ready or plan-failed.
wait_for_plan() {
    local attempt
    for attempt in {1..400}; do
        [[ ! -e linux-stop ]] || exit 0
        kill -0 "$vpn_pid" 2>/dev/null || return 0
        if [[ -e plan-failed ]]; then
            echo "VPNMosaic could not plan the detected routes: $(head -c 500 plan-failed)" >&2
            exit 1
        fi
        [[ ! -e plan-ready ]] || return 0
        sleep .15
    done
    echo "VPNMosaic did not answer with a route plan. Keep the app open while connecting." >&2
    exit 1
}

if [[ $auto_detect != 1 ]]; then
    load_plan
fi

echo "Connecting to $gateway:$port…"
hosts_file=$(mktemp "$runtime/$namespace.hosts.XXXXXXXX")
resolv_file=$(mktemp "$runtime/$namespace.resolv.XXXXXXXX")
empty_ca_dir=$(mktemp -d "$runtime/$namespace.ca.XXXXXXXX")
# OpenFortiVPN cannot update an empty resolv.conf.
printf '# VPNMosaic: DNS pushed by %s\n' "$gateway" > "$resolv_file"
cat /etc/hosts > "$hosts_file"
printf '\n%s %s\n' "$gateway_ip" "$gateway" >> "$hosts_file"
if [[ $authentication == saml ]]; then
    echo "Complete VPN sign-in in the Windows browser."
    # OpenFortiVPN's local listener has a short timeout. Start it after the browser returns.
    touch saml-ready
    while [[ ! -e saml-start ]]; do
        [[ ! -e linux-stop ]] || exit 0
        sleep .1
    done
    [[ ! -e linux-stop ]] || exit 0
fi
exec 3<&0
if [[ $kind == openvpn ]]; then
    ip netns exec "$namespace" python3 -I ./openvpn.py "$resolv_file" "${gateways[@]}" <&3 3<&- 8>&- &
else
    ip netns exec "$namespace" unshare --mount --propagation private bash -c '
        mount --bind "$1" /etc/hosts
        empty_ca_dir=$2
        dns=(--set-dns=0)
        # The private mount namespace keeps the WSL resolver untouched. Without the bind, never set DNS.
        if [[ $4 == true ]] && mount --bind "$3" /etc/resolv.conf 2>/dev/null; then
            dns=(--set-dns=1 --use-resolvconf=0)
        fi
        shift 4
        # Require the approved leaf fingerprint even for a gateway with a public CA.
        exec env SSL_CERT_FILE=/dev/null SSL_CERT_DIR="$empty_ca_dir" openfortivpn "$@" "${dns[@]}"
    ' vpnrelay "$hosts_file" "$empty_ca_dir" "$resolv_file" "$dns_detect" "$gateway:$port" "--trusted-cert=$pin" \
        --config=/dev/null "${auth_args[@]}" --pppd-ifname="$vpn_path" --set-routes=1 --pppd-use-peerdns=0 <&3 3<&- 8>&- &
fi
vpn_pid=$!
exec 3<&-

ready=false
planned=true
[[ $auto_detect != 1 ]] || planned=false
tunnel_seen_at=0
traffic_at=-1
while kill -0 "$vpn_pid" 2>/dev/null; do
    [[ ! -e linux-stop ]] || exit 0
    if [[ -n $dns_pid ]] && ! kill -0 "$dns_pid" 2>/dev/null; then
        echo "The split DNS relay stopped unexpectedly." >&2
        exit 1
    fi
    if [[ $ready == false && -n $(ip -n "$namespace" -o -4 addr show dev "$vpn_path" scope global 2>/dev/null) ]]; then
        if [[ $kind == openvpn ]]; then
            # The line names the server that answered: its address stays out of any full tunnel.
            address=$(sed -n 's/^# OpenVPN ready //p' "$resolv_file")
            if [[ ! $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                sleep .25
                continue
            fi
            gateway_ip=$address
        fi
        if (( tunnel_seen_at == 0 )); then tunnel_seen_at=$SECONDS; fi
        if [[ $planned == false ]]; then
            # OpenFortiVPN sets routes, then DNS, right after the interface comes up: once the
            # nameserver line exists the routes are complete. Gateways without DNS get a short grace.
            if [[ $kind == openvpn ]] || grep -q '^nameserver' "$resolv_file" || (( SECONDS - tunnel_seen_at >= 2 )); then
                report_detection
                wait_for_plan
                if [[ -e plan-ready ]]; then
                    load_plan
                    planned=true
                    tunnel_seen_at=$SECONDS
                fi
            fi
            sleep .25
            continue
        fi
        # DNS servers must be reachable. Planned ranges get a short grace for late routes; after
        # it, the routed ones are published and the rest reported (a learned range can go stale).
        dns_routed=true
        for server in "${dns_servers[@]}"; do
            routed_by_tunnel "$server" || { dns_routed=false; break; }
        done
        routed_count=0
        for pair in "${plan_pairs[@]}"; do
            if routed_by_tunnel "${pair%% *}"; then routed_count=$((routed_count + 1)); fi
        done
        waited=$((SECONDS - tunnel_seen_at))
        if [[ $dns_routed == true ]] && (( routed_count == ${#plan_pairs[@]} ||
                (waited >= 4 && (routed_count > 0 || ${#plan_pairs[@]} == 0 || ${#dns_servers[@]} > 0)) )); then
            if [[ -n $dns_address ]]; then
                ip -n "$namespace" addr add "$dns_address" dev lo
                ip netns exec "$namespace" python3 ./dns.py 8>&- &
                dns_pid=$!
                for attempt in {1..30}; do
                    [[ ! -e dns-ready ]] || break
                    kill -0 "$dns_pid" 2>/dev/null || break
                    sleep .1
                done
                [[ -e dns-ready ]] || { echo "Could not start the split DNS relay." >&2; exit 1; }
                publish_dns
            fi
            chain_start
            apply_routes
            # Windows keeps the gateway outside any full tunnel, including another profile's.
            printf '%s\n' "$gateway_ip" > gateway-ip.txt
            printf '%s\n' "$wsl_address" > linux-ready.tmp
            mv -f -- linux-ready.tmp linux-ready.txt
            ready=true
            echo "VPN relay is ready. Use the desktop app to disconnect."
        elif (( SECONDS - tunnel_seen_at >= 15 )); then
            echo "The VPN connected without routing a planned network or DNS server through the tunnel." >&2
            exit 1
        fi
    fi
    if [[ $ready == true ]]; then
        # Traffic counters, once a second, for the app's graphs. Everything Windows exchanges with
        # this VPN crosses the relay veth: what its WSL end receives is download, what it sends is
        # upload. Builtins only (read, printf): no process per sample.
        if (( SECONDS != traffic_at )); then
            traffic_at=$SECONDS
            if read -r received < "/sys/class/net/$host_link/statistics/rx_bytes" &&
                read -r sent < "/sys/class/net/$host_link/statistics/tx_bytes"; then
                printf '%s %s %s\n' "$EPOCHREALTIME" "$received" "$sent" > traffic.txt
            fi
        fi
        # The app re-plans while connected (learned merges, conflicts with other VPNs). It writes
        # routes.tsv and request.json, then plan-update with a version this side acknowledges.
        if [[ -e plan-update ]]; then
            version=$(head -c 32 plan-update | tr -dc '0-9')
            rm -f -- plan-update
            if read_routes; then
                apply_routes
            fi
            printf '%s\n' "$version" > linux-plan.tmp && mv -f -- linux-plan.tmp linux-plan.txt
        fi
        if [[ -n $learn_pid ]] && ! kill -0 "$learn_pid" 2>/dev/null; then
            echo "The route learner stopped unexpectedly." >&2
            learn_pid=""
        fi
        # The app writes keep-alive.txt when the setting changes while connected.
        if [[ -f keep-alive.txt ]]; then
            wanted_keep_alive=$(head -c 4 keep-alive.txt | tr -dc '01')
            if [[ $wanted_keep_alive =~ ^[01]$ && $wanted_keep_alive != "$keep_alive" ]]; then
                keep_alive=$wanted_keep_alive
                keep_alive_at=0
                if [[ $keep_alive == 1 ]]; then echo "Keep alive on."; else echo "Keep alive off."; fi
            fi
        fi
        if [[ $keep_alive == 1 ]] && (( SECONDS - keep_alive_at >= keep_alive_every )); then
            keep_alive_at=$SECONDS
            keep_alive_ping
        fi
        if [[ -f tunnel-mode.txt ]]; then
            apply_mode "$(head -c 16 tunnel-mode.txt | tr -d '[:space:]')"
        else
            apply_mode split
        fi
    fi
    sleep .25
done

exit_status=0
wait "$vpn_pid" || exit_status=$?
vpn_pid=""
if [[ $ready == false ]]; then
    echo "The VPN connection ended before the planned networks were routed." >&2
    (( exit_status != 0 )) || exit_status=1
fi
exit "$exit_status"
