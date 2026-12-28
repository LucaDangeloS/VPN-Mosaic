#!/bin/bash
set -euo pipefail

vpn_interface="vpnrelay0"
session_dir=""
if [[ ${1:-} == --session-dir ]]; then
    session_dir=${2:-}
    if [[ ! $session_dir =~ ^/tmp/vpnrelay\.[[:alnum:]]{8}$ || ! -d $session_dir ]]; then
        echo "Invalid VPNRelay session directory." >&2
        exit 1
    fi
fi

publish_status() {
    [[ -n $session_dir ]] || return 0
    local status_temp
    status_temp=$(mktemp "$session_dir/.status.XXXXXXXX") || return
    chmod 0644 "$status_temp" &&
        printf '%s\n' "$@" > "$status_temp" &&
        mv -fT -- "$status_temp" "$session_dir/status"
}

if (( EUID != 0 )); then
    if sudo -- bash "$0" "$@"; then
        exit 0
    else
        vpn_status=$?
        if [[ -n $session_dir && ! -e $session_dir/stop ]]; then
            # This also handles a failed sudo prompt before the root script starts.
            if [[ -f $session_dir/status && $(head -n 1 "$session_dir/status" 2>/dev/null) != failed ]]; then
                publish_status failed "$vpn_status" || true
            fi
            if [[ -t 0 ]]; then
                read -r -p "VPN ended with exit code $vpn_status. Press Enter to close..." || true
            fi
        fi
        exit "$vpn_status"
    fi
fi

if [[ -n $session_dir ]]; then
    shift 2
fi
dns_servers=("$@")

vpn_pid=""
original_forwarding=""
nat_added=false
dns_backup_dir=""
dns_applied=false
cleanup() {
    local status=$?
    if [[ -n $vpn_pid ]]; then
        kill -TERM "$vpn_pid" 2>/dev/null || true
        wait "$vpn_pid" 2>/dev/null || true
    fi

    if [[ $dns_applied == true ]]; then
        if [[ -e "$dns_backup_dir/original" || -L "$dns_backup_dir/original" ]]; then
            mv -fT -- "$dns_backup_dir/original" /etc/resolv.conf || status=1
        else
            rm -f -- /etc/resolv.conf || status=1
        fi
    fi
    if [[ -n $dns_backup_dir && ! -e "$dns_backup_dir/original" && ! -L "$dns_backup_dir/original" ]]; then
        rm -f -- "$dns_backup_dir/new"
        rmdir -- "$dns_backup_dir"
    fi
    if [[ $nat_added == true ]]; then
        iptables -w -t nat -D POSTROUTING -o "$vpn_interface" -j MASQUERADE || status=1
    fi
    if [[ $original_forwarding == 0 ]]; then
        sysctl -qw net.ipv4.ip_forward=0 || status=1
    fi

    if (( status == 0 )); then
        publish_status closed
    else
        publish_status failed "$status"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

stop_requested() {
    [[ -n $session_dir && -e $session_dir/stop ]]
}

if stop_requested; then
    exit 0
fi
for dependency in openfortivpn ip iptables sysctl flock; do
    if ! command -v "$dependency" >/dev/null; then
        echo "Required WSL command not found: $dependency" >&2
        exit 1
    fi
done

config=/etc/openfortivpn/config
if ! grep -Eq '^[[:space:]]*host[[:space:]]*=[[:space:]]*[^#[:space:]]' "$config" 2>/dev/null ||
    ! grep -Eq '^[[:space:]]*trusted-cert[[:space:]]*=[[:space:]]*[[:xdigit:]]{64}[[:space:]]*$' "$config"; then
    echo "Set the gateway host and its approved SHA-256 fingerprint in $config." >&2
    exit 1
fi

octet='(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
for server in "${dns_servers[@]}"; do
    if [[ ! $server =~ ^$octet\.$octet\.$octet\.$octet$ ]]; then
        echo "VPN DNS servers must be IPv4 addresses." >&2
        exit 1
    fi
done

exec 9>/run/lock/vpnrelay.lock
if ! flock -n 9 || ip link show dev "$vpn_interface" >/dev/null 2>&1; then
    echo "A VPNRelay tunnel is already running in WSL." >&2
    exit 1
fi

wsl_ip=""
if [[ -n $session_dir ]]; then
    # Look up the WSL source address before OpenFortiVPN changes Linux routes.
    route_lookup=$(ip -4 route get 1.1.1.1)
    if [[ $route_lookup =~ [[:space:]]src[[:space:]]+([0-9.]+) ]]; then
        wsl_ip=${BASH_REMATCH[1]}
    else
        echo "Could not determine the pre-tunnel WSL IPv4 address." >&2
        exit 1
    fi
fi

vpn_args=(
    "--config=$config"
    # Prompt for a token code when FortiGate offers FortiToken Mobile push.
    --no-ftm-push
    --set-routes=1
    "--pppd-ifname=$vpn_interface"
)
if ! grep -Eq '^[[:space:]]*username[[:space:]]*=[[:space:]]*[^#[:space:]]' "$config"; then
    if ! read -r -p "VPN username: " vpn_user || [[ -z ${vpn_user//[[:space:]]/} ]]; then
        echo "A VPN username is required." >&2
        exit 1
    fi
    vpn_args+=(--username="$vpn_user")
fi
if (( ${#dns_servers[@]} > 0 )); then
    vpn_args+=(--set-dns=0 --pppd-use-peerdns=0)
fi
if stop_requested; then
    exit 0
fi

echo "[*] Connecting to VPN..."
# Preserve terminal input for the client's password and MFA prompts.
exec 3<&0
openfortivpn "${vpn_args[@]}" <&3 3<&- 9>&- &
vpn_pid=$!
exec 3<&-

ready=false
while kill -0 "$vpn_pid" 2>/dev/null; do
    if stop_requested; then
        exit 0
    fi
    if [[ $ready == false && -n $(ip -o -4 addr show dev "$vpn_interface" scope global 2>/dev/null) ]]; then
        original_forwarding=$(sysctl -n net.ipv4.ip_forward)
        if [[ $original_forwarding == 0 ]]; then
            sysctl -qw net.ipv4.ip_forward=1
        fi
        iptables -w -t nat -A POSTROUTING -o "$vpn_interface" -j MASQUERADE
        nat_added=true

        if (( ${#dns_servers[@]} > 0 )); then
            # Replace and later restore the resolver entry itself, including WSL symlinks.
            dns_backup_dir=$(mktemp -d /etc/.vpnrelay.XXXXXXXX)
            printf 'nameserver %s\n' "${dns_servers[@]}" > "$dns_backup_dir/new"
            chmod 0644 "$dns_backup_dir/new"
            if [[ -e /etc/resolv.conf || -L /etc/resolv.conf ]]; then
                cp -a -- /etc/resolv.conf "$dns_backup_dir/original"
            fi
            if ! mv -fT -- "$dns_backup_dir/new" /etc/resolv.conf; then
                rm -f -- "$dns_backup_dir/original"
                exit 1
            fi
            dns_applied=true
        fi

        publish_status ready "$wsl_ip" "${dns_servers[@]}"
        ready=true
        echo "[+] VPN relay is ready."
    fi
    sleep 1
done

vpn_status=0
wait "$vpn_pid" || vpn_status=$?
vpn_pid=""
if (( vpn_status == 0 )) && [[ $ready == false ]]; then
    echo "OpenFortiVPN exited before the tunnel was ready." >&2
    vpn_status=1
fi
exit "$vpn_status"
