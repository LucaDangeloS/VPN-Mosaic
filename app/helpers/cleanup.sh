#!/bin/bash
# Removes WSL objects left behind by managed sessions that are no longer running: their namespace,
# relay link, published routes, full-tunnel policy routing, transport NAT and temporary files.
# A slot is touched only when nothing owns it: its locks are free, no process runs inside its
# namespaces and no session.sh for it is alive. Run as root; prints one line per cleaned slot.
#
# Slots are vpn1 to vpn250 (planner::Profile); session.sh derives the same names and addresses.
# Pre-0.3 links can still own the shared routes and policy tables for slots 1 and 2.
set -uo pipefail

runtime=/run/vpnrelay-desktop
install -d -m 0700 "$runtime"
max=250

declare -A slots=()
add_slot() {
    [[ $1 =~ ^[1-9][0-9]{0,2}$ ]] && (( $1 <= max )) && slots[$1]=1
    return 0
}
# A slot with anything left: a namespace, a relay link, a lock or state file, or a policy rule.
slot_of_name() {
    [[ $1 == vpn* ]] && add_slot "${1#vpn}"
    return 0
}
while read -r name _; do
    [[ $name == vpnrelay-* ]] && slot_of_name "${name#vpnrelay-}"
done < <(ip netns list 2>/dev/null)
while read -r link; do
    case $link in
        vr*-host) link=${link#vr}; add_slot "${link%-host}" ;;
    esac
done < <(ip -o link show 2>/dev/null | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }')
for file in "$runtime"/vpnrelay-*.lock "$runtime"/vpnrelay-*.active "$runtime"/relay-*; do
    [[ -e $file ]] || continue
    name=${file##*/}
    name=${name#vpnrelay-}
    name=${name#relay-}
    slot_of_name "${name%%.*}"
done
# session.sh's full-tunnel pair: priority T "lookup main suppress_prefixlength 0" and priority
# T+1 "lookup T", with T = 21000 + 10·slot. Rules of other software are never ours.
ours_rule() {  # priority table
    local rule
    rule=$(ip rule show priority "$1" 2>/dev/null)
    if (( $1 == $2 )); then
        [[ -n $rule && $rule == *"lookup main suppress_prefixlength 0"* ]]
    else
        [[ -n $rule && " $rule " == *" lookup $2 "* ]]
    fi
}
while read -r priority; do
    [[ $priority =~ ^[0-9]+$ ]] || continue
    table=$(( priority - 1 ))
    if (( priority % 10 == 1 && table >= 21010 && table <= 21000 + max * 10 )) && ours_rule "$priority" "$table"; then
        add_slot $(( (table - 21000) / 10 ))
    fi
done < <(ip rule show 2>/dev/null | awk -F: '{ print $1 }')

for slot in $(printf '%s\n' "${!slots[@]}" | sort -n); do
    case $slot in
        1) ip link show vra-host >/dev/null 2>&1 && continue ;;
        2) ip link show vrp-host >/dev/null 2>&1 && continue ;;
    esac
    name=vpn$slot
    host_link=vr$slot-host
    namespace=vpnrelay-$name
    offset=$(( (slot - 1) * 4 ))
    peer=169.254.$((231 + offset / 256)).$((offset % 256 + 2))
    table=$((21000 + slot * 10))

    # Hold the slot lock until cleanup finishes.
    exec {fd}>"$runtime/$namespace.lock"
    if ! flock -n "$fd" || [[ -n $(ip netns pids "$namespace" 2>/dev/null) ]] ||
        pgrep -f "session\.sh $name\$" >/dev/null; then
        exec {fd}>&-
        continue
    fi

    cleaned=()
    for priority in $((table + 1)) "$table"; do
        if ours_rule "$priority" "$table"; then
            ip rule del priority "$priority" && cleaned+=("rule $priority")
        fi
    done
    if [[ -n $(ip route show table "$table" 2>/dev/null) ]]; then
        ip route flush table "$table" && cleaned+=("table $table")
    fi
    while read -r destination; do
        [[ -n $destination ]] || continue
        ip route del "$destination" via "$peer" dev "$host_link" && cleaned+=("route $destination")
    done < <(ip -4 route show dev "$host_link" 2>/dev/null | awk '/ via / {print $1}')
    while read -r rule; do
        [[ -n $rule ]] || continue
        # shellcheck disable=SC2086 # the rule is iptables -S output, split into its arguments
        iptables -w 2 -t nat ${rule/#-A /-D } && cleaned+=("NAT rule")
    done < <(iptables -w 2 -t nat -S POSTROUTING 2>/dev/null | grep -F -- "-s $peer/32")
    if ip link show "$host_link" >/dev/null 2>&1; then
        ip link del "$host_link" && cleaned+=("link $host_link")
    fi
    if ip netns list | grep -q "^$namespace\b"; then
        ip netns del "$namespace" && cleaned+=("namespace $namespace")
    fi
    if compgen -G "$runtime/$namespace.*.*" >/dev/null; then
        rm -rf -- "$runtime/$namespace".hosts.* "$runtime/$namespace".resolv.* "$runtime/$namespace".ca.* &&
            cleaned+=("temporary files")
    fi
    (
        flock 9
        if [[ -e $runtime/$namespace.active ]]; then
            rm -f -- "$runtime/$namespace.active"
            if ! compgen -G "$runtime/*.active" >/dev/null && [[ -f $runtime/original-forwarding ]]; then
                sysctl -qw "net.ipv4.ip_forward=$(cat "$runtime/original-forwarding")"
                rm -f -- "$runtime/original-forwarding"
            fi
            echo "forwarding"
        fi
    ) 9>"$runtime/forwarding.lock" | grep -q forwarding && cleaned+=("forwarding state")
    rm -f -- "$runtime/relay-$name"
    # The DNS chain serves live sessions only.
    (
        flock 9
        compgen -G "$runtime/*.active" >/dev/null && exit 0
        pid=$(cat "$runtime/chain.pid" 2>/dev/null || true)
        [[ $pid =~ ^[0-9]+$ ]] || exit 0
        kill -TERM "$pid" 2>/dev/null
        rm -f -- "$runtime/chain.pid" "$runtime/chain-ready"
        echo "chain"
    ) 9>"$runtime/chain.lock" | grep -q chain && cleaned+=("DNS chain")
    exec {fd}>&-
    if (( ${#cleaned[@]} > 0 )); then
        printf 'vpn%s: %s\n' "$slot" "$(IFS=,; echo "${cleaned[*]}" | sed 's/,/, /g')"
    fi
done
