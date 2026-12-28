#!/bin/bash

# The remaining arguments after the optional --session-dir pair are VPN DNS servers.
if [[ ${1:-} == --session-dir && $# -lt 3 || $# -eq 0 ]]; then
    echo "Pass at least one VPN DNS server address." >&2
    exit 1
fi
exec bash "$(dirname -- "$0")/forti_tunnel.sh" "$@"
