#!/usr/bin/env bash
# lib/tcp_monitor.sh — Task 2: TCP connection count monitor
# Args: $1=AUTOBLOCK(0|1)  $2=TARGET  $3=LOG_FILE  $4=INTERVAL  $5=THRESHOLD

set -uo pipefail

[[ -v SCCS_ROOT ]] || SCCS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${SCCS_ROOT}/lib/logging.sh"
set +e

AUTOBLOCK="${1:-0}"
TARGET="${2:-all}"
export LOG_FILE="${3:-}"
INTERVAL="${4:-5}"
THRESHOLD="${5:-5}"
export VERBOSE="${VERBOSE:-0}"

readonly BLACKLIST="${SCCS_ROOT}/conf/ip_blacklist.conf"

block_ip() {
    local ip="$1"
    local reason="${2:-suspicious TCP activity}"
    if ! grep -qxF "$ip" "${BLACKLIST}" 2>/dev/null; then
        echo "$ip" >> "${BLACKLIST}"
        log_error "[TCP-MONITOR] IP ${ip} added to blacklist"
    fi
    if [[ "$AUTOBLOCK" == "1" ]]; then
        local ipt="iptables"
        [[ "$ip" =~ : ]] && ipt="ip6tables"
        if ! "$ipt" -C INPUT -s "$ip" -j DROP 2>/dev/null; then
            "$ipt" -I INPUT -s "$ip" -j DROP 2>/dev/null && \
                log_error "[TCP-MONITOR] ${ipt} DROP rule added for ${ip}" || \
                log_error "[TCP-MONITOR] Failed to add ${ipt} rule for ${ip}"
        fi
        log_blacklist "IP" "$ip" "$reason" "BLOCKED (${ipt} DROP)"
    else
        log_error "[ACTION-REQUIRED] Manual block recommended for ${ip}"
        log_blacklist "IP" "$ip" "$reason" "FLAGGED (autoblock off)"
    fi
}

log_info "[TCP-MONITOR] Starting — threshold=${THRESHOLD} connections/IP, poll every ${INTERVAL}s"

while true; do
    # Count ESTABLISHED connections per remote IP
    ss -tn 2>/dev/null | awk '$1 == "ESTAB" {
        peer = $5
        if (peer ~ /^\[/) {          # IPv6: [addr]:port
            sub(/\]:.*$/, "", peer)
            sub(/^\[/, "", peer)
        } else {                      # IPv4: addr:port
            sub(/:[0-9]+$/, "", peer)
        }
        if (peer != "") count[peer]++
    }
    END { for (ip in count) print count[ip], ip }' | \
    while read -r conn_count ip; do
        [[ -z "$ip" ]] && continue
        [[ "$ip" == "127.0.0.1" || "$ip" == "::1" ]] && continue
        [[ "$TARGET" != "all" && "$ip" != "$TARGET" ]] && continue

        if (( conn_count > THRESHOLD )); then
            if is_whitelisted_global "$ip"; then
                log_info "[TCP-MONITOR] IP ${ip} is whitelisted — skipping flag"
            else
                log_error "[TCP-ALERT] ${ip} has ${conn_count} established connections (threshold=${THRESHOLD}) — FLAGGED"
                block_ip "$ip" "suspicious TCP: ${conn_count} established connections (threshold=${THRESHOLD})"
            fi
        fi
    done

    sleep "${INTERVAL}"
done
