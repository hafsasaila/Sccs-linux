#!/usr/bin/env bash
# lib/bruteforce.sh — Task 1: Real-time SSH brute-force detection
# Args: $1=AUTOBLOCK(0|1)  $2=TARGET  $3=LOG_FILE  $4=INTERVAL  $5=THRESHOLD
# Real-time mechanism: tail -F /var/log/auth.log blocking read loop

set -uo pipefail

[[ -v SCCS_ROOT ]] || SCCS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${SCCS_ROOT}/lib/logging.sh"
set +e  # logging.sh enables -e; bruteforce must survive individual command failures

AUTOBLOCK="${1:-0}"
TARGET="${2:-all}"
export LOG_FILE="${3:-}"
INTERVAL="${4:-5}"
THRESHOLD="${5:-5}"
export VERBOSE="${VERBOSE:-0}"

readonly BLACKLIST="${SCCS_ROOT}/conf/ip_blacklist.conf"
readonly WHITELIST="${SCCS_ROOT}/conf/whitelist.conf"
readonly BF_COUNTS="${SCCS_ROOT}/var/.bf_counts"

# In-memory state: IP -> space-separated epoch timestamps of failures
declare -A ip_timestamps

# block_ip <ip> <reason> — adds to blacklist and optionally fires iptables
block_ip() {
    local ip="$1"
    local reason="${2:-suspicious activity}"

    # Skip whitelisted IPs
    if grep -qxF "$ip" "${WHITELIST}" 2>/dev/null; then
        log_info "[BRUTEFORCE] IP ${ip} is whitelisted — skipping block"
        return
    fi

    # Add to blacklist file if not already present
    if ! grep -qxF "$ip" "${BLACKLIST}" 2>/dev/null; then
        echo "$ip" >> "${BLACKLIST}"
        log_error "[BRUTEFORCE] IP ${ip} added to blacklist"
    fi

    if [[ "$AUTOBLOCK" == "1" ]]; then
        local ipt="iptables"
        [[ "$ip" =~ : ]] && ipt="ip6tables"
        if "$ipt" -C INPUT -s "$ip" -j DROP 2>/dev/null; then
            : # rule already exists
        else
            if "$ipt" -I INPUT -s "$ip" -j DROP 2>/dev/null; then
                log_error "[BRUTEFORCE] ${ipt} DROP rule added for ${ip}"
            else
                log_error "[BRUTEFORCE] Failed to add ${ipt} rule for ${ip}"
            fi
        fi
        log_blacklist "IP" "$ip" "$reason" "BLOCKED (${ipt} DROP)"
    else
        log_error "[ACTION-REQUIRED] Manual block recommended for ${ip}"
        log_blacklist "IP" "$ip" "$reason" "FLAGGED (autoblock off)"
    fi
}

# check_distributed_attack — looks for coordinated brute-force
# (>3 unique IPs each having >=2 attempts within last 60 seconds)
check_distributed_attack() {
    local now
    now="$(date +%s)"
    local cutoff=$(( now - 60 ))
    local active_ips=0

    for ip in "${!ip_timestamps[@]}"; do
        local count=0
        for ts in ${ip_timestamps[$ip]}; do
            if (( ts >= cutoff )); then
                (( count++ )) || true
            fi
        done
        if (( count >= 2 )); then
            (( active_ips++ )) || true
        fi
    done

    if (( active_ips > 3 )); then
        log_error "[DISTRIB-BRUTE-FORCE] Coordinated attack detected from ${active_ips} source IPs"
    fi
}

# Record a failure for an IP and check threshold
record_failure() {
    local ip="$1"
    local now
    now="$(date +%s)"
    local cutoff=$(( now - 60 ))

    # Prune timestamps older than 60 seconds
    local fresh_ts=()
    for ts in ${ip_timestamps[$ip]:-}; do
        if (( ts >= cutoff )); then
            fresh_ts+=("$ts")
        fi
    done
    fresh_ts+=("$now")
    ip_timestamps[$ip]="${fresh_ts[*]}"

    local count
    count=$(echo "${ip_timestamps[$ip]}" | wc -w)

    log_info "[BRUTEFORCE] IP ${ip} — ${count} failed attempt(s) in last 60s (threshold=${THRESHOLD})"

    if (( count >= THRESHOLD )); then
        if is_whitelisted_global "$ip"; then
            log_info "[BRUTEFORCE] IP ${ip} is whitelisted — skipping flag"
        else
            log_error "[BRUTE-FORCE ALERT] IP ${ip} has ${count} failed attempts — FLAGGED"
            block_ip "$ip" "brute-force: ${count} failed SSH attempts in 60s"
        fi
    fi

    # Persist counts for thread_runner visibility
    echo "${ip}:${count}" >> "${BF_COUNTS}.tmp" 2>/dev/null || true

    check_distributed_attack
}

# Main: auth.log is the standard location; fall back to journal if missing
AUTH_LOG="/var/log/auth.log"
if [[ ! -f "$AUTH_LOG" ]]; then
    AUTH_LOG="/var/log/secure"
fi
if [[ ! -f "$AUTH_LOG" ]]; then
    log_error "[BRUTEFORCE] Cannot find auth log (/var/log/auth.log or /var/log/secure)"
    exit 1
fi

> "${BF_COUNTS}" 2>/dev/null || true

log_info "[BRUTEFORCE] Starting real-time SSH monitor on ${AUTH_LOG} (threshold=${THRESHOLD})"

# tail -F: follow file as it grows, even across log rotations
tail -F "${AUTH_LOG}" 2>/dev/null | while IFS= read -r line; do

    # Extract source IP from failed login lines
    # Matches both syslog ("May 13 ...") and journald ("2026-05-13T...") formats
    local_ip=""
    local_user=""

    if [[ "$line" =~ "Failed password" ]] || [[ "$line" =~ "Invalid user" ]]; then
        # Extract IP — matches both IPv4 and IPv6 (the token between "from " and " port")
        local_ip="$(echo "$line" | grep -oP '(?<=from )\S+(?= port)' | head -1)"
        # Fallback: grab anything after "from " if " port" isn't present
        if [[ -z "$local_ip" ]]; then
            local_ip="$(echo "$line" | grep -oP '(?<=from )\S+' | head -1)"
        fi

        # Extract attempted username
        if [[ "$line" =~ "Failed password for invalid user " ]]; then
            local_user="$(echo "$line" | grep -oP '(?<=Failed password for invalid user )\S+')"
        elif [[ "$line" =~ "Failed password for " ]]; then
            local_user="$(echo "$line" | grep -oP '(?<=Failed password for )\S+')"
        elif [[ "$line" =~ "Invalid user " ]]; then
            local_user="$(echo "$line" | grep -oP '(?<=Invalid user )\S+')"
        fi

        [[ -z "$local_ip" ]] && continue

        # Apply target filter
        if [[ "$TARGET" != "all" ]]; then
            if [[ "$TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$TARGET" =~ : ]]; then
                # Target is an IP (v4 or v6) — only process if it matches
                [[ "$local_ip" != "$TARGET" ]] && continue
            else
                # Target is a username — only process if it matches
                [[ "$local_user" != "$TARGET" ]] && continue
            fi
        fi

        record_failure "$local_ip"

    elif [[ "$line" =~ "Accepted password" ]] || [[ "$line" =~ "Accepted publickey" ]]; then
        # Successful login — reset failure counter for that IP
        local_ip="$(echo "$line" | grep -oP '(?<=from )\S+(?= port)' | head -1)"
        if [[ -z "$local_ip" ]]; then
            local_ip="$(echo "$line" | grep -oP '(?<=from )\S+' | head -1)"
        fi
        if [[ -n "$local_ip" ]] && [[ -n "${ip_timestamps[$local_ip]:-}" ]]; then
            unset "ip_timestamps[$local_ip]"
            log_info "[BRUTEFORCE] Successful login from ${local_ip} — counter reset"
        fi
    fi

done
