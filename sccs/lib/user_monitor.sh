#!/usr/bin/env bash
# lib/user_monitor.sh — Task 4: Real-time connected user whitelist enforcer
# Args: $1=AUTOBLOCK(0|1)  $2=TARGET  $3=LOG_FILE  $4=INTERVAL
# Real-time mode: inotify on /var/run/utmp (fires on every login/logout)
# Fallback mode: polls 'who' every INTERVAL seconds

set -uo pipefail

[[ -v SCCS_ROOT ]] || SCCS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${SCCS_ROOT}/lib/logging.sh"
set +e

AUTOBLOCK="${1:-0}"
TARGET="${2:-all}"
export LOG_FILE="${3:-}"
INTERVAL="${4:-5}"
export VERBOSE="${VERBOSE:-0}"

readonly WHITELIST="${SCCS_ROOT}/conf/whitelist.conf"
readonly BLACKLIST="${SCCS_ROOT}/conf/ip_blacklist.conf"
readonly PREV_SNAP="${SCCS_ROOT}/var/.seen_users"
readonly CUR_SNAP="${SCCS_ROOT}/var/.seen_users.current"

> "${PREV_SNAP}"

is_whitelisted() { grep -qxF "$1" "${WHITELIST}" 2>/dev/null; }

cycle=0

run_user_check() {
    who 2>/dev/null | awk '{
        user=$1; tty=$2;
        from="";
        for(i=3;i<=NF;i++) {
            if ($i ~ /\(.*\)/) {
                gsub(/[()]/, "", $i);
                from=$i;
            }
        }
        print user ":" tty ":" from
    }' | sort > "${CUR_SNAP}"

    # New logins: in current but not in previous
    while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue

        username="${entry%%:*}"
        rest="${entry#*:}"
        tty="${rest%%:*}"
        from_ip="${rest#*:}"

        if [[ "$TARGET" != "all" && "$TARGET" != "$username" ]]; then
            continue
        fi

        if is_whitelisted "$username" || is_whitelisted_global "$username"; then
            log_info "[USER-MONITOR] ${username} logged in from ${from_ip:-local} on ${tty} — AUTHORIZED"
        else
            log_error "[USER-ALERT] UNAUTHORIZED login: ${username} from ${from_ip:-local} on ${tty}"

            if [[ -n "$from_ip" && "$from_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                if ! grep -qxF "$from_ip" "${BLACKLIST}" 2>/dev/null; then
                    echo "$from_ip" >> "${BLACKLIST}"
                    log_error "[USER-MONITOR] IP ${from_ip} added to blacklist"
                fi
            fi

            if [[ "$AUTOBLOCK" == "1" ]]; then
                pkill -KILL -u "${username}" 2>/dev/null && \
                    log_info "[USER-MONITOR] Session for ${username} terminated (pkill -KILL)" || \
                    log_error "[USER-MONITOR] Failed to kill sessions for ${username}"
                log_blacklist "USER" "$username" "unauthorized login from ${from_ip:-local} on ${tty}" "BLOCKED (session killed)"
            else
                log_error "[ACTION-REQUIRED] Manual review required for unauthorized user: ${username}"
                log_blacklist "USER" "$username" "unauthorized login from ${from_ip:-local} on ${tty}" "FLAGGED (autoblock off)"
            fi
        fi

    done < <(comm -23 "${CUR_SNAP}" "${PREV_SNAP}" 2>/dev/null)

    # Disappeared sessions
    while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue
        username="${entry%%:*}"
        rest="${entry#*:}"
        tty="${rest%%:*}"

        if [[ "$TARGET" != "all" && "$TARGET" != "$username" ]]; then
            continue
        fi

        if ! is_whitelisted "$username"; then
            log_info "[USER-MONITOR] Unauthorized session for ${username} on ${tty} ended"
        fi
    done < <(comm -23 "${PREV_SNAP}" "${CUR_SNAP}" 2>/dev/null)

    cp "${CUR_SNAP}" "${PREV_SNAP}"
    (( cycle++ )) || true

    if (( cycle % 10 == 0 )); then
        while IFS= read -r uid0_user; do
            [[ -z "$uid0_user" ]] && continue
            [[ "$uid0_user" != "root" ]] && \
                log_error "[CRITICAL] UID-0 privilege escalation detected: ${uid0_user} has UID 0!"
        done < <(awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null)

        while IFS=: read -r connected_user _; do
            [[ -z "$connected_user" ]] && continue
            local last_entry
            last_entry="$(last "$connected_user" 2>/dev/null | head -1)"
            [[ -n "$last_entry" ]] && log_info "[USER-MONITOR] last(${connected_user}): ${last_entry}"
        done < "${CUR_SNAP}"

        log_info "[USER-MONITOR] Privilege escalation check complete (cycle=${cycle})"
    fi
}

# ── Main ──────────────────────────────────────────────────────────────────────

# Initial check before entering event loop
run_user_check

if [[ -e /var/run/utmp ]] && command -v inotifywait &>/dev/null; then
    log_info "[USER-MONITOR] Real-time mode — watching /var/run/utmp via inotify"
    inotifywait -m -q -e modify,create /var/run/utmp 2>/dev/null | while IFS= read -r _; do
        run_user_check
    done
else
    log_info "[USER-MONITOR] Polling mode — interval=${INTERVAL}s (install inotify-tools for real-time)"
    while true; do
        sleep "${INTERVAL}"
        run_user_check
    done
fi
