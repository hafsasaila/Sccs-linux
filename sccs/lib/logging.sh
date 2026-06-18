#!/usr/bin/env bash
# lib/logging.sh — SCCS structured logging library
# Consumed globals: LOG_FILE (optional), VERBOSE (optional, default 0)

set -euo pipefail

# Ensure VERBOSE has a default
: "${VERBOSE:=0}"

# _log_emit <level> <message>
# Writes a formatted log line to LOG_FILE (if set) and terminal.
# When VERBOSE=0, INFOS lines are suppressed from terminal but still written to file.
# ERROR lines always print to stderr regardless of VERBOSE.
_log_emit() {
    local level="$1"
    local msg="$2"
    local ts
    ts="$(date '+%Y-%m-%d-%H-%M-%S')"
    local line="${ts} : ${USER:-root} : ${level} : ${msg}"

    if [[ -n "${LOG_FILE:-}" ]]; then
        if [[ "$level" == "ERROR" ]]; then
            echo "$line" | tee -a "$LOG_FILE" >&2
        elif [[ "${VERBOSE}" == "1" ]]; then
            echo "$line" | tee -a "$LOG_FILE"
        else
            echo "$line" >> "$LOG_FILE"
        fi
    else
        # No log file configured — write to appropriate fd
        if [[ "$level" == "ERROR" ]]; then
            echo "$line" >&2
        elif [[ "${VERBOSE}" == "1" ]]; then
            echo "$line"
        fi
    fi
}

# log_info <message>
log_info() {
    _log_emit "INFOS" "$*"
}

# log_error <message>
log_error() {
    _log_emit "ERROR" "$*"
}

# log_blacklist <type> <value> <reason> <action>
# Appends one entry to blacklist.txt (same dir as history.log) and prints to terminal.
# type   : IP or USER
# value  : the IP address or username
# reason : why it was flagged (e.g. "brute-force: 7 failed SSH attempts")
# action : "BLOCKED (iptables DROP)" or "FLAGGED (autoblock off)"
log_blacklist() {
    local type="$1" value="$2" reason="$3" action="$4"
    local ts
    ts="$(date '+%Y-%m-%d-%H-%M-%S')"
    local line="${ts} | ${type} | ${value} | ${reason} | ${action}"

    local bl_file
    if [[ -n "${LOG_FILE:-}" ]]; then
        bl_file="$(dirname "${LOG_FILE}")/blacklist.txt"
    else
        bl_file="/var/log/sccs/blacklist.txt"
    fi

    echo "$line" >> "$bl_file" 2>/dev/null || true
    echo "${ts} : ${USER:-root} : BLACKLIST : ${line}"
}

# ensure_log_dir <dir>
# Creates the log directory if it does not exist.
# Exits with code 103 on failure.
# Also creates whitelist.txt with a header if it does not exist yet.
ensure_log_dir() {
    local dir="$1"
    if [[ ! -d "$dir" ]]; then
        mkdir -p "$dir" 2>/dev/null || {
            echo "$(date '+%Y-%m-%d-%H-%M-%S') : ${USER:-root} : ERROR : Cannot create log directory: $dir" >&2
            exit 103
        }
    fi
    if [[ ! -w "$dir" ]]; then
        echo "$(date '+%Y-%m-%d-%H-%M-%S') : ${USER:-root} : ERROR : Log directory not writable: $dir" >&2
        exit 103
    fi
    local wl="${dir}/whitelist.txt"
    if [[ ! -f "$wl" ]]; then
        {
            echo "# SCCS whitelist — trusted IPs and usernames (one per line)"
            echo "# Lines starting with # are ignored."
            echo "# IPv4 (e.g. 192.168.1.1), IPv6 (e.g. ::1), or usernames (e.g. root)"
        } > "$wl" 2>/dev/null || true
    fi
}

# _wl_file — resolve the path to whitelist.txt
_wl_file() {
    if [[ -n "${LOG_FILE:-}" ]]; then
        echo "$(dirname "${LOG_FILE}")/whitelist.txt"
    else
        echo "/var/log/sccs/whitelist.txt"
    fi
}

# is_whitelisted_global <value>
# Returns 0 if the IP or username is in whitelist.txt, 1 otherwise.
is_whitelisted_global() {
    local value="$1"
    local wl
    wl="$(_wl_file)"
    [[ -f "$wl" ]] && grep -qxF "$value" "$wl" 2>/dev/null
}
