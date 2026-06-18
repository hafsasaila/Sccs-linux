#!/usr/bin/env bash
# lib/checks.sh — SCCS startup validation functions
# Requires: lib/logging.sh already sourced; SCCS_ROOT exported

set -euo pipefail

# check_root — exits 102 if not running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This operation requires root privileges (EUID must be 0)"
        exit 102
    fi
}

# check_dependencies — verifies all required tools are available
# Hard deps: exit 106 if missing
# Soft deps: warn only
check_dependencies() {
    local hard_deps=(ss awk grep sort uniq cut tee diff tail sha256sum who last pkill fuser stat)
    local soft_deps=(iptables gcc)
    local missing=()

    for dep in "${hard_deps[@]}"; do
        if ! command -v "$dep" &>/dev/null; then
            missing+=("$dep")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required dependencies: ${missing[*]}"
        log_error "Install them and retry. On Debian/Ubuntu: apt-get install ${missing[*]}"
        exit 106
    fi

    for dep in "${soft_deps[@]}"; do
        if ! command -v "$dep" &>/dev/null; then
            log_info "WARNING: '$dep' not found — some features will be unavailable"
        fi
    done

    # Verify kernel inotify support (required for Task 3)
    if [[ ! -d /proc/sys/fs/inotify ]]; then
        log_error "Kernel inotify support not detected (/proc/sys/fs/inotify missing)"
        log_error "Task 3 (file integrity monitoring) requires Linux kernel with inotify support"
        exit 106
    fi
}

# check_target <target> — validates the target argument
# Accepts: IPv4 address, username present in /etc/passwd, or literal "all"
check_target() {
    local target="$1"
    if [[ -z "$target" ]]; then
        log_error "Missing required <target> argument"
        exit 101
    fi
    if [[ "$target" == "all" ]]; then
        return 0
    fi
    # IPv4 pattern
    if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        return 0
    fi
    # Username in /etc/passwd
    if getent passwd "$target" &>/dev/null; then
        return 0
    fi
    log_error "Invalid target '$target': must be an IPv4 address, a valid username, or 'all'"
    exit 104
}

# check_log_dir <dir> — verifies log directory exists and is writable
check_log_dir() {
    local dir="$1"
    ensure_log_dir "$dir"
}

# check_pid_file — ensures no other sccs instance is running
# Exits with error if PID file exists and process is alive
check_pid_file() {
    local pid_file="${SCCS_ROOT}/var/sccs.pid"
    if [[ -f "$pid_file" ]]; then
        local old_pid
        old_pid="$(cat "$pid_file" 2>/dev/null || echo "")"
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
            log_error "SCCS is already running with PID $old_pid (${pid_file})"
            log_error "Stop it first with: kill $old_pid"
            exit 1
        else
            log_info "Removing stale PID file (PID $old_pid no longer running)"
            rm -f "$pid_file"
        fi
    fi
}

# check_n_arg <value> — validates -n threshold is a positive integer
check_n_arg() {
    local val="$1"
    if ! [[ "$val" =~ ^[1-9][0-9]*$ ]]; then
        log_error "Invalid value for -n: '$val' must be a positive integer"
        exit 105
    fi
}

# check_interval_arg <value> — validates -i interval is a positive integer >= 1
check_interval_arg() {
    local val="$1"
    if ! [[ "$val" =~ ^[1-9][0-9]*$ ]]; then
        log_error "Invalid value for -i: '$val' must be a positive integer (seconds)"
        exit 105
    fi
}

# check_export_file <path> — validates the -e output file path is writable
check_export_file() {
    local fpath="$1"
    local dir
    dir="$(dirname "$fpath")"
    if [[ ! -d "$dir" ]]; then
        log_error "Export file directory does not exist: $dir"
        exit 107
    fi
    if [[ ! -w "$dir" ]]; then
        log_error "Export file directory is not writable: $dir"
        exit 107
    fi
}

# check_thread_runner — verifies bin/thread_runner exists; compiles if missing
check_thread_runner() {
    local binary="${SCCS_ROOT}/bin/thread_runner"
    if [[ ! -x "$binary" ]]; then
        log_info "bin/thread_runner not found — attempting compilation..."
        if ! command -v gcc &>/dev/null; then
            log_error "gcc not found — cannot compile thread_runner"
            exit 107
        fi
        if ! make -C "${SCCS_ROOT}/src" 2>&1 | while IFS= read -r l; do log_info "[make] $l"; done; then
            log_error "Compilation failed — check src/ for errors"
            exit 107
        fi
        if [[ ! -x "$binary" ]]; then
            log_error "Compilation succeeded but $binary still not found"
            exit 107
        fi
        log_info "Compilation successful: $binary"
    fi
}

# check_inotify_watcher — verifies bin/inotify_watcher exists; compiles if missing
check_inotify_watcher() {
    local binary="${SCCS_ROOT}/bin/inotify_watcher"
    if [[ ! -x "$binary" ]]; then
        log_info "bin/inotify_watcher not found — attempting compilation..."
        if ! command -v gcc &>/dev/null; then
            log_error "gcc not found — cannot compile inotify_watcher"
            exit 107
        fi
        if ! make -C "${SCCS_ROOT}/src" 2>&1 | while IFS= read -r l; do log_info "[make] $l"; done; then
            log_error "Compilation failed"
            exit 107
        fi
    fi
}
