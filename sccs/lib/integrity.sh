#!/usr/bin/env bash
# lib/integrity.sh — Task 3: Real-time sensitive file integrity watcher
# Args: $1=AUTOBLOCK(0|1)  $2=TARGET  $3=LOG_FILE  $4=INTERVAL
# Reads inotify events from STDIN (piped from bin/inotify_watcher)

set -uo pipefail

[[ -v SCCS_ROOT ]] || SCCS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${SCCS_ROOT}/lib/logging.sh"
set +e

AUTOBLOCK="${1:-0}"
TARGET="${2:-all}"
export LOG_FILE="${3:-}"
INTERVAL="${4:-5}"
export VERBOSE="${VERBOSE:-0}"

readonly HASH_DB="${SCCS_ROOT}/var/.integrity_hashes"
readonly WATCHED_CONF="${SCCS_ROOT}/conf/watched_files.conf"

# get_stored_hash <filepath> — returns stored sha256 hash or empty string
get_stored_hash() {
    local fpath="$1"
    grep -F " ${fpath}$" "${HASH_DB}" 2>/dev/null | awk '{print $1}' | head -1
}

# store_hash <filepath> <hash> — atomically updates hash in HASH_DB
store_hash() {
    local fpath="$1"
    local hash="$2"
    local tmp="${HASH_DB}.tmp"

    # Remove existing entry for this file, write new one
    grep -vF " ${fpath}$" "${HASH_DB}" > "${tmp}" 2>/dev/null || true
    echo "${hash}  ${fpath}" >> "${tmp}"
    mv "${tmp}" "${HASH_DB}"
}

# create_baseline — compute sha256 for all watched files
create_baseline() {
    log_info "[INTEGRITY] Creating hash baseline..."
    > "${HASH_DB}"

    while IFS= read -r fpath; do
        # Skip comments and empty lines
        [[ -z "$fpath" || "$fpath" =~ ^# ]] && continue

        if [[ -f "$fpath" ]]; then
            local hash
            hash="$(sha256sum "$fpath" 2>/dev/null | awk '{print $1}')"
            if [[ -n "$hash" ]]; then
                echo "${hash}  ${fpath}" >> "${HASH_DB}"
                log_info "[INTEGRITY] Baseline set for ${fpath} — hash: ${hash:0:16}..."
            else
                log_error "[INTEGRITY] Cannot hash ${fpath} (permission denied?)"
            fi
        else
            log_error "[INTEGRITY] Watched file not found: ${fpath}"
        fi
    done < "${WATCHED_CONF}"

    log_info "[INTEGRITY] Baseline complete ($(wc -l < "${HASH_DB}") files hashed)"
}

# check_shadow_permissions — warn if /etc/shadow becomes world-readable
check_shadow_permissions() {
    local perms
    perms="$(stat -c '%a' /etc/shadow 2>/dev/null || echo "")"
    if [[ -n "$perms" ]]; then
        # World-readable if last digit >= 4
        local world_bit=$(( 10#${perms} % 10 ))
        if (( world_bit >= 4 )); then
            log_error "[INTEGRITY-ALERT] /etc/shadow is WORLD-READABLE (mode=${perms}) — CRITICAL"
        fi
    fi
}

# Initialize baseline if HASH_DB is empty or missing
if [[ ! -s "${HASH_DB}" ]]; then
    create_baseline
fi

log_info "[INTEGRITY] Starting real-time file integrity monitor (reading inotify events from stdin)"

# Main loop: read events from stdin (piped from inotify_watcher)
while IFS= read -r event_line; do
    [[ -z "$event_line" ]] && continue

    event_type="${event_line%% *}"
    file_path="${event_line#* }"
    file_path="${file_path%% *}"    # strip any trailing fields

    [[ -z "$file_path" ]] && continue

    case "$event_type" in
        MODIFIED|ATTRIB)
            if [[ -f "$file_path" ]]; then
                new_hash="$(sha256sum "$file_path" 2>/dev/null | awk '{print $1}')"
                old_hash="$(get_stored_hash "$file_path")"

                if [[ -z "$old_hash" ]]; then
                    # File not in baseline — add it now
                    store_hash "$file_path" "$new_hash"
                    log_info "[INTEGRITY] New file tracked: ${file_path} (hash: ${new_hash:0:16}...)"
                elif [[ "$new_hash" == "$old_hash" ]]; then
                    log_info "[INTEGRITY] OK — ${file_path} event=${event_type} hash unchanged"
                else
                    log_error "[INTEGRITY-ALERT] MODIFICATION DETECTED in ${file_path}"
                    log_error "[INTEGRITY-ALERT] old=${old_hash:0:16}... new=${new_hash:0:16}..."
                    store_hash "$file_path" "$new_hash"

                    if [[ "$AUTOBLOCK" == "1" ]]; then
                        # Kill processes accessing the file
                        local_pids="$(fuser "$file_path" 2>/dev/null || echo "")"
                        if [[ -n "$local_pids" ]]; then
                            log_info "[INTEGRITY] Killing processes accessing ${file_path}: ${local_pids}"
                            fuser -k "$file_path" 2>/dev/null || true
                        fi
                    fi

                    # Check /etc/shadow permissions on every tamper
                    check_shadow_permissions
                fi
            fi
            ;;

        DELETED)
            log_error "[INTEGRITY-ALERT] CRITICAL — FILE DELETED: ${file_path}"
            # Remove from hash DB
            grep -vF " ${file_path}$" "${HASH_DB}" > "${HASH_DB}.tmp" 2>/dev/null || true
            mv "${HASH_DB}.tmp" "${HASH_DB}" 2>/dev/null || true
            ;;

        MOVED)
            log_error "[INTEGRITY-ALERT] CRITICAL — FILE MOVED/RENAMED: ${file_path}"
            ;;

        *)
            log_info "[INTEGRITY] Unknown event '${event_type}' for ${file_path}"
            ;;
    esac

done

log_info "[INTEGRITY] Stdin closed — integrity watcher exiting"
