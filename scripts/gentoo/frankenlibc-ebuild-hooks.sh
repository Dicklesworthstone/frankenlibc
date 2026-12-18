#!/usr/bin/env bash
# frankenlibc-ebuild-hooks.sh
#
# Portage phase hook helpers for injecting FrankenLibC via LD_PRELOAD.
# Intended to be sourced from /etc/portage/bashrc.
#
# Design goals:
# - safe defaults (test phases only),
# - explicit package/phase controls,
# - deterministic per-phase logging with structured JSONL events.

if [[ "${FRANKENLIBC_HOOKS_LOADED:-0}" == "1" ]] && declare -F frankenlibc::phase_enter >/dev/null; then
    # Sourced shell path: return quietly; direct execution path: exit.
    if (return 0 2>/dev/null); then
        return 0
    fi
    exit 0
fi
FRANKENLIBC_HOOKS_LOADED=1

frankenlibc::atom() {
    if [[ -n "${CATEGORY:-}" && -n "${PF:-}" ]]; then
        printf "%s/%s" "${CATEGORY}" "${PF}"
        return
    fi
    if [[ -n "${CATEGORY:-}" && -n "${PN:-}" ]]; then
        printf "%s/%s" "${CATEGORY}" "${PN}"
        return
    fi
    printf "unknown/unknown"
}

frankenlibc::json_escape() {
    local value="${1:-}"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\n'/\\n}"
    value="${value//$'\r'/\\r}"
    value="${value//$'\t'/\\t}"
    printf "%s" "${value}"
}

frankenlibc::event_name() {
    local message="${1:-}"
    case "${message}" in
        enabled:*) printf "enable" ;;
        disabled*) printf "disable" ;;
        skip:*) printf "skip" ;;
        *) printf "info" ;;
    esac
}

frankenlibc::log() {
    local message="$1" preload="${2-${LD_PRELOAD:-}}"
    local log_file="${FRANKENLIBC_PORTAGE_LOG:-/var/log/frankenlibc/portage/hooks.jsonl}"
    local ts event atom effective=0
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    event="$(frankenlibc::event_name "${message}")"
    atom="$(frankenlibc::atom)"
    if [[ "${event}" == enable ]]; then effective=1; fi

    mkdir -p "$(dirname "${log_file}")" 2>/dev/null || true
    printf '{"timestamp":"%s","event":"%s","atom":"%s","category":"%s","pn":"%s","pf":"%s","phase":"%s","pid":%s,"mode":"%s","requested":"%s","effective":%s,"ld_preload":"%s","log_file":"%s","message":"%s"}\n' \
        "$(frankenlibc::json_escape "${ts}")" \
        "$(frankenlibc::json_escape "${event}")" \
        "$(frankenlibc::json_escape "${atom}")" \
        "$(frankenlibc::json_escape "${CATEGORY:-unknown}")" \
        "$(frankenlibc::json_escape "${PN:-unknown}")" \
        "$(frankenlibc::json_escape "${PF:-unknown}")" \
        "$(frankenlibc::json_escape "${EBUILD_PHASE:-unknown}")" \
        "${BASHPID:-$$}" \
        "$(frankenlibc::json_escape "${FRANKENLIBC_MODE:-unknown}")" \
        "$(frankenlibc::json_escape "${FRANKENLIBC_PORTAGE_ENABLE-unset}")" \
        "${effective}" \
        "$(frankenlibc::json_escape "${preload}")" \
        "$(frankenlibc::json_escape "${FRANKENLIBC_LOG_FILE:-${FRANKENLIBC_LOG:-}}")" \
        "$(frankenlibc::json_escape "${message}")" \
        >>"${log_file}" 2>/dev/null || true
}

frankenlibc::contains_word() {
    local haystack="$1"
    local needle="$2"
    [[ " ${haystack} " == *" ${needle} "* ]]
}

frankenlibc::phase_allowed() {
    local allowlist="${FRANKENLIBC_PHASE_ALLOWLIST:-src_test pkg_test}"
    local phase="${1:-${EBUILD_PHASE:-unknown}}"
    if frankenlibc::contains_word "${allowlist}" "${phase}"; then
        return 0
    fi

    # Portage can expose raw phase names (e.g. "test") while users often
    # configure prefixed names (e.g. "src_test"/"pkg_test"), and vice versa.
    local normalized="${phase#src_}"
    normalized="${normalized#pkg_}"
    if frankenlibc::contains_word "${allowlist}" "${normalized}"; then
        return 0
    fi
    if frankenlibc::contains_word "${allowlist}" "src_${normalized}"; then
        return 0
    fi
    if frankenlibc::contains_word "${allowlist}" "pkg_${normalized}"; then
        return 0
    fi
    return 1
}

frankenlibc::package_blocked() {
    local blocklist="${FRANKENLIBC_PACKAGE_BLOCKLIST:-sys-libs/glibc sys-apps/shadow}"
    local atom cpn
    atom="$(frankenlibc::atom)"
    cpn="${CATEGORY:-unknown}/${PN:-unknown}"
    frankenlibc::contains_word "${blocklist}" "${atom}" || frankenlibc::contains_word "${blocklist}" "${cpn}"
}

frankenlibc::should_enable() {
    local lib="${FRANKENLIBC_LIB-/opt/frankenlibc/lib/libfrankenlibc_abi.so}"
    if [[ "${FRANKENLIBC_PORTAGE_ENABLE-1}" != "1" ]]; then
        frankenlibc::log "disabled: FRANKENLIBC_PORTAGE_ENABLE=${FRANKENLIBC_PORTAGE_ENABLE}"
        return 1
    fi
    if ! frankenlibc::phase_allowed "${EBUILD_PHASE:-unknown}"; then
        frankenlibc::log "skip: phase not in allowlist (${FRANKENLIBC_PHASE_ALLOWLIST:-src_test pkg_test})"
        return 1
    fi
    if frankenlibc::package_blocked; then
        frankenlibc::log "skip: atom in blocklist (${FRANKENLIBC_PACKAGE_BLOCKLIST:-})"
        return 1
    fi
    if [[ "${MERGE_TYPE:-}" == "binary" ]]; then
        frankenlibc::log "skip: MERGE_TYPE=binary"
        return 1
    fi
    if [[ "${FRANKENLIBC_SKIP_STATIC:-1}" == "1" ]] && frankenlibc::contains_word "${USE:-}" "static-libs"; then
        frankenlibc::log "skip: static-libs USE flag detected"
        return 1
    fi
    if [[ ! -f "${lib}" || ! -r "${lib}" || ! -s "${lib}" || "${lib}" == *[[:space:]:]* ]]; then
        frankenlibc::log "skip: invalid or unreadable FRANKENLIBC_LIB (${lib})"
        return 1
    fi
    return 0
}

frankenlibc::enable() {
    # A repeated pre-hook replaces the prior phase, never its saved baseline.
    frankenlibc::disable
    frankenlibc::should_enable || return 0
    local lib="${FRANKENLIBC_LIB-/opt/frankenlibc/lib/libfrankenlibc_abi.so}"
    local mode="${FRANKENLIBC_MODE:-hardened}"
    local base_dir="${FRANKENLIBC_LOG_DIR:-/var/log/frankenlibc/portage}"
    local phase="${EBUILD_PHASE:-unknown}"
    local next_ld_preload name
    local atom
    atom="$(frankenlibc::atom)"
    local safe_atom="${atom//\//__}"
    local log_dir="${base_dir}/${safe_atom}"

    mkdir -p "${log_dir}" 2>/dev/null || true

    # Restore even empty or unexported caller values. Only this shell owns
    # the snapshot, never a new Bash inheriting FRANKENLIBC_PHASE_ACTIVE.
    declare -ga _flc_phase_vars=(LD_PRELOAD FRANKENLIBC_MODE FRANKENLIBC_LOG FRANKENLIBC_LOG_FILE
        FRANKENLIBC_PHASE_ACTIVE FRANKENLIBC_PACKAGE FRANKENLIBC_PHASE)
    declare -gA _flc_before=() _flc_exported=()
    for name in "${_flc_phase_vars[@]}"; do
        if [[ -v "$name" ]]; then
            _flc_before[$name]="${!name}"
            _flc_exported[$name]="${!name@a}"
        fi
    done
    if [[ -n "${LD_PRELOAD:-}" ]]; then
        if [[ ":${LD_PRELOAD// /:}:" != *":${lib}:"* ]]; then
            next_ld_preload="${lib}:${LD_PRELOAD}"
        else
            next_ld_preload="${LD_PRELOAD}"
        fi
    else
        next_ld_preload="${lib}"
    fi

    export FRANKENLIBC_MODE="${mode}"
    export FRANKENLIBC_LOG="${log_dir}/${phase}.jsonl"
    export FRANKENLIBC_LOG_FILE="${FRANKENLIBC_LOG}"
    export FRANKENLIBC_PHASE_ACTIVE=1
    export FRANKENLIBC_PACKAGE="${atom}"
    export FRANKENLIBC_PHASE="${phase}"

    frankenlibc::log "enabled: mode=${FRANKENLIBC_MODE} ld_preload=${next_ld_preload} log=${FRANKENLIBC_LOG}" "${next_ld_preload}"
    export LD_PRELOAD="${next_ld_preload}"
}

frankenlibc::disable() {
    declare -p _flc_before >/dev/null 2>&1 || return 0
    local name
    for name in "${_flc_phase_vars[@]}"; do
        if [[ -v "_flc_before[$name]" ]]; then
            printf -v "$name" '%s' "${_flc_before[$name]}"
            if [[ "${_flc_exported[$name]}" != *x* ]]; then
                export -n "${name?}"
            fi
        else
            unset "$name"
        fi
    done
    unset _flc_before _flc_exported _flc_phase_vars
    frankenlibc::log "disabled"
}

frankenlibc::phase_enter() {
    frankenlibc::enable
}

frankenlibc::phase_exit() {
    frankenlibc::disable
}

# Portage phase hooks (pre/post) invoked when sourced from /etc/portage/bashrc.
pre_src_configure() { frankenlibc::phase_enter; }
post_src_configure() { frankenlibc::phase_exit; }

pre_src_compile() { frankenlibc::phase_enter; }
post_src_compile() { frankenlibc::phase_exit; }

pre_src_test() {
    frankenlibc::phase_enter
    # Only the paired runner mounts this probe. Keep its own runtime calls
    # out of the package's healing log and retain the actual test environment.
    if [[ -n "${FRANKENLIBC_TEST_RUN:-}" ]]; then
        FRANKENLIBC_LOG='' FRANKENLIBC_LOG_FILE='' python3 -I /opt/frankenlibc/test-runner.py \
            --phase-witness "${CATEGORY}/${PN}" "${PVR}" "${USE:-}" "${EBUILD}"
    fi
}
post_src_test() {
    if [[ -n "${FRANKENLIBC_TEST_RUN:-}" ]]; then
        printf 'FLC_TEST_END %s\n' "$FRANKENLIBC_TEST_RUN"
    fi
    frankenlibc::phase_exit
}

pre_pkg_test() { frankenlibc::phase_enter; }
post_pkg_test() { frankenlibc::phase_exit; }

pre_pkg_preinst() { frankenlibc::phase_enter; }
post_pkg_preinst() { frankenlibc::phase_exit; }

pre_pkg_postinst() { frankenlibc::phase_enter; }
post_pkg_postinst() { frankenlibc::phase_exit; }
