#!/usr/bin/env bash
# Copyright (c) 2026 Ant Group Corporation.
# SPDX-License-Identifier: Apache-2.0

# Source this file to validate and stage one complete local gVisor installation.
gvisor_bundle_required_members=(
    runsc
    containerd-shim-runsc-v1
    gvisor-bin/gvisor_sentry
)

gvisor_bundle_valid_helper_name() {
    local name="$1"
    (
        export LC_ALL=C
        [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "${name}" != *..* ]]
    )
}

validate_gvisor_bundle() {
    local binary="$1" member source entry name
    source="$(dirname "$(realpath "${binary}")")" || return 1
    for member in "${gvisor_bundle_required_members[@]}"; do
        if [ -L "${source}/${member}" ] || [ ! -f "${source}/${member}" ] || [ ! -x "${source}/${member}" ]; then
            printf 'incomplete gVisor bundle: %s; install the complete matching release archive\n' \
                "${source}/${member}" >&2
            return 1
        fi
    done
    if [ -L "${source}/gvisor-bin" ] || [ ! -d "${source}/gvisor-bin" ]; then
        printf 'incomplete gVisor bundle: %s; install the complete matching release archive\n' \
            "${source}/gvisor-bin" >&2
        return 1
    fi
    for entry in "${source}/gvisor-bin"/* "${source}/gvisor-bin"/.*; do
        name="$(basename "${entry}")"
        if [ "${name}" = "." ] || [ "${name}" = ".." ]; then
            continue
        fi
        if [ ! -e "${entry}" ] && [ ! -L "${entry}" ]; then
            continue
        fi
        if ! gvisor_bundle_valid_helper_name "${name}"; then
            printf 'invalid gVisor bundle helper name: %s\n' "${entry}" >&2
            return 1
        fi
        if [ -L "${entry}" ] || [ ! -f "${entry}" ] || [ ! -x "${entry}" ]; then
            printf 'invalid gVisor bundle helper: %s; helpers must be regular executable files\n' \
                "${entry}" >&2
            return 1
        fi
    done
}

copy_gvisor_bundle() {
    local binary="$1" destination="$2" member source entry name
    validate_gvisor_bundle "${binary}" || return 1
    source="$(dirname "$(realpath "${binary}")")" || return 1
    mkdir -p "${destination}"
    if [ ! "${source}/gvisor-bin" -ef "${destination}/gvisor-bin" ]; then
        # Remove stale sidecars from prior staged versions so releases are
        # never mixed in output/gvisor-bin/.
        rm -rf -- "${destination}/gvisor-bin" || return 1
    fi
    mkdir -p "${destination}/gvisor-bin"
    for member in runsc containerd-shim-runsc-v1; do
        # RUNSC_BINARY may already point into output/. Avoid copying a file
        # onto itself while still validating every adjacent helper first.
        if [ "${source}/${member}" -ef "${destination}/${member}" ]; then
            continue
        fi
        install -m 0755 "${source}/${member}" "${destination}/${member}" || return 1
    done
    for entry in "${source}/gvisor-bin"/*; do
        if [ ! -e "${entry}" ]; then
            continue
        fi
        name="$(basename "${entry}")"
        member="gvisor-bin/${name}"
        if [ "${source}/${member}" -ef "${destination}/${member}" ]; then
            continue
        fi
        install -m 0755 "${source}/${member}" "${destination}/${member}" || return 1
    done
    for member in .gvisor-version .gvisor-archive-sha512; do
        if [ ! -L "${source}/${member}" ] && [ -f "${source}/${member}" ]; then
            if [ "${source}/${member}" -ef "${destination}/${member}" ]; then
                continue
            fi
            rm -f -- "${destination}/${member}" || return 1
            install -m 0644 "${source}/${member}" "${destination}/${member}" || return 1
        elif [ ! "${source}" -ef "${destination}" ]; then
            rm -f -- "${destination}/${member}" || return 1
        fi
    done
}
