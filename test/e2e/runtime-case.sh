#!/usr/bin/env bash
# Copyright (c) 2026 Ant Group Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERSIONS_FILE="${RUNTIME_VERSIONS_FILE:-\
${ROOT_DIR}/third_party/runtime-versions.env}"
DOCKER="${DOCKER:-docker}"
E2E_CASE="${E2E_CASE:-${1:-}}"

log() {
    printf '[runtime-case] %s\n' "$*"
}

fail() {
    printf '[runtime-case][error] %s\n' "$*" >&2
    exit 1
}

[ -f "${VERSIONS_FILE}" ] ||
    fail "missing runtime version manifest: ${VERSIONS_FILE}"
# shellcheck source=../../third_party/runtime-versions.env
source "${VERSIONS_FILE}"

required_versions=(
    GVISOR_RELEASE
    GVISOR_AMD64_SHA512
    GVISOR_AMD64_URL
    RUNC_VERSION
    RUNC_AMD64_SHA256
    RUNC_RELEASE_BASE_URL
    KATA_RELEASE
    KATA_AMD64_SHA256
    KATA_RELEASE_BASE_URL
    FIRECRACKER_RELEASE
    FIRECRACKER_AMD64_SHA256
    FIRECRACKER_AMD64_URL
    VIRTIOFSD_REVISION
)
for version_name in "${required_versions[@]}"; do
    [ -n "${!version_name:-}" ] ||
        fail "${version_name} is empty in ${VERSIONS_FILE}"
done

systemd_restore=0
case "${E2E_CASE}" in
    runsc-systrap)
        systemd_restore=1
        runtime=runsc
        platform=systrap
        needs_kvm=0
        run_cgroup_disabled=1
        ;;
    runsc-kvm)
        runtime=runsc
        platform=kvm
        needs_kvm=1
        run_cgroup_disabled=0
        ;;
    runsc-full|runsc-incremental)
        runtime=runsc
        platform=systrap
        needs_kvm=0
        run_cgroup_disabled=1
        runsc_checkpoint_mode=${E2E_CASE#runsc-}
        ;;
    kata|firecracker|firecracker-pvm)
        runtime="${E2E_CASE}"
        platform=systrap
        needs_kvm=1
        run_cgroup_disabled=0
        ;;
    firecracker-virtiofs|firecracker-pvm-virtiofs)
        runtime=${E2E_CASE%-virtiofs}
        platform=systrap
        needs_kvm=1
        run_cgroup_disabled=0
        fc_virtiofs=1
        ;;
    firecracker-incremental|firecracker-pvm-incremental)
        # Same runtime as the plain firecracker case, but the sandboxd
        # config opts into the incremental checkpoint chain so CI exercises
        # both the default Full algorithm and the incremental implementation.
        runtime=${E2E_CASE%-incremental}
        platform=systrap
        needs_kvm=1
        run_cgroup_disabled=0
        fc_checkpoint_mode=incremental
        ;;
    runc)
        runtime=runc
        platform=systrap
        needs_kvm=0
        run_cgroup_disabled=0
        ;;
    *)
        fail "E2E_CASE must be runsc-systrap, runsc-kvm, runsc-full, runsc-incremental, kata, firecracker, firecracker-incremental, firecracker-virtiofs, firecracker-pvm, firecracker-pvm-incremental, firecracker-pvm-virtiofs, or runc"
        ;;
esac

if [[ "${runtime}" = firecracker-pvm ]]; then
    candidate_args=()
    if [[ -n "${PVM_CANDIDATE_ARCHIVE:-}" ]]; then
        candidate_args+=(--archive "${PVM_CANDIDATE_ARCHIVE}")
    fi
    python3 "${ROOT_DIR}/third_party/prepare-firecracker-pvm.py" "${candidate_args[@]}"
    mapfile -t pvm_fields < <(python3 "${ROOT_DIR}/third_party/prepare-firecracker-pvm.py" --fields)
    [[ ${#pvm_fields[@]} -eq 3 ]] || fail "invalid PVM candidate inputs"
    FIRECRACKER_RELEASE="${pvm_fields[0]}"
    FIRECRACKER_AMD64_SHA256="${pvm_fields[1]}"
    FIRECRACKER_AMD64_URL="${pvm_fields[2]}"
fi

cd "${ROOT_DIR}"
for binary in \
    sandboxd sbox runc-shim sandbox-logger firecracker-agent \
    oom-hog network-policy-client checkpoint-restore; do
    [ -x "output/${binary}" ] ||
        fail "output/${binary} is missing; run make e2e-runtime-binaries first"
done
"${DOCKER}" info >/dev/null || fail "docker daemon is not accessible"
[ -c /dev/net/tun ] || fail "runtime E2E requires /dev/net/tun"
grep -qw erofs /proc/filesystems ||
    fail "runtime E2E requires host EROFS support"
if [ "${needs_kvm}" = "1" ]; then
    [ -c /dev/kvm ] || fail "${E2E_CASE} requires /dev/kvm"
    [ -r /dev/kvm ] && [ -w /dev/kvm ] ||
        fail "/dev/kvm is not readable and writable"
fi

image="${SANDBOXD_E2E_IMAGE:-sandboxd-runtime-e2e:${E2E_CASE}}"
log "building targeted image ${image}"
"${DOCKER}" build \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY \
    --build-arg http_proxy --build-arg https_proxy --build-arg no_proxy \
    --build-arg "E2E_SYSTEMD_RESTORE=${systemd_restore}" \
    --build-arg "E2E_RUNTIME=${runtime}" \
    --build-arg "E2E_VIRTIOFS=${fc_virtiofs:-0}" \
    --build-arg "VIRTIOFSD_REVISION=${VIRTIOFSD_REVISION}" \
    --build-arg "GVISOR_RELEASE=${GVISOR_RELEASE}" \
    --build-arg "GVISOR_AMD64_SHA512=${GVISOR_AMD64_SHA512}" \
    --build-arg "GVISOR_AMD64_URL=${GVISOR_AMD64_URL}" \
    --build-arg "RUNC_VERSION=${RUNC_VERSION}" \
    --build-arg "RUNC_AMD64_SHA256=${RUNC_AMD64_SHA256}" \
    --build-arg "RUNC_RELEASE_BASE_URL=${RUNC_RELEASE_BASE_URL}" \
    --build-arg "KATA_RELEASE=${KATA_RELEASE}" \
    --build-arg "KATA_AMD64_SHA256=${KATA_AMD64_SHA256}" \
    --build-arg "KATA_RELEASE_BASE_URL=${KATA_RELEASE_BASE_URL}" \
    --build-arg "FIRECRACKER_RELEASE=${FIRECRACKER_RELEASE}" \
    --build-arg "FIRECRACKER_AMD64_SHA256=${FIRECRACKER_AMD64_SHA256}" \
    --build-arg "FIRECRACKER_AMD64_URL=${FIRECRACKER_AMD64_URL}" \
    -f test/e2e/runtime-suite.Dockerfile \
    -t "${image}" \
    .

log "running ${E2E_CASE}"
SANDBOXD_E2E_IMAGE="${image}" \
    SANDBOXD_E2E_CONTAINER="${SANDBOXD_E2E_CONTAINER:-sandboxd-e2e-${E2E_CASE}}" \
    SANDBOXD_E2E_DISABLED_CONTAINER="${SANDBOXD_E2E_DISABLED_CONTAINER:-sandboxd-e2e-${E2E_CASE}-no-cgroup}" \
    E2E_RUNTIME="${runtime}" \
    E2E_RUNSC_PLATFORM="${platform}" \
    E2E_RUNSC_CHECKPOINT_MODE="${runsc_checkpoint_mode:-}" \
    E2E_RUN_CGROUP_DISABLED="${run_cgroup_disabled}" \
    E2E_FIRECRACKER_CHECKPOINT_MODE="${fc_checkpoint_mode:-}" \
    E2E_FIRECRACKER_VIRTIOFS="${fc_virtiofs:-0}" \
    E2E_NETWORK_SOAK=1 \
    E2E_SKIP_BUILD=1 \
    RUN_UNIT_TESTS=0 \
    bash test/e2e/run.sh

if [ "${systemd_restore}" = 1 ]; then
    log "testing restored runsc exit across systemd service-cgroup cleanup"
    # A private cgroup namespace and an anonymous disk-backed volume keep
    # this PID-1 fixture's units and runtime state inside the container.
    fixture="$("${DOCKER}" run --detach --rm --privileged --cgroupns=private \
        --tmpfs /run --tmpfs /run/lock --tmpfs /e2e:rw,exec,size=512m \
        --mount type=volume,dst=/home/akernel --env container=docker --env E2E_RUNTIME=runsc \
        --entrypoint /lib/systemd/systemd "${image}" --unit=basic.target)"
    trap '"${DOCKER}" rm -fv "${fixture}" >/dev/null 2>&1 || true' EXIT
    "${DOCKER}" exec "${fixture}" bash -ec '
        for attempt in {1..100}; do
            if systemctl is-active --quiet basic.target 2>/dev/null; then break; fi
            sleep .1
        done
        systemctl is-active --quiet basic.target
        # Leave the delegated cgroup root empty so controllers can be enabled.
        echo $$ > /sys/fs/cgroup/init.scope/cgroup.procs
        exec /usr/local/bin/sandboxd-e2e-run systemd-restore
    '
fi
