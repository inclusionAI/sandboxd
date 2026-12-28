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

SANDBOXD_HOME="${SANDBOXD_HOME:-/home/akernel/sandboxd}"
SANDBOXD_ROOT="${SANDBOXD_ROOT:-${SANDBOXD_HOME}/root}"
SANDBOXD_STORE="${SANDBOXD_STORE:-${SANDBOXD_HOME}/store}"
FILESTORE="${E2E_FILESTORE:-${SANDBOXD_HOME}/filestore}"
CONFIG_DIR="${SANDBOXD_HOME}/config"
CONFIG_FILE="${SANDBOXD_HOME}/config.toml"
SOCKET="${SANDBOXD_SOCKET:-/run/sandboxd/sandboxd.sock}"
LOG_FILE="${SANDBOXD_LOG_FILE:-/var/log/sandboxd/e2e.log}"
ROOTFS="${E2E_ROOTFS:-/e2e/rootfs}"
EROFS_ROOTFS="${E2E_EROFS_ROOTFS:-/e2e/rootfs.erofs}"
EROFS_MOUNT_ROOT="${E2E_EROFS_MOUNT_ROOT:-/e2e/erofs-mount-root}"
EROFS_MOUNT_IMAGE="${E2E_EROFS_MOUNT_IMAGE:-/e2e/data.erofs}"
FIRECRACKER_KERNEL="${E2E_FIRECRACKER_KERNEL:-/opt/firecracker/vmlinux}"
FIRECRACKER_CHECKPOINT_MODE="${E2E_FIRECRACKER_CHECKPOINT_MODE:-}"
RUNSC_CHECKPOINT_MODE="${E2E_RUNSC_CHECKPOINT_MODE:-}"
FIRECRACKER_VIRTIOFS="${E2E_FIRECRACKER_VIRTIOFS:-0}"
FIRECRACKER_INITRD="${E2E_FIRECRACKER_INITRD:-/opt/firecracker/initrd.img}"
OCI_ROOTFS_IMAGE="${E2E_OCI_ROOTFS_IMAGE:-docker.io/library/redis:7-alpine}"
OCI_REGISTRY_SCHEME="${E2E_OCI_REGISTRY_SCHEME:-https}"
case "${OCI_REGISTRY_SCHEME}" in http|https) ;; *) echo 'invalid OCI registry scheme' >&2; exit 1 ;; esac
FIRECRACKER_OVERLAY_BYTES="${E2E_FIRECRACKER_OVERLAY_BYTES:-134217728}"
HOST_MOUNT="${E2E_HOST_MOUNT:-/e2e/host-mount}"
WWW_ROOT="${E2E_WWW_ROOT:-/e2e/www}"
CGROUP_ROOT="${E2E_CGROUP_ROOT:-sandboxd-e2e}"
NETWORK_CIDR="${E2E_NETWORK_CIDR:-10.88.0.1/16}"
GATEWAY_IP="${E2E_GATEWAY_IP:-10.88.0.1}"
HTTP_PORT="${E2E_HTTP_PORT:-18080}"
DIRECT_DNS_IP="192.0.2.53"
DIRECT_DNS_ANSWER="192.0.2.123"
DIRECT_DNS_NAME="resolver-proof.direct.e2e."
DNAT_HOST_PORT="${E2E_DNAT_HOST_PORT:-18181}"
DNAT_GUEST_PORT="${E2E_DNAT_GUEST_PORT:-18180}"
BRIDGE_NAME="${E2E_BRIDGE_NAME:-sandbox0}"
NETWORK_SOAK="${E2E_NETWORK_SOAK:-0}"
REDIS_HOST="${E2E_REDIS_HOST:-}"
REDIS_ROOTFS_TAR="${E2E_REDIS_ROOTFS_TAR:-/e2e-fixtures/rootfs.tar}"
REDIS_ROOTFS="${E2E_REDIS_ROOTFS:-/e2e/redis-rootfs}"
REDIS_EROFS_ROOTFS="${E2E_REDIS_EROFS_ROOTFS:-/e2e/redis-rootfs.erofs}"
REDIS_DNAT_HOST_PORT="${E2E_REDIS_DNAT_HOST_PORT:-18379}"
REDIS_GUEST_PORT="${E2E_REDIS_GUEST_PORT:-6379}"
REDIS_RESULT_KEY="${E2E_REDIS_RESULT_KEY:-}"
REDIS_READY_KEY="${E2E_REDIS_READY_KEY:-${REDIS_RESULT_KEY}:ready}"
REDIS_BENCHMARK_REQUESTS="${E2E_REDIS_BENCHMARK_REQUESTS:-20000}"
STRESS_ROUNDS="${E2E_STRESS_ROUNDS:-0}"
STRESS_CONCURRENCY="${E2E_STRESS_CONCURRENCY:-8}"
STRESS_ROOTFS="${E2E_STRESS_ROOTFS:-}"
STRESS_CHECKPOINT="${E2E_STRESS_CHECKPOINT:-0}"
STRESS_ONLY="${E2E_STRESS_ONLY:-0}"
DISABLE_CGROUP="${E2E_DISABLE_CGROUP:-0}"
CPU_LIMIT_MODE="${E2E_CPU_LIMIT_MODE:-quota}"
E2E_RUNTIME="${E2E_RUNTIME:-all}"
E2E_RUNC_ONLY="${E2E_RUNC_ONLY:-0}"
RUNSC_PLATFORM="${E2E_RUNSC_PLATFORM:-systrap}"
export RUNSC_IGNORE_CGROUPS="${DISABLE_CGROUP}"

SANDBOXD_PID=""
HTTPD_PID=""
DIRECT_DNS_PID=""
DIRECT_DNS_ALIAS_ADDED=0
SANDBOX_ID=""
PARTIAL_OOM_GUARD_ID=""
STRESS_IDS=()
CGROUP_MODE=""
CGROUP_DIR=""
CPU_CGROUP_DIR=""

log() {
    printf '[e2e] %s\n' "$*"
}

fail() {
    printf '[e2e][error] %s\n' "$*" >&2
    exit 1
}

assert_sandboxd_home_is_disk_backed() {
    local fs_type
    fs_type="$(stat -f -c %T /home/akernel)"
    if [ "${fs_type}" = "tmpfs" ]; then
        fail "/home/akernel must be disk-backed, not tmpfs"
    fi
}

select_iptables_backend() {
    if iptables -t nat -L >/dev/null 2>&1; then
        return
    fi

    local backend
    local binary
    local ip6_binary
    for backend in nft legacy; do
        binary="/usr/sbin/iptables-${backend}"
        ip6_binary="/usr/sbin/ip6tables-${backend}"
        if [ ! -x "${binary}" ] || ! "${binary}" -t nat -L >/dev/null 2>&1; then
            continue
        fi
        update-alternatives --set iptables "${binary}" >/dev/null
        if [ -x "${ip6_binary}" ]; then
            update-alternatives --set ip6tables "${ip6_binary}" >/dev/null
        fi
        log "selected iptables ${backend} backend"
        return
    done

    iptables -t nat -L || fail "iptables nat table is not usable"
}

cleanup_cgroups() {
    if [ "${DISABLE_CGROUP}" = "1" ]; then
        return
    fi
    if [ "${CGROUP_MODE}" = "v2" ]; then
        if [ -d "/sys/fs/cgroup/${CGROUP_ROOT}" ]; then
            find "/sys/fs/cgroup/${CGROUP_ROOT}" -depth -type d -print 2>/dev/null | while read -r dir; do
                rmdir "${dir}" 2>/dev/null || true
            done
        fi
        return
    fi

    local subsystem
    for subsystem in /sys/fs/cgroup/*; do
        if [ -d "${subsystem}/${CGROUP_ROOT}" ]; then
            find "${subsystem}/${CGROUP_ROOT}" -depth -type d -print 2>/dev/null | while read -r dir; do
                rmdir "${dir}" 2>/dev/null || true
            done
        fi
    done
}

cleanup() {
    local status=$?
    set +e

    if [ -n "${SANDBOX_ID}" ]; then
        /usr/local/bin/sbox --address "${SOCKET}" --timeout 20s delete "${SANDBOX_ID}" >/dev/null 2>&1
    fi
    if [ -n "${PARTIAL_OOM_GUARD_ID}" ]; then
        /usr/local/bin/sbox --address "${SOCKET}" --timeout 20s delete "${PARTIAL_OOM_GUARD_ID}" >/dev/null 2>&1
    fi
    local stress_id
    for stress_id in "${STRESS_IDS[@]}"; do
        /usr/local/bin/sbox --address "${SOCKET}" --timeout 20s delete "${stress_id}" >/dev/null 2>&1
    done
    if [ -n "${HTTPD_PID}" ]; then
        kill "${HTTPD_PID}" >/dev/null 2>&1
        wait "${HTTPD_PID}" >/dev/null 2>&1
    fi
    if [ -n "${DIRECT_DNS_PID}" ]; then
        kill "${DIRECT_DNS_PID}" >/dev/null 2>&1
        wait "${DIRECT_DNS_PID}" >/dev/null 2>&1
    fi
    if [ "${DIRECT_DNS_ALIAS_ADDED}" = "1" ]; then
        ip address del "${DIRECT_DNS_IP}/32" dev lo >/dev/null 2>&1
    fi
    if [ -n "${SANDBOXD_PID}" ]; then
        kill "${SANDBOXD_PID}" >/dev/null 2>&1
        wait "${SANDBOXD_PID}" >/dev/null 2>&1
    fi
    cleanup_cgroups

    if [ "${status}" -ne 0 ] && [ -f "${LOG_FILE}" ]; then
        log "sandboxd log tail"
        tail -200 "${LOG_FILE}" >&2
    fi
    if [ "${status}" -ne 0 ] && [ -f /var/log/sandboxd/checkpoint-runtime.stderr ]; then
        log "checkpoint runtime stderr tail"
        tail -200 /var/log/sandboxd/checkpoint-runtime.stderr >&2
    fi
    if [ "${status}" -ne 0 ] && { [ "${E2E_RUNTIME}" = "firecracker" ] || [ "${E2E_RUNTIME}" = "firecracker-pvm" ]; }; then
        local firecracker_log
        for firecracker_log in \
            /tmp/firecracker-main.stdout \
            /tmp/firecracker-main.stderr; do
            if [ -f "${firecracker_log}" ]; then
                log "Firecracker guest log tail: ${firecracker_log}"
                tail -200 "${firecracker_log}" >&2
            fi
        done
    fi
    if [ "${status}" -ne 0 ] && [ -d /home/akernel/logs/runsc ]; then
        local runsc_log
        while IFS= read -r runsc_log; do
            log "runsc log tail: ${runsc_log}"
            tail -200 "${runsc_log}" >&2
        done < <(find /home/akernel/logs/runsc -type f | sort)
    fi
}
trap cleanup EXIT

check_direct_dns_dependencies() {
    if [ "${1:-e2e}" != "e2e" ] || [ "${DISABLE_CGROUP}" = "1" ]; then
        return
    fi
    case "${E2E_RUNTIME}" in
        all|runsc|runc)
            command -v dnsmasq >/dev/null 2>&1 || fail "missing command: dnsmasq"
            command -v timeout >/dev/null 2>&1 || fail "missing command: timeout"
            ;;
    esac
}

preflight() {
    mkdir -p /home/akernel
    assert_sandboxd_home_is_disk_backed
    [ "$(id -u)" = "0" ] || fail "e2e container must run as root"
    [[ "${STRESS_ROUNDS}" =~ ^[0-9]+$ ]] || fail "E2E_STRESS_ROUNDS must be a non-negative integer"
    [[ "${STRESS_CONCURRENCY}" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]] ||
        fail "E2E_STRESS_CONCURRENCY must be between 1 and 32"
    [[ "${STRESS_CHECKPOINT}" =~ ^[01]$ ]] ||
        fail "E2E_STRESS_CHECKPOINT must be 0 or 1"
    [[ "${STRESS_ONLY}" =~ ^[01]$ ]] ||
        fail "E2E_STRESS_ONLY must be 0 or 1"
    [[ "${DISABLE_CGROUP}" =~ ^[01]$ ]] || fail "E2E_DISABLE_CGROUP must be 0 or 1"
    [[ "${NETWORK_SOAK}" =~ ^[01]$ ]] || fail "E2E_NETWORK_SOAK must be 0 or 1"
    [[ "${FIRECRACKER_VIRTIOFS}" =~ ^[01]$ ]] ||
        fail "E2E_FIRECRACKER_VIRTIOFS must be 0 or 1"
    [[ "${REDIS_BENCHMARK_REQUESTS}" =~ ^[1-9][0-9]*$ ]] || fail "E2E_REDIS_BENCHMARK_REQUESTS must be positive"
    [[ "${CPU_LIMIT_MODE}" =~ ^(shares|quota)$ ]] || fail "E2E_CPU_LIMIT_MODE must be shares or quota"
    case "${E2E_RUNTIME}" in
        all|runsc|runc|kata|firecracker|firecracker-pvm) ;;
        *) fail "E2E_RUNTIME must be all, runsc, runc, kata, firecracker, or firecracker-pvm" ;;
    esac
    [[ "${RUNSC_PLATFORM}" =~ ^(systrap|kvm)$ ]] || fail "E2E_RUNSC_PLATFORM must be systrap or kvm"
    case "${E2E_RUNC_ONLY}" in
        0) ;;
        1)
            if [ "${E2E_RUNTIME}" != "all" ] && [ "${E2E_RUNTIME}" != "runc" ]; then
                fail "E2E_RUNC_ONLY=1 conflicts with E2E_RUNTIME=${E2E_RUNTIME}"
            fi
            E2E_RUNTIME="runc"
            ;;
        *) fail "E2E_RUNC_ONLY must be 0 or 1" ;;
    esac
    if [ "${E2E_RUNTIME}" = "runc" ] && [ "${DISABLE_CGROUP}" = "1" ]; then
        fail "runc e2e requires sandbox-managed cgroups"
    fi
    if [ "${E2E_RUNTIME}" = "kata" ] && [ "${DISABLE_CGROUP}" = "1" ]; then
        fail "Kata e2e requires sandbox-managed cgroups"
    fi
    if { [ "${E2E_RUNTIME}" = "firecracker" ] || [ "${E2E_RUNTIME}" = "firecracker-pvm" ]; } && [ "${DISABLE_CGROUP}" = "1" ]; then
        fail "Firecracker e2e requires sandbox-managed cgroups"
    fi
    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ] &&
        [ "${E2E_RUNTIME}" != "firecracker" ] &&
        [ "${E2E_RUNTIME}" != "firecracker-pvm" ]; then
        fail "E2E_FIRECRACKER_VIRTIOFS requires E2E_RUNTIME=firecracker or firecracker-pvm"
    fi
    if [ -n "${STRESS_ROOTFS}" ]; then
        { [ "${E2E_RUNTIME}" = "firecracker" ] || [ "${E2E_RUNTIME}" = "firecracker-pvm" ]; } &&
            [ "${FIRECRACKER_VIRTIOFS}" = "1" ] ||
            fail "E2E_STRESS_ROOTFS requires Firecracker virtio-fs"
        [ -x "${STRESS_ROOTFS}/bin/sh" ] ||
            fail "E2E_STRESS_ROOTFS lacks executable /bin/sh"
        [ -f "${STRESS_ROOTFS}/stress-data/large.bin" ] ||
            fail "E2E_STRESS_ROOTFS lacks /stress-data/large.bin"
        [ -f "${STRESS_ROOTFS}/stress-data/small.master" ] ||
            fail "E2E_STRESS_ROOTFS lacks /stress-data/small.master"
        [ -d "${STRESS_ROOTFS}/stress-data/small" ] ||
            fail "E2E_STRESS_ROOTFS lacks /stress-data/small"
    fi
    if [ "${STRESS_CHECKPOINT}" = "1" ] && {
        { [ "${E2E_RUNTIME}" != "firecracker" ] && [ "${E2E_RUNTIME}" != "firecracker-pvm" ]; } ||
            [ "${FIRECRACKER_VIRTIOFS}" != "1" ];
    }; then
        fail "E2E_STRESS_CHECKPOINT requires Firecracker virtio-fs"
    fi
    if [ "${STRESS_ONLY}" = "1" ] && {
        { [ "${E2E_RUNTIME}" != "firecracker" ] && [ "${E2E_RUNTIME}" != "firecracker-pvm" ]; } ||
            [ "${FIRECRACKER_VIRTIOFS}" != "1" ] ||
            [ "${STRESS_ROUNDS}" = "0" ];
    }; then
        fail "E2E_STRESS_ONLY requires Firecracker virtio-fs stress rounds"
    fi
    if [ "${NETWORK_SOAK}" = "1" ]; then
        [ "${E2E_RUNTIME}" != "all" ] ||
            fail "network soak requires one selected runtime"
        [ -n "${REDIS_HOST}" ] || fail "network soak requires E2E_REDIS_HOST"
        [ -n "${REDIS_RESULT_KEY}" ] ||
            fail "network soak requires E2E_REDIS_RESULT_KEY"
        [ -f "${REDIS_ROOTFS_TAR}" ] ||
            fail "network soak Redis rootfs tar is missing"
    fi

    local bin
    for bin in sandboxd sbox checkpoint-restore ip ipset iptables ip6tables busybox mkfs.erofs; do
        command -v "${bin}" >/dev/null 2>&1 || fail "missing command: ${bin}"
    done
    check_direct_dns_dependencies "${1:-e2e}"
    case "${E2E_RUNTIME}" in
        all)
            for bin in runsc runc runc-shim; do
                command -v "${bin}" >/dev/null 2>&1 || fail "missing command: ${bin}"
            done
            ;;
        runsc)
            command -v runsc >/dev/null 2>&1 || fail "missing command: runsc"
            ;;
        runc)
            for bin in runc runc-shim; do
                command -v "${bin}" >/dev/null 2>&1 || fail "missing command: ${bin}"
            done
            ;;
        kata)
            command -v containerd-shim-kata-v2 >/dev/null 2>&1 ||
                fail "missing command: containerd-shim-kata-v2"
            command -v sandbox-logger >/dev/null 2>&1 ||
                fail "missing command: sandbox-logger"
            [ -c /dev/kvm ] || fail "Kata e2e requires /dev/kvm"
            [ -f /opt/kata/share/defaults/kata-containers/runtime-rs/configuration-dragonball.toml ] ||
                fail "missing Kata Dragonball configuration"
            ;;
        firecracker|firecracker-pvm)
            command -v firecracker >/dev/null 2>&1 || fail "missing command: firecracker"
            command -v mkfs.ext4 >/dev/null 2>&1 || fail "missing command: mkfs.ext4"
            if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
                command -v virtiofsd >/dev/null 2>&1 ||
                    fail "missing command: virtiofsd"
            fi
            [ -c /dev/kvm ] || fail "Firecracker e2e requires /dev/kvm"
            [ -f "${FIRECRACKER_KERNEL}" ] || fail "missing Firecracker kernel"
            [ -f "${FIRECRACKER_INITRD}" ] || fail "missing Firecracker initrd"
            ;;
    esac

    if [ "${DISABLE_CGROUP}" = "1" ]; then
        log "cgroup management disabled; skipping writable-cgroup preflight"
    elif [ -f /sys/fs/cgroup/cgroup.controllers ]; then
        CGROUP_MODE="v2"
        CGROUP_DIR="/sys/fs/cgroup/${CGROUP_ROOT}"
        local probe="/sys/fs/cgroup/${CGROUP_ROOT}-probe-$$"
        mkdir "${probe}" || fail "cannot create v2 cgroup; run container with --privileged --cgroupns=host"
        rmdir "${probe}" || true
    elif [ -d /sys/fs/cgroup/memory ]; then
        CGROUP_MODE="v1"
        CGROUP_DIR="/sys/fs/cgroup/memory/${CGROUP_ROOT}"
        local probe="/sys/fs/cgroup/memory/${CGROUP_ROOT}-probe-$$"
        mkdir "${probe}" || fail "cannot create v1 memory cgroup; run container with --privileged --cgroupns=host"
        rmdir "${probe}" || true
        local candidate
        for candidate in /sys/fs/cgroup/cpu /sys/fs/cgroup/cpu,cpuacct /sys/fs/cgroup/cpuacct,cpu /sys/fs/cgroup/cpu*; do
            if [ -f "${candidate}/cpu.shares" ]; then
                CPU_CGROUP_DIR="${candidate}"
                break
            fi
        done
        [ -n "${CPU_CGROUP_DIR}" ] || fail "cannot locate the cgroup v1 CPU controller"
    else
        fail "neither cgroup v1 nor cgroup v2 is available"
    fi
    if [ "${DISABLE_CGROUP}" != "1" ]; then
        log "detected ${CGROUP_MODE}"
    fi

    select_iptables_backend
}

write_config() {
    mkdir -p "${CONFIG_DIR}" "${SANDBOXD_ROOT}" "${SANDBOXD_STORE}" "$(dirname "${SOCKET}")" "$(dirname "${LOG_FILE}")"

    cat > "${CONFIG_DIR}/oss.json" <<'EOF'
{
  "oss": {
    "access_key_id": "",
    "access_key_secret": "",
    "bucket": "",
    "connect_timeout": 300,
    "endpoint": "",
    "object_prefix": "/",
    "proxy": {
      "check_interval": 60,
      "fallback": true,
      "ping_url": "",
      "url": ""
    },
    "retry_limit": 3,
    "scheme": "http",
    "timeout": 300
  },
  "type": "oss"
}
EOF

    cat > "${CONFIG_DIR}/registry.json" <<EOF
{
  "registry": {
    "auth": "",
    "blob_url_scheme": "http",
    "connect_timeout": 300,
    "host": "",
    "proxy": {
      "check_interval": 60,
      "fallback": true,
      "ping_url": "",
      "url": ""
    },
    "repo": "",
    "scheme": "${OCI_REGISTRY_SCHEME}",
    "skip_verify": true,
    "timeout": 300
  },
  "type": "registry"
}
EOF

    cat > "${CONFIG_DIR}/oss_auths.json" <<'EOF'
{}
EOF

    cat > "${CONFIG_DIR}/registry_auths.json" <<'EOF'
{"auths": {}}
EOF

    # Distinct from the node resolver and backed by a local E2E-only DNS
    # fixture so direct-DNS tests prove a lookup, not just a mount.
    printf 'nameserver %s\nsearch direct.e2e\n' "${DIRECT_DNS_IP}" > "${CONFIG_DIR}/direct-resolv.conf"

    local disable_cgroup=false
    if [ "${DISABLE_CGROUP}" = "1" ]; then
        disable_cgroup=true
    fi

    local runtime_binaries
    local node_resource_config=""
    local max_instance_num=8
    local interface_cache_size=1
    if [ "${STRESS_CONCURRENCY}" -gt "${max_instance_num}" ]; then
        max_instance_num="${STRESS_CONCURRENCY}"
    fi
    if [ "${STRESS_ROUNDS}" -gt 0 ]; then
        # Keep the full stress working set reusable. The interface manager trims
        # idle entries every 30 seconds; a cache of one can otherwise destroy
        # endpoints between back-to-back rounds and make allocation fail before
        # the storage path is exercised.
        interface_cache_size="${STRESS_CONCURRENCY}"
    fi
    case "${E2E_RUNTIME}" in
        all)
            runtime_binaries=$'runsc = "/usr/local/bin/runsc"\nrunc = "/usr/local/bin/runc"'
            ;;
        runsc)
            runtime_binaries='runsc = "/usr/local/bin/runsc"'
            ;;
        runc)
            runtime_binaries='runc = "/usr/local/bin/runc"'
            ;;
        kata)
            runtime_binaries='kata = "/usr/local/bin/containerd-shim-kata-v2"'
            ;;
        firecracker|firecracker-pvm)
            runtime_binaries="${E2E_RUNTIME} = \"/usr/local/bin/firecracker\""
            node_resource_config=$'[plugin.node_resource]\nprovider = "cgroup"\nsock_path = "/run/sandboxd/resource.sock"'
            ;;
    esac

    # Only emit the checkpoint knobs when the E2E case opts in: the plain
    # firecracker job must keep exercising the unset (default full) path.
    local e2e_fc_checkpoint_mode_cfg=""
    local e2e_runsc_checkpoint_mode_cfg=""
    local filestore_size_cfg='filestore_dir_size = "1G"'
    if [ -n "${RUNSC_CHECKPOINT_MODE:-}" ]; then
        e2e_runsc_checkpoint_mode_cfg="$(printf 'checkpoint_mode = "%s"' "${RUNSC_CHECKPOINT_MODE:-}")"
    fi
    if [ "${RUNSC_CHECKPOINT_MODE:-}" = "incremental" ]; then
        # Keep live and saved filestores on the same host XFS fixture;
        # the ordinary bounded ext4 filestore is a different filesystem.
        filestore_size_cfg='filestore_dir_size = ""'
    fi
    if [ -n "${FIRECRACKER_CHECKPOINT_MODE}" ]; then
        e2e_fc_checkpoint_mode_cfg="$(printf 'checkpoint_mode = "%s"' \
            "${FIRECRACKER_CHECKPOINT_MODE}")"
    fi
    local e2e_fc_virtiofs_cfg=""
    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        e2e_fc_virtiofs_cfg=$'virtiofs_enabled = true\nvirtiofsd_path = "/usr/local/bin/virtiofsd"'
    fi
    cat > "${CONFIG_FILE}" <<EOF
rootDir = "${SANDBOXD_ROOT}"
storeDir = "${SANDBOXD_STORE}"

[plugin.network]
ip_range = "${NETWORK_CIDR}"
nat_backend = "iptables"
enable_local_dnat = true
enable_network_acl = true

[plugin.resource]
disable_cgroup = ${disable_cgroup}
cpu_limit_mode = "${CPU_LIMIT_MODE}"
cgroup_cache_size = 1
interface_cache_size = ${interface_cache_size}
cgroup_root_name = "/${CGROUP_ROOT}"
max_instance_num = ${max_instance_num}
pids_max = $(runtime_fixture_pids_max)

${node_resource_config}

[plugin.runtime]
direct_resolv_conf_path = "${CONFIG_DIR}/direct-resolv.conf"
image_lib_dir = "/e2e/images"
filestore_dir = "${FILESTORE}"
${filestore_size_cfg}
loop_device_dir = "/dev"
overlay_tmpfs_size = "64M"

[plugin.runtime.runsc]
platform = "${RUNSC_PLATFORM}"
${e2e_runsc_checkpoint_mode_cfg}

[plugin.runtime.runc]
state_root = "/run/sandboxd/runc"
shim_binary = "/usr/local/bin/runc-shim"
# The e2e host does not require hardware virtualization. /dev/null lets the
# suite verify opt-in character-device and OCI device-cgroup injection.
kvm_device = "/dev/null"

[plugin.runtime.kata]
config_path = "/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-dragonball.toml"
kvm_device = "/dev/kvm"
dan_config_dir = "/run/kata-containers/dans"
logger_binary = "/usr/local/bin/sandbox-logger"

[plugin.runtime.firecracker]
kernel_image_path = "${FIRECRACKER_KERNEL}"
initrd_path = "${FIRECRACKER_INITRD}"
kernel_args = "console=ttyS0 reboot=k panic=1 pci=off init=/init random.trust_cpu=on"
kvm_device = "/dev/kvm"
default_vcpu_count = 1
default_memory_mib = 256
default_overlay_size_bytes = ${FIRECRACKER_OVERLAY_BYTES}
${e2e_fc_virtiofs_cfg}
${e2e_fc_checkpoint_mode_cfg}

[plugin.runtime.firecracker_pvm]
kernel_image_path = "${FIRECRACKER_KERNEL}"
initrd_path = "${FIRECRACKER_INITRD}"
kernel_args = "console=ttyS0 reboot=k panic=1 pci=off init=/init random.trust_cpu=on"
kvm_device = "/dev/kvm"
default_vcpu_count = 1
default_memory_mib = 256
default_overlay_size_bytes = ${FIRECRACKER_OVERLAY_BYTES}
${e2e_fc_virtiofs_cfg}
${e2e_fc_checkpoint_mode_cfg}

[plugin.runtime.basic_spec]
runsc = ""
runc = ""
kata = ""
firecracker = ""
firecracker-pvm = ""

[plugin.runtime.runtime_binary]
${runtime_binaries}

[plugin.image]
root = "${SANDBOXD_HOME}/image_manager"
distill_fs_bin = "/usr/local/bin/distill_fs"
oss_template = "${CONFIG_DIR}/oss.json"
nydus_template = "${CONFIG_DIR}/registry.json"
nydus_suffix = "_nydus_v3"
oss_auths_path = "${CONFIG_DIR}/oss_auths.json"
registry_auths_path = "${CONFIG_DIR}/registry_auths.json"
cgroup_memory_limit = "0"
EOF
}

prepare_rootfs() {
    rm -rf "${ROOTFS}" "${EROFS_MOUNT_ROOT}" "${HOST_MOUNT}" "${WWW_ROOT}" \
        "${REDIS_ROOTFS}"
    rm -f "${EROFS_ROOTFS}" "${EROFS_MOUNT_IMAGE}" "${REDIS_EROFS_ROOTFS}"
    mkdir -p \
        "${ROOTFS}/bin" \
        "${ROOTFS}/dev" \
        "${ROOTFS}/etc" \
        "${ROOTFS}/mnt/host" \
        "${ROOTFS}/proc" \
        "${ROOTFS}/sys" \
        "${ROOTFS}/tmp" \
        "${ROOTFS}/usr/bin" \
        "${ROOTFS}/var" \
        "${EROFS_MOUNT_ROOT}" \
        "${HOST_MOUNT}" \
        "${WWW_ROOT}"
    chmod 1777 "${ROOTFS}/tmp"

    cp /bin/busybox "${ROOTFS}/bin/busybox"
    cp /usr/local/bin/oom-hog "${ROOTFS}/bin/oom-hog"
    while read -r applet; do
        if [ "${applet}" = "busybox" ]; then
            continue
        fi
        ln -sf /bin/busybox "${ROOTFS}/bin/${applet}"
    done < <(/bin/busybox --list)

    cat > "${ROOTFS}/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
EOF
    cat > "${ROOTFS}/etc/resolv.conf" <<'EOF'
nameserver 8.8.8.8
EOF

    echo "host-mount-ok" > "${HOST_MOUNT}/input.txt"
    echo "sandboxd-network-ok" > "${WWW_ROOT}/health.txt"
    echo "erofs-mount-ok" > "${EROFS_MOUNT_ROOT}/input.txt"
    mkfs.erofs "${EROFS_ROOTFS}" "${ROOTFS}" >/dev/null
    mkfs.erofs "${EROFS_MOUNT_IMAGE}" "${EROFS_MOUNT_ROOT}" >/dev/null

    if [ "${NETWORK_SOAK}" = "1" ]; then
        mkdir -p "${REDIS_ROOTFS}"
        tar -xf "${REDIS_ROOTFS_TAR}" -C "${REDIS_ROOTFS}"
        mkdir -p "${REDIS_ROOTFS}/dev" "${REDIS_ROOTFS}/proc" \
            "${REDIS_ROOTFS}/sys" "${REDIS_ROOTFS}/tmp"
        chmod 1777 "${REDIS_ROOTFS}/tmp"
        mkfs.erofs "${REDIS_EROFS_ROOTFS}" "${REDIS_ROOTFS}" >/dev/null
    fi
}

stop_sandboxd() {
    log "stopping sandboxd and flushing resource ownership"
    local pid="${SANDBOXD_PID}"
    kill -TERM "${pid}" || fail "could not stop sandboxd"
    local attempt
    for attempt in $(seq 1 300); do
        if ! kill -0 "${pid}" >/dev/null 2>&1; then
            local status=0
            wait "${pid}" || status=$?
            SANDBOXD_PID=""
            [ "${status}" -eq 0 ] || fail "sandboxd shutdown exited with status ${status}"
            if ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
                fail "sandbox bridge remained after shutdown"
            fi
            local links taps
            links="$(ip -o link show)" || fail "could not inspect network links after shutdown"
            taps="$(printf '%s\n' "${links}" | awk -F ': ' '$2 ~ /^tap\./ { print $2 }')"
            [ -z "${taps}" ] || fail "sandbox TAPs remained after shutdown"
            return
        fi
        sleep 0.1
    done
    kill -KILL "${pid}" >/dev/null 2>&1 || true
    wait "${pid}" >/dev/null 2>&1 || true
    SANDBOXD_PID=""
    fail "sandboxd did not shut down within 30 seconds"
}

crash_sandboxd() {
    log "crashing sandboxd to exercise recovery"
    kill -9 "${SANDBOXD_PID}"
    wait "${SANDBOXD_PID}" >/dev/null 2>&1 || true
    SANDBOXD_PID=""
}

crash_and_restart_sandboxd() {
    crash_sandboxd
    start_sandboxd
}

reboot_fence_request() {
    local method="$1" path="$2" want="$3" code
    code="$(curl --noproxy '*' --unix-socket /run/sandboxd/reboot.sock --max-time 8 \
        -sS -o /dev/null -w '%{http_code}' -X "${method}" "http://localhost/${path}")" ||
        fail "reboot fence request failed: ${method} ${path}"
    assert_eq "${code}" "${want}" "reboot fence ${method} ${path}"
}

wait_for_reboot_fence_recovery() {
    local i
    for i in $(seq 1 60); do
        if /usr/local/bin/sbox --address "${SOCKET}" --timeout 1s check 2>/dev/null |
            grep -q '^Healthz status: SERVING[[:space:]]*$'; then
            return
        fi
        sleep 1
    done
    fail "sandboxd did not finish recovery for the reboot fence test"
}

run_reboot_fence_restart() {
    log "testing reboot fence persistence across sandboxd restart"
    local attempt=00000000000000000001-00000000000000000000000000000001
    local other=00000000000000000002-00000000000000000000000000000002
    wait_for_reboot_fence_recovery
    reboot_fence_request GET available 204
    reboot_fence_request PUT "close/${attempt}" 204
    reboot_fence_request GET "drained/${attempt}" 204
    crash_and_restart_sandboxd
    reboot_fence_request GET available 409
    reboot_fence_request PUT "open/${other}" 409
    wait_for_reboot_fence_recovery
    reboot_fence_request GET "drained/${attempt}" 204
    reboot_fence_request PUT "open/${attempt}" 204
    reboot_fence_request GET available 204
    reboot_fence_request PUT "close/${attempt}" 409
    log "reboot fence restart verified"
}

start_sandboxd() {
    log "starting sandboxd"
    /usr/local/bin/sandboxd \
        --root "${SANDBOXD_HOME}" \
        --config "${CONFIG_FILE}" \
        --socket "${SOCKET}" \
        --log-level debug \
        --log-file "${LOG_FILE}" \
        --http-address "127.0.0.1:23001" &
    SANDBOXD_PID=$!

    local i
    for i in $(seq 1 60); do
        if ! kill -0 "${SANDBOXD_PID}" >/dev/null 2>&1; then
            fail "sandboxd exited during startup"
        fi
        if [ -S "${SOCKET}" ] && /usr/local/bin/sbox --address "${SOCKET}" --timeout 5s check >/dev/null 2>&1; then
            log "sandboxd socket ready"
            return 0
        fi
        sleep 1
    done
    fail "sandboxd did not become ready"
}

start_gateway_httpd() {
    local i
    for i in $(seq 1 20); do
        if ip addr show "${BRIDGE_NAME}" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    ip addr show "${BRIDGE_NAME}" >/dev/null 2>&1 || fail "sandbox bridge ${BRIDGE_NAME} was not created"

    /bin/busybox httpd -f -p "${GATEWAY_IP}:${HTTP_PORT}" -h "${WWW_ROOT}" &
    HTTPD_PID=$!
}

start_direct_dns_fixture() {
    log "starting isolated direct DNS fixture"
    ip address add "${DIRECT_DNS_IP}/32" dev lo
    DIRECT_DNS_ALIAS_ADDED=1
    dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts \
        --bind-interfaces --listen-address="${DIRECT_DNS_IP}" --port=53 \
        --host-record="${DIRECT_DNS_NAME%.},${DIRECT_DNS_ANSWER}" \
        --pid-file= >/tmp/sandboxd-direct-dns.log 2>&1 &
    DIRECT_DNS_PID=$!
    local attempt
    for attempt in $(seq 1 30); do
        if ! kill -0 "${DIRECT_DNS_PID}" >/dev/null 2>&1; then
            cat /tmp/sandboxd-direct-dns.log >&2
            fail "direct DNS fixture exited during startup"
        fi
        if /bin/timeout 2 /bin/busybox nslookup -type=A "${DIRECT_DNS_NAME}" "${DIRECT_DNS_IP}" \
            2>/dev/null | grep -Fq "${DIRECT_DNS_ANSWER}"; then
            return 0
        fi
        sleep 0.1
    done
    cat /tmp/sandboxd-direct-dns.log >&2
    fail "direct DNS fixture did not answer during readiness checks"
}

assert_direct_resolver_query() {
    local got
    # Bound the host-side exec process without leaving a timeout watchdog
    # inside the sandbox. Do not specify a DNS server: exercise resolv.conf.
    got="$(timeout -k 2s 10s /usr/local/bin/sbox --address "${SOCKET}" --timeout 10s \
        exec "${SANDBOX_ID}" /bin/nslookup -type=A "${DIRECT_DNS_NAME}")" ||
        fail "direct resolver query failed or timed out"
    printf '%s\n' "${got}" | grep -Fq "${DIRECT_DNS_ANSWER}" ||
        fail "direct resolver query did not return the fixture address: ${got}"
}

sbox_cmd() {
    /usr/local/bin/sbox --address "${SOCKET}" --timeout 30s "$@"
}

assert_sandbox_stats_field() {
    local sandbox_id="$1"
    local field="$2"
    local stats
    # Read to EOF so the CLI can finish writing before checking a field.
    stats="$(sbox_cmd stats "${sandbox_id}")" ||
        fail "stats command failed for sandbox ${sandbox_id}"
    [[ "${stats}" == *"${field}"* ]] ||
        fail "stats output for sandbox ${sandbox_id} is missing ${field}: ${stats}"
}

set_network_policy() {
    local sandbox_id="$1"
    local policy="$2"
    shift 2
    /usr/local/bin/network-policy-client \
        --address "${SOCKET}" \
        --sandbox-id "${sandbox_id}" \
        --policy "${policy}" \
        "$@"
}

http_get_without_proxy() {
    local address="$1"
    local port="$2"
    local path="$3"
    printf 'GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n' \
        "${path}" "${address}" |
        /bin/nc -w 2 "${address}" "${port}" |
        tr -d '\r' |
        awk 'body { print } /^$/ { body = 1 }' |
        tail -1
}

assert_eq() {
    local got="$1"
    local want="$2"
    local name="$3"
    if [ "${got}" != "${want}" ]; then
        fail "${name}: got ${got@Q}, want ${want@Q}"
    fi
}

run_network_acl_checks() {
    local runtime_name="$1"
    local log_slug="$2"

    log "testing ${runtime_name} network ACL updates"
    set_network_policy "${SANDBOX_ID}" deny-all
    if sbox_cmd exec "${SANDBOX_ID}" /bin/wget -T 2 -O- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt" \
        >"/tmp/${log_slug}-acl-deny.log" 2>&1; then
        cat "/tmp/${log_slug}-acl-deny.log" >&2
        fail "${runtime_name} deny-all policy allowed gateway HTTP"
    fi
    if ! grep -Eiq 'wget: .*timed out' "/tmp/${log_slug}-acl-deny.log"; then
        cat "/tmp/${log_slug}-acl-deny.log" >&2
        fail "${runtime_name} expected wget timeout under deny-all"
    fi

    set_network_policy "${SANDBOX_ID}" allow-http \
        --peer-address "${GATEWAY_IP}" \
        --peer-port "${HTTP_PORT}"
    local got
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" \
        "${runtime_name} allowlisted gateway HTTP"

    set_network_policy "${SANDBOX_ID}" dns-deny-all
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/awk \
        '/^nameserver / { print $2; exit }' /etc/resolv.conf)"
    assert_eq "${got}" "${GATEWAY_IP}" "${runtime_name} managed resolver"
    if sbox_cmd exec "${SANDBOX_ID}" \
        /bin/timeout 2 /bin/nslookup blocked.invalid \
        >"/tmp/${log_slug}-dns-deny.log" 2>&1; then
        cat "/tmp/${log_slug}-dns-deny.log" >&2
        fail "${runtime_name} DNS deny-all policy allowed a query"
    fi

    set_network_policy "${SANDBOX_ID}" clear
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" \
        "${runtime_name} cleared network policy"
}

run_dnat_check() {
    local runtime="$1"
    local runtime_name="$2"
    local rootfs="$3"
    local memory_mb="$4"
    local expected="${runtime}-dnat-ok"

    log "testing ${runtime_name} DNAT port forwarding"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${runtime}" \
        --sandbox-id "sbox-e2e-${runtime}-dnat" \
        --rootfs "${rootfs}" \
        --port "tcp:${DNAT_HOST_PORT}:${DNAT_GUEST_PORT}" \
        --cpu-millicores 100 \
        --memory-mb "${memory_mb}" \
        /bin/sh -c "mkdir -p /var/www; \
            echo ${expected} > /var/www/health.txt; \
            exec /bin/httpd -f -p 0.0.0.0:${DNAT_GUEST_PORT} -h /var/www")"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300

    local dnat_target_ip
    dnat_target_ip="$(iptables -t nat -S PREROUTING | awk \
        -v port="${DNAT_HOST_PORT}" \
        '$0 ~ "--dport " port {
            for (field = 1; field <= NF; field++) {
                if ($field == "--to-destination") {
                    split($(field + 1), destination, ":")
                    print destination[1]
                    exit
                }
            }
        }')"
    [ -n "${dnat_target_ip}" ] ||
        fail "${runtime_name} DNAT target IP is missing"

    local direct_response=""
    local dnat_response=""
    local dnat_attempt
    for dnat_attempt in $(seq 1 100); do
        direct_response="$(http_get_without_proxy \
            "${dnat_target_ip}" "${DNAT_GUEST_PORT}" /health.txt || true)"
        if [ "${direct_response}" = "${expected}" ]; then
            break
        fi
        sleep 0.1
    done
    if [ "${direct_response}" != "${expected}" ]; then
        sbox_cmd exec "${SANDBOX_ID}" /bin/netstat -ltn >&2 || true
        sbox_cmd exec "${SANDBOX_ID}" /bin/ip address show >&2 || true
        sbox_cmd exec "${SANDBOX_ID}" /bin/ip route show >&2 || true
        ping -c 1 -W 1 "${dnat_target_ip}" >&2 || true
        ip neigh show "${dnat_target_ip}" >&2 || true
        bridge fdb show >&2 || true
        iptables -t nat -nvL OUTPUT >&2 || true
        iptables -t nat -nvL PREROUTING >&2 || true
    fi
    assert_eq "${direct_response}" "${expected}" \
        "${runtime_name} published service"

    for dnat_attempt in $(seq 1 100); do
        dnat_response="$(http_get_without_proxy \
            "${GATEWAY_IP}" "${DNAT_HOST_PORT}" /health.txt || true)"
        if [ "${dnat_response}" = "${expected}" ]; then
            break
        fi
        sleep 0.1
    done
    if [ "${dnat_response}" != "${expected}" ]; then
        iptables -t nat -nvL OUTPUT >&2 || true
        iptables -t nat -nvL PREROUTING >&2 || true
        iptables -t nat -nvL POSTROUTING >&2 || true
        ip route show >&2 || true
    fi
    assert_eq "${dnat_response}" "${expected}" \
        "${runtime_name} local DNAT"

    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

run_host_mount_rw_check() {
    local runtime="$1"
    local rootfs="$2"
    local suffix="$3"
    log "testing ${suffix} writable host mounts, rotation, and checkpoint/restore"
    RUNTIME="${runtime}" ROOTFS="${rootfs}" SOCKET="${SOCKET}" \
        CASE_ID="${suffix}-rw" TEST_DIR="${SANDBOXD_HOME}/${suffix}-rw" \
        KEEP_RUNNING=0 bash /usr/local/bin/sandboxd-host-mount-rw
}

checkpoint_memory_mb() {
    local runtime="$1"
    local platform="$2"
    # The 100 MiB write can still be in the page cache at the first
    # checkpoint. Leave room for the runtime and snapshot work as well.
    case "${runtime}:${platform}" in
        firecracker:*|firecracker-pvm:*|runsc:kvm|runsc:systrap)
            printf '256\n' ;;
        *)
            printf '128\n' ;;
    esac
}

run_checkpoint_restore_check() {
    local runtime="$1"
    local rootfs="$2"
    local suffix="${runtime}"
    local compress=true
    if [ "${runtime}" = runsc ] && [ "${RUNSC_CHECKPOINT_MODE:-}" = incremental ]; then
        compress=false
    fi
    local storage_mb=64
    if [ "${runtime}" = "runsc" ]; then
        suffix="${runtime}-${RUNSC_PLATFORM}"
        # The 100 MiB /tmp/blob now shares the writable layer with the checkpoint markers.
        storage_mb=192
    fi
    local source_id="sbox-e2e-${suffix}-cr-source"
    local target_id="sbox-e2e-${suffix}-cr-target"
    local request_file="/tmp/${suffix}-checkpoint-request.json"
    local checkpoint_parent="${SANDBOXD_HOME}/e2e-checkpoints"
    local checkpoint_root="${checkpoint_parent}/${suffix}"
	local checkpoint_dir=""
	local checkpoint_count=10
	local memory_mb
	memory_mb="$(checkpoint_memory_mb "${runtime}" "${RUNSC_PLATFORM}")"
	local extra_config_args=()
	local checkpoint_mount_args=()
	if [ "${runtime}" = runsc ] && [ "${RUNSC_CHECKPOINT_MODE:-}" = incremental ]; then
		extra_config_args=(
			--extra-config
			'{"fileBackedTmpfsMounts":[{"target":"/var/lib/akernel-image-snapshots","sizeMB":16}]}'
		)
	fi
	if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
		extra_config_args=(
			--extra-config
			'{"nativeWritableMounts":[{"target":"/var/lib/native-checkpoint"}]}'
		)
		if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
			checkpoint_mount_args=(
				--mount "${HOST_MOUNT}:/mnt/host:bind:ro"
			)
		fi
	fi

    log "testing ${suffix} ${checkpoint_count} consecutive checkpoints and restoring the last"
    mkdir -p "${checkpoint_parent}"
    rm -rf -- "${checkpoint_root}"
    mkdir -p "${checkpoint_root}"
    rm -f -- "${request_file}"
    SANDBOX_ID="$(checkpoint-restore \
        --action start \
        --socket "${SOCKET}" \
        --runtime "${runtime}" \
        --rootfs "${rootfs}" \
        --sandbox-id "${source_id}" \
		--request-file "${request_file}" \
		--memory-mb "${memory_mb}" \
		--storage-mb "${storage_mb}" \
		"${extra_config_args[@]}" \
		"${checkpoint_mount_args[@]}")"
    assert_eq "${SANDBOX_ID}" "${source_id}" "${suffix} checkpoint source ID"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300
    if { [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; } &&
        [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        local mounted
        mounted="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
        assert_eq "${mounted}" "host-mount-ok" \
            "${suffix} checkpoint source virtio-fs mount"
        if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'echo unexpected > /mnt/host/checkpoint-write' \
            >/tmp/firecracker-checkpoint-mount-write.log 2>&1; then
            cat /tmp/firecracker-checkpoint-mount-write.log >&2
            fail "${suffix} checkpoint source virtio-fs mount was writable"
        fi
    fi
    sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo checkpoint-state-ok > /var/checkpoint-persist'
    if [ "${runtime}" = "runsc" ]; then
        sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'printf "192.0.2.10 hosts-checkpoint\n" > /etc/hosts'
    fi
    if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
        local native_fstype
        native_fstype="$(sbox_cmd exec "${SANDBOX_ID}" /bin/awk \
            '$2 == "/var/lib/native-checkpoint" { print $3 }' /proc/mounts)"
        assert_eq "${native_fstype}" "ext4" \
            "${suffix} native writable mount filesystem"
        sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'echo native-checkpoint-ok > /var/lib/native-checkpoint/state'
    fi

    local before=""
    local attempt
    # The workload writes a 100MiB blob before starting the counter; on
    # slow CI runners (runsc-kvm) that can outlast a short budget, so
    # allow up to ~60s for the first counter value.
    for attempt in $(seq 1 600); do
        before="$(sbox_cmd exec "${SANDBOX_ID}" \
            /bin/cat /var/checkpoint-counter 2>/dev/null || true)"
        if [[ "${before}" =~ ^[0-9]+$ ]] && [ "${before}" -gt 2 ]; then
            break
        fi
        sleep 0.1
    done
    [[ "${before}" =~ ^[0-9]+$ ]] && [ "${before}" -gt 2 ] ||
        fail "${suffix} checkpoint source counter is invalid: ${before@Q}"

    local checkpoint_index
    local previous_checkpoint_dir=""
    local restore_floor=""
    local source_after=""
    for checkpoint_index in $(seq 1 "${checkpoint_count}"); do
        checkpoint_dir="${checkpoint_root}/${checkpoint_index}"
        sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            "printf '%s\\n' '${checkpoint_index}' > /var/checkpoint-generation"
        if [ "${runtime}" = runsc ] && [ "${RUNSC_CHECKPOINT_MODE:-}" = incremental ]; then
            sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
                "echo '${checkpoint_index}' > /var/lib/akernel-image-snapshots/generation"
        fi
        restore_floor="${before}"
        log "checkpointing ${suffix} source ${checkpoint_index}/${checkpoint_count}"
        checkpoint-restore \
            --action checkpoint \
            --socket "${SOCKET}" \
            --sandbox-id "${source_id}" \
            --request-file "${request_file}" \
            --checkpoint-dir "${checkpoint_dir}" \
            --checkpoint-timeout-seconds 180 \
            --compress="${compress}" \
            --leave-running=true
        # Accept both the legacy v1 single-file archive and the v2 directory
        # layout (manifest.json + vmstate + memory + overlay.ext4).
        if [ "${runtime}" = runsc ] && [ "${RUNSC_CHECKPOINT_MODE:-}" = incremental ]; then
            jq -e '.version == 2 and (.generation | length > 0) and
                   ([.filestores[].file] == ["filestore-0", "filestore-1"]) and
                   ([.filestores[].resource_path] == ["/", "/var/lib/akernel-image-snapshots"])' \
                "${checkpoint_dir}/runsc/manifest.json" >/dev/null ||
                fail "${suffix} invalid automatic checkpoint"
        elif [ ! -s "${checkpoint_dir}/checkpoint.img" ] &&
            [ ! -s "${checkpoint_dir}/manifest.json" ]; then
            fail "${suffix} checkpoint ${checkpoint_index} artifact is missing or empty"
        fi
        if { [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; } &&
            [ -s "${checkpoint_dir}/manifest.json" ]; then
            # Default (checkpoint_mode=full) keeps every generation Full;
            # the incremental case starts with a Full baseline and then
            # expects SoftDirty rolling generations.
            if [ -n "${FIRECRACKER_CHECKPOINT_MODE}" ] &&
                [ "${checkpoint_index}" -gt 1 ]; then
                assert_snapshot_type "${checkpoint_dir}" "SoftDirty" \
                    "${suffix} rolling checkpoint ${checkpoint_index}"
            else
                assert_snapshot_type "${checkpoint_dir}" "Full" \
                    "${suffix} baseline checkpoint ${checkpoint_index}"
            fi
            if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
                [ -s "${checkpoint_dir}/virtiofs.state" ] ||
                    fail "${suffix} checkpoint ${checkpoint_index} lacks virtiofs.state"
                jq -e '
                    .virtio_fs == true and
                    (.digests["virtiofs.state"] |
                        test("^[0-9a-f]{64}$")) and
                    (.compat.virtiofsd |
                        test("^[0-9a-f]{64}$"))
                ' "${checkpoint_dir}/manifest.json" >/dev/null ||
                    fail "${suffix} checkpoint ${checkpoint_index} lacks virtio-fs metadata"
            fi
        fi

        source_after=""
        for attempt in $(seq 1 600); do
            source_after="$(sbox_cmd exec "${SANDBOX_ID}" \
                /bin/cat /var/checkpoint-counter 2>/dev/null || true)"
            if [[ "${source_after}" =~ ^[0-9]+$ ]] &&
                [ "${source_after}" -gt "${before}" ]; then
                break
            fi
            sleep 0.1
        done
        [[ "${source_after}" =~ ^[0-9]+$ ]] &&
            [ "${source_after}" -gt "${before}" ] ||
            fail "${suffix} source stopped after checkpoint ${checkpoint_index}"
        before="${source_after}"

        if [ -n "${previous_checkpoint_dir}" ]; then
            rm -rf -- "${previous_checkpoint_dir}"
        fi
        previous_checkpoint_dir="${checkpoint_dir}"
    done
    local source_network
    source_network="$(sbox_cmd exec "${SANDBOX_ID}" \
        /bin/wget -qO- "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${source_network}" "sandboxd-network-ok" \
        "${suffix} source network after checkpoint"

    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
    SANDBOX_ID="$(checkpoint-restore \
        --action restore \
        --socket "${SOCKET}" \
        --target-id "${target_id}" \
        --request-file "${request_file}" \
        --checkpoint-dir "${checkpoint_dir}")"
    assert_eq "${SANDBOX_ID}" "${target_id}" "${suffix} restored sandbox ID"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300

    local persisted
    persisted="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /var/checkpoint-persist)"
    assert_eq "${persisted}" "checkpoint-state-ok" "${suffix} restored writable state"
    if [ "${runtime}" = "runsc" ]; then
        assert_eq "$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/hosts)" \
            "192.0.2.10 hosts-checkpoint" "${suffix} restored hosts content"
    fi
    if { [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; } &&
        [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        local restored_mount
        restored_mount="$(sbox_cmd exec "${SANDBOX_ID}" \
            /bin/cat /mnt/host/input.txt)"
        assert_eq "${restored_mount}" "host-mount-ok" \
            "${suffix} restored virtio-fs mount"
        if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'echo unexpected > /mnt/host/restored-write' \
            >/tmp/firecracker-restored-mount-write.log 2>&1; then
            cat /tmp/firecracker-restored-mount-write.log >&2
            fail "${suffix} restored virtio-fs mount was writable"
        fi
    fi
    if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
        local restored_init
        restored_init="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'for namespace in mnt pid uts ipc; do test "$(readlink /proc/self/ns/$namespace)" = "$(readlink /proc/1/ns/$namespace)" || exit 1; done; test "$(hostname)" = akernel; cat /proc/1/comm')"
        assert_eq "${restored_init}" "sh" \
            "${suffix} restored exec joined sandbox namespaces"
        local restored_native
        restored_native="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat \
            /var/lib/native-checkpoint/state)"
        assert_eq "${restored_native}" "native-checkpoint-ok" \
            "${suffix} restored native writable mount"
    fi
    local restored_generation
    restored_generation="$(sbox_cmd exec "${SANDBOX_ID}" \
        /bin/cat /var/checkpoint-generation)"
    assert_eq "${restored_generation}" "${checkpoint_count}" \
        "${suffix} restored the final checkpoint"
    if [ "${runtime}" = runsc ] && [ "${RUNSC_CHECKPOINT_MODE:-}" = incremental ]; then
        assert_eq "$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /var/lib/akernel-image-snapshots/generation)" \
            "${checkpoint_count}" "${suffix} restored managed mount generation"
    fi
    if ! sbox_cmd exec "${SANDBOX_ID}" \
        /bin/sh -c 'test ! -e /var/checkpoint-restarted'; then
        fail "${suffix} restore re-executed the sandbox entrypoint"
    fi
    local restored=""
    for attempt in $(seq 1 600); do
        restored="$(sbox_cmd exec "${SANDBOX_ID}" \
            /bin/cat /var/checkpoint-counter 2>/dev/null || true)"
        if [[ "${restored}" =~ ^[0-9]+$ ]] &&
            [ "${restored}" -ge "${restore_floor}" ]; then
            break
        fi
        sleep 0.1
    done
    [[ "${restored}" =~ ^[0-9]+$ ]] &&
        [ "${restored}" -ge "${restore_floor}" ] ||
        fail "${suffix} restored counter lost final checkpoint state: before=${restore_floor} restored=${restored}"
    # Each iteration syncs the guest filesystems. With virtio-fs that can
    # exceed 300ms, so use the same bounded progress wait as the source.
    local advanced=""
    for attempt in $(seq 1 600); do
        advanced="$(sbox_cmd exec "${SANDBOX_ID}" \
            /bin/cat /var/checkpoint-counter 2>/dev/null || true)"
        if [[ "${advanced}" =~ ^[0-9]+$ ]] &&
            [ "${advanced}" -gt "${restored}" ]; then
            break
        fi
        sleep 0.1
    done
    [[ "${advanced}" =~ ^[0-9]+$ ]] && [ "${advanced}" -gt "${restored}" ] ||
        fail "${suffix} restored process stopped: ${restored} -> ${advanced}"
    local restored_network
    restored_network="$(sbox_cmd exec "${SANDBOX_ID}" \
        /bin/wget -qO- "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${restored_network}" "sandboxd-network-ok" "${suffix} restored network"

    if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
        run_firecracker_post_restore_chain \
            "${suffix}" "${checkpoint_root}" "${advanced}" "${request_file}"
    fi
    if [ "${runtime}" = "runsc" ] && [ -n "${RUNSC_CHECKPOINT_MODE:-}" ]; then
        run_runsc_clone_check "${checkpoint_dir}" "${request_file}"
    fi

    if [ "${runtime}" = "runsc" ]; then
        local hosts_state hosts_dir restored_hosts_id
        for hosts_state in empty deleted; do
            log "testing ${suffix} ${hosts_state} hosts checkpoint/restore"
            if [ "${hosts_state}" = "empty" ]; then
                sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c ': > /etc/hosts'
            else
                sbox_cmd exec "${SANDBOX_ID}" /bin/rm /etc/hosts
            fi
            hosts_dir="${checkpoint_root}/hosts-${hosts_state}"
            checkpoint-restore --action checkpoint --socket "${SOCKET}" \
                --sandbox-id "${SANDBOX_ID}" --checkpoint-dir "${hosts_dir}" \
                --checkpoint-timeout-seconds 180 --compress="${compress}" --leave-running=true
            sbox_cmd delete "${SANDBOX_ID}"
            SANDBOX_ID="${target_id}-hosts-${hosts_state}"
            restored_hosts_id="$(checkpoint-restore --action restore --socket "${SOCKET}" \
                --target-id "${SANDBOX_ID}" --request-file "${request_file}" \
                --checkpoint-dir "${hosts_dir}")"
            assert_eq "${restored_hosts_id}" "${SANDBOX_ID}" "${suffix} ${hosts_state} hosts restore ID"
            wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300
            if [ "${hosts_state}" = "empty" ]; then
                sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'test -f /etc/hosts && test ! -L /etc/hosts && test ! -s /etc/hosts'
            else
                sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'test ! -e /etc/hosts && test ! -L /etc/hosts'
            fi
            log "${suffix} ${hosts_state} hosts survived checkpoint/restore"
        done
    fi

    rm -rf -- "${checkpoint_root}"
    [ ! -e "${checkpoint_root}" ] || fail "${suffix} caller cleanup retained checkpoint"
    persisted="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /var/checkpoint-persist)"
    assert_eq "${persisted}" "checkpoint-state-ok" \
        "${suffix} target independent of checkpoint directory"
    if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
        persisted="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat \
            /var/lib/native-checkpoint/state)"
        assert_eq "${persisted}" "native-checkpoint-ok" \
            "${suffix} native mount independent of checkpoint directory"
        if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
            run_firecracker_stopped_checkpoint_check "${checkpoint_root}" "${request_file}"
        fi
    fi
    if [ "${runtime}" = runsc ]; then
        local sentry_pid native_state
        native_state="${SANDBOXD_ROOT}/runsc/${SANDBOX_ID}_sandbox:${SANDBOX_ID}.state"
        sentry_pid="$(jq -er --arg id "${SANDBOX_ID}" 'select(.id == $id) | .sandbox.pid | select(. > 1)' "${native_state}")"
        tr '\0' '\n' <"/proc/${sentry_pid}/cmdline" | grep -Fx -- "${SANDBOX_ID}" >/dev/null || \
            fail "sentry PID ${sentry_pid} does not belong to ${SANDBOX_ID}"
        crash_sandboxd
        kill -KILL "${sentry_pid}"
        wait_for_process_exit "${sentry_pid}" "offline restored runsc sentry"
        start_sandboxd
        assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_RUNTIME_STOPPED 137
    fi
    if [[ "$runtime" == firecracker && "$FIRECRACKER_CHECKPOINT_MODE" == incremental ]]; then
        run_firecracker_unconfirmed_stop_check "$checkpoint_root" "$request_file"
    fi
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

# The incremental writer creates its memory file before pausing the guest.
# Hold this VMM across that boundary so only the post-capture stop loses
# identity, irrespective of scheduling or snapshot speed.
run_firecracker_unconfirmed_stop_check() {
    local root="$1" request="$2" source="$SANDBOX_ID" target=sbox-e2e-fc-unconfirmed-restore
    local state="$SANDBOXD_ROOT/containers/$source/firecracker/state.json"
    local pid identity output
    pid="$(jq -er '.pid | select(. > 1)' "$state")"
    identity="/proc/$pid/cmdline"
    tr '\0' '\n' < "$identity" | grep -Fx -- "$source" >/dev/null || fail "unexpected Firecracker PID $pid"
    mkdir -p "$root"
    output="$root/checkpoint.log"
    sbox_cmd exec "$source" /bin/sh -c 'echo retained-after-stop >/tmp/stop-proof'
    checkpoint-restore --action checkpoint --socket "$SOCKET" --sandbox-id "$source" \
        --checkpoint-dir "$root/base" --snapshot-type Full --leave-running=true
    (
        kill -STOP "$pid"
        trap 'kill -CONT "$pid" 2>/dev/null || true' EXIT
        checkpoint-restore --action checkpoint --socket "$SOCKET" --sandbox-id "$source" \
            --checkpoint-dir "$root/retained" --snapshot-type SoftDirty --leave-running=false >"$output" 2>&1 &
        local rpc=$!
        for ((i=0; i<500; i++)); do
            [[ ! -e "$root/retained/memory" ]] || break
            kill -0 "$rpc" 2>/dev/null || break
            sleep 0.02
        done
        [[ -e "$root/retained/memory" ]] || fail "checkpoint did not reach memory layout"
        mount --bind /dev/null "$identity"
        trap 'umount "$identity"; kill -CONT "$pid" 2>/dev/null || true' EXIT
        kill -CONT "$pid"
        trap 'umount "$identity"' EXIT
        if wait "$rpc"; then fail "checkpoint acknowledged an unconfirmed source stop"; fi
        grep -F 'Unavailable' "$output" >/dev/null && grep -F "sealed checkpoint retained at $root/retained" "$output" >/dev/null ||
            { cat "$output" >&2; fail "unexpected sealed checkpoint error"; }
        kill -0 "$pid"
        jq -e '.exited != true' "$state" >/dev/null
        local restored
        restored="$(checkpoint-restore --action restore --socket "$SOCKET" --request-file "$request" \
            --target-id "$target" --checkpoint-dir "$root/retained")"
        assert_eq "$restored" "$target" "retained Firecracker checkpoint target"
        wait_for_exec_output "$target" retained-after-stop /bin/cat /tmp/stop-proof
        sbox_cmd exec "$target" /bin/sh -c 'test ! -e /var/checkpoint-restarted'
    )
    sbox_cmd delete "$source"
    wait_for_process_exit "$pid" "source after Delete retry"
    SANDBOX_ID="$target"
    rm -r -- "$root"
    log "restored sealed Firecracker checkpoint while source identity was unreadable"
}

run_firecracker_stopped_checkpoint_check() {
    local checkpoint="$1" request="$2" source="${SANDBOX_ID}"
    local state="${SANDBOXD_ROOT}/containers/${source}/firecracker/state.json"
    local socket socket_dir pid
    socket="$(jq -er '.virtio_fs.socket_path' "${state}")"
    socket_dir="$(dirname "${socket}")"
    pid="$(jq -er '.pid' "${state}")"
    [ -S "${socket}" ] || fail "source virtio-fs socket is missing"
    # Keep the live process and its socket intact while its identity is unreadable.
    (
        local identity="/proc/${pid}/cmdline" delete_error
        mount --bind /dev/null "${identity}"
        trap 'umount "${identity}"' EXIT
        if delete_error="$(sbox_cmd delete "${source}" 2>&1)"; then
            fail "Delete succeeded with an unreadable source identity"
        fi
        [[ "${delete_error}" == *Unavailable* && "${delete_error}" == *"${identity}"* ]] ||
            fail "unexpected source identity error: ${delete_error}"
        kill -0 "${pid}"
        jq -e '.exited != true' "${state}" >/dev/null
    )
    sbox_cmd exec "${source}" /bin/sh -c 'echo stopped-checkpoint >/tmp/checkpoint-marker'
    (
        mount --bind "${socket_dir}" "${socket_dir}"
        trap 'umount "${socket_dir}"' EXIT
        mount -o remount,bind,ro "${socket_dir}"
        checkpoint-restore --action checkpoint --socket "${SOCKET}" --sandbox-id "${source}" \
            --checkpoint-dir "${checkpoint}" --checkpoint-timeout-seconds 180 --leave-running=false
        wait_for_process_exit "${pid}" "non-live checkpoint source VMM"
        wait_for_state "${source}" SANDBOX_STATE_EXITED
        local delete_error
        if delete_error="$(sbox_cmd delete "${source}" 2>&1)"; then
            fail "source Delete succeeded with read-only virtio-fs socket"
        fi
        [[ "${delete_error}" == *"FailedPrecondition"* && "${delete_error}" == *"${socket}"* ]] ||
            fail "unexpected source cleanup error: ${delete_error}"
    )
    sbox_cmd delete "${source}"
    [ ! -e "${socket_dir}" ] || fail "source socket directory survived Delete retry"
    SANDBOX_ID="$(checkpoint-restore --action restore --socket "${SOCKET}" --request-file "${request}" \
        --target-id sbox-e2e-fc-stopped-restore --checkpoint-dir "${checkpoint}")"
    wait_for_exec_output "${SANDBOX_ID}" stopped-checkpoint /bin/cat /tmp/checkpoint-marker
    sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'test ! -e /var/checkpoint-restarted'
    rm -r -- "${checkpoint}"
    log "restored non-live Firecracker checkpoint after source virtio-fs cleanup failed"
}

# Verify immutable reusable artifacts, independent writable clones, and another
# checkpoint made from a restored sandbox. The caller also deletes all named
# artifacts and checks that the original restored target still works.
run_runsc_clone_check() {
    local checkpoint_dir="$1" request_file="$2"
    local clone_id="sbox-e2e-runsc-${RUNSC_PLATFORM}-filestore-clone"
    local restored_point="${checkpoint_dir}-after-restore"
    local before_hash after_hash
    local -a saved=("${checkpoint_dir}/checkpoint.img")
    if [ "${RUNSC_CHECKPOINT_MODE}" = incremental ]; then
        saved=("${checkpoint_dir}"/runsc/*)
    fi
    before_hash="$(sha256sum "${saved[@]}")"
    checkpoint-restore --action restore --socket "${SOCKET}" \
        --target-id "${clone_id}" --request-file "${request_file}" \
        --checkpoint-dir "${checkpoint_dir}" >/dev/null
    sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'echo original > /var/filestore-clone-isolation'
    sbox_cmd exec "${clone_id}" /bin/sh -c 'test ! -e /var/filestore-clone-isolation'
    sbox_cmd exec "${clone_id}" /bin/sh -c 'echo clone > /var/filestore-clone-isolation'
    assert_eq "$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /var/filestore-clone-isolation)" \
        "original" "runsc restored clones have private writable state"
    if [ "${RUNSC_CHECKPOINT_MODE}" = incremental ]; then
        local marker=/var/lib/akernel-image-snapshots/clone
        sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c "echo source > ${marker}"
        sbox_cmd exec "${clone_id}" /bin/sh -c "test ! -e ${marker} && echo clone > ${marker}"
        assert_eq "$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat "${marker}")" "source" "private managed mount"
    fi
    after_hash="$(sha256sum "${saved[@]}")"
    assert_eq "${after_hash}" "${before_hash}" "runsc restore must not mutate filestore artifacts"
    sbox_cmd delete "${clone_id}"
    checkpoint-restore --action checkpoint --socket "${SOCKET}" \
        --sandbox-id "${SANDBOX_ID}" --checkpoint-dir "${restored_point}" \
        --checkpoint-timeout-seconds 180 --compress=false --leave-running=true
    checkpoint-restore --action restore --socket "${SOCKET}" \
        --target-id "${clone_id}" --request-file "${request_file}" \
        --checkpoint-dir "${restored_point}" >/dev/null
    assert_eq "$(sbox_cmd exec "${clone_id}" /bin/cat /var/filestore-clone-isolation)" \
        "original" "runsc checkpoint after restore preserves writable state"
    if [ "${RUNSC_CHECKPOINT_MODE}" = incremental ]; then
        assert_eq "$(sbox_cmd exec "${clone_id}" /bin/cat "${marker}")" "source" "restored managed mount"
    fi
    sbox_cmd delete "${clone_id}"
}

# run_firecracker_post_restore_chain exercises the checkpoint-after-restore
# path and the lineage-loss Full fallback on the already restored sandbox.
# It runs with SANDBOX_ID pointing at the running restored target and leaves
# the sandbox deleted on success. In the incremental case this covers the
# post-restore Incremental baseline (and the VMM's arm-after-Incremental
# fix: the generation after it must be a SoftDirty window delta); with the
# default configuration everything stays Full.
run_firecracker_post_restore_chain() {
    local suffix="$1"
    local checkpoint_root="$2"
    local counter_floor="$3"
    local request_file="$4"
    local sandbox_id="${SANDBOX_ID}"
    local incremental=""
    [ -n "${FIRECRACKER_CHECKPOINT_MODE}" ] && incremental=1

    log "testing ${suffix} checkpoint-after-restore chain"
    sbox_cmd exec "${sandbox_id}" /bin/sh -c \
        'echo post-restore-ok > /var/checkpoint-post-restore'

    # Generation taken from a restored VM.
    local post1="${checkpoint_root}/post-restore-1"
    checkpoint-restore \
        --action checkpoint \
        --socket "${SOCKET}" \
        --sandbox-id "${sandbox_id}" \
        --request-file "${request_file}" \
        --checkpoint-dir "${post1}" \
        --checkpoint-timeout-seconds 180 \
        --compress=true \
        --leave-running=true
    if [ -n "${incremental}" ]; then
        assert_snapshot_type "${post1}" "Incremental" \
            "${suffix} post-restore checkpoint"
    else
        assert_snapshot_type "${post1}" "Full" \
            "${suffix} post-restore checkpoint"
    fi

    # Mutate and checkpoint again: incremental mode must land on a SoftDirty
    # window delta against the Incremental baseline (pinning the VMM's
    # arm-after-Incremental behavior through the selector's output).
    sleep 1
    local post2="${checkpoint_root}/post-restore-2"
    checkpoint-restore \
        --action checkpoint \
        --socket "${SOCKET}" \
        --sandbox-id "${sandbox_id}" \
        --request-file "${request_file}" \
        --checkpoint-dir "${post2}" \
        --checkpoint-timeout-seconds 180 \
        --compress=true \
        --leave-running=true
    if [ -n "${incremental}" ]; then
        assert_snapshot_type "${post2}" "SoftDirty" \
            "${suffix} post-restore follow-up checkpoint"
    else
        assert_snapshot_type "${post2}" "Full" \
            "${suffix} post-restore follow-up checkpoint"
    fi

    # Lineage loss: delete the current base (the newest artifact) and take
    # another generation. Automatic selection must degrade to Full in the
    # incremental case instead of patching a window onto a vanished base.
    local counter_before_loss
    counter_before_loss="$(sbox_cmd exec "${sandbox_id}" \
        /bin/cat /var/checkpoint-counter)"
    rm -rf -- "${post2}"
    sleep 1
    local loss_dir="${checkpoint_root}/lineage-loss"
    checkpoint-restore \
        --action checkpoint \
        --socket "${SOCKET}" \
        --sandbox-id "${sandbox_id}" \
        --request-file "${request_file}" \
        --checkpoint-dir "${loss_dir}" \
        --checkpoint-timeout-seconds 180 \
        --compress=true \
        --leave-running=true
    assert_snapshot_type "${loss_dir}" "Full" \
        "${suffix} checkpoint after losing the current base"

    # Restore the lineage-loss artifact into a fresh sandbox and verify the
    # data written before and after the lost base survived.
    local loss_target="sbox-e2e-${suffix}-cr-loss"
    sbox_cmd delete "${sandbox_id}"
    SANDBOX_ID="$(checkpoint-restore \
        --action restore \
        --socket "${SOCKET}" \
        --target-id "${loss_target}" \
        --request-file "${request_file}" \
        --checkpoint-dir "${loss_dir}")"
    assert_eq "${SANDBOX_ID}" "${loss_target}" \
        "${suffix} lineage-loss restored sandbox ID"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300
    local loss_persisted
    loss_persisted="$(sbox_cmd exec "${SANDBOX_ID}" \
        /bin/cat /var/checkpoint-post-restore)"
    assert_eq "${loss_persisted}" "post-restore-ok" \
        "${suffix} lineage-loss restore kept post-restore state"
    local loss_counter
    for attempt in $(seq 1 600); do
        loss_counter="$(sbox_cmd exec "${SANDBOX_ID}" \
            /bin/cat /var/checkpoint-counter 2>/dev/null || true)"
        if [[ "${loss_counter}" =~ ^[0-9]+$ ]] &&
            [ "${loss_counter}" -ge "${counter_before_loss}" ]; then
            break
        fi
        sleep 0.1
    done
    [[ "${loss_counter}" =~ ^[0-9]+$ ]] &&
        [ "${loss_counter}" -ge "${counter_before_loss}" ] ||
        fail "${suffix} lineage-loss restore lost counter state: before=${counter_before_loss} restored=${loss_counter}"
    # Deliberately leave the lineage-loss target running in SANDBOX_ID: the
    # caller's tail reuses it for the checkpoint-directory-independence
    # check and the final delete.
}

run_network_soak() {
    local runtime="${1}"
    local rootfs="${REDIS_ROOTFS}"
    if { [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; } &&
        [ "${FIRECRACKER_VIRTIOFS}" != "1" ]; then
        rootfs="${REDIS_EROFS_ROOTFS}"
    fi

    log "testing ${runtime} Redis traffic over SNAT and DNAT"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${runtime}" \
        --sandbox-id "sbox-e2e-${runtime}-redis" \
        --rootfs "${rootfs}" \
        --port "tcp:${REDIS_DNAT_HOST_PORT}:${REDIS_GUEST_PORT}" \
        --cpu-millicores 500 \
        --memory-mb 512 \
        -- \
        /usr/local/bin/redis-server \
            --save "" \
            --appendonly no \
            --protected-mode no \
            --bind 0.0.0.0 \
            --dir /tmp)"
    [ -n "${SANDBOX_ID}" ] ||
        fail "${runtime} Redis start returned empty sandbox id"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300

    local i
    local got=""
    for i in $(seq 1 300); do
        got="$(sbox_cmd exec -- "${SANDBOX_ID}" \
            /usr/local/bin/redis-cli \
            -h 127.0.0.1 \
            -p "${REDIS_GUEST_PORT}" \
            ping 2>/dev/null || true)"
        if [ "${got}" = "PONG" ]; then
            break
        fi
        sleep 0.1
    done
    assert_eq "${got}" "PONG" "${runtime} guest Redis readiness"
    sbox_cmd exec -- "${SANDBOX_ID}" /usr/local/bin/redis-cli \
        -h "${REDIS_HOST}" -p 6379 SET "${REDIS_READY_KEY}" ready >/dev/null

    local egress_ip
    egress_ip="$(ip -4 route get "${REDIS_HOST}" | awk \
        '{ for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit } }')"
    [ -n "${egress_ip}" ] || fail "cannot resolve Redis egress source address"
    local clients
    clients="$(sbox_cmd exec -- "${SANDBOX_ID}" \
        /usr/local/bin/redis-cli \
        --raw \
        -h "${REDIS_HOST}" \
        -p 6379 \
        CLIENT LIST)"
    if ! grep -q "addr=${egress_ip}:" <<<"${clients}"; then
        printf '%s\n' "${clients}" >&2
        fail "${runtime} Redis did not observe the sandboxd SNAT address ${egress_ip}"
    fi

    local snat_output
    snat_output="$(sbox_cmd exec -- "${SANDBOX_ID}" \
        /usr/local/bin/redis-benchmark \
        -h "${REDIS_HOST}" \
        -p 6379 \
        --csv \
        -n "${REDIS_BENCHMARK_REQUESTS}" \
        -c 16 \
        -P 4 \
        -t set,get)"
    printf '%s\n' "${snat_output}"
    grep -q '^"SET",' <<<"${snat_output}" ||
        fail "${runtime} Redis SNAT benchmark has no SET result"
    grep -q '^"GET",' <<<"${snat_output}" ||
        fail "${runtime} Redis SNAT benchmark has no GET result"

    local dnat_result=""
    for i in $(seq 1 300); do
        dnat_result="$(sbox_cmd exec -- "${SANDBOX_ID}" \
            /usr/local/bin/redis-cli \
            --raw \
            -h "${REDIS_HOST}" \
            -p 6379 \
            GET "${REDIS_RESULT_KEY}")"
        if [ "${dnat_result}" != "pending" ] && [ -n "${dnat_result}" ]; then
            break
        fi
        sleep 0.1
    done
    assert_eq "${dnat_result}" "pass" "${runtime} Redis DNAT benchmark"

    local dnat_packets
    dnat_packets="$(iptables -t nat -nvL PREROUTING -x | awk \
        -v port="${REDIS_DNAT_HOST_PORT}" \
        '$0 ~ "dpt:" port { packets += $1 } END { print packets + 0 }')"
    [ "${dnat_packets}" -gt 0 ] ||
        fail "${runtime} Redis DNAT rule did not count ingress packets"

    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

wait_for_state() {
    local sandbox_id="$1"
    local expected="$2"
    local attempts="${3:-100}"
    local line=""
    local i
    for i in $(seq 1 "${attempts}"); do
        line="$(sbox_cmd list | grep "${sandbox_id}" || true)"
        if echo "${line}" | grep -q "${expected}"; then
            return 0
        fi
        sleep 0.1
    done
    fail "sandbox ${sandbox_id} did not reach ${expected}; last state: ${line}"
}

# manifest_snapshot_type prints the recorded snapshot type of a v2 artifact
# directory. The manifest is the commit point, so the recorded type proves
# which selector branch actually produced the generation.
manifest_snapshot_type() {
    grep -o '"snapshot_type": *"[^"]*"' "${1}/manifest.json" 2>/dev/null |
        sed 's/.*: *"\([^"]*\)"/\1/'
}

assert_snapshot_type() {
    local dir="$1"
    local want="$2"
    local label="$3"
    local got
    got="$(manifest_snapshot_type "${dir}")"
    assert_eq "${got}" "${want}" "${label} (manifest snapshot_type)"
}

wait_for_exec_output() {
    local sandbox_id="$1"
    local expected="$2"
    shift 2
    local got=""
    local i
    for i in $(seq 1 100); do
        if got="$(sbox_cmd exec "${sandbox_id}" "$@" 2>/dev/null)" && \
            [ "${got}" = "${expected}" ]; then
            return 0
        fi
        sleep 0.1
    done
    fail "sandbox ${sandbox_id} command output did not become ${expected@Q}; last output: ${got@Q}"
}

wait_for_file_text() {
    local path="$1"
    local expected="$2"
    local i
    for i in $(seq 1 100); do
        if [ -f "${path}" ] && grep -Fq "${expected}" "${path}"; then
            return 0
        fi
        sleep 0.1
    done
    fail "file ${path} did not contain ${expected@Q}"
}

list_cached_taps() {
    ip -o link show master "${BRIDGE_NAME}" 2>/dev/null |
        awk -F ': ' '$2 ~ /^tap\./ { sub(/@.*/, "", $2); print $2 }' |
        sort
}

wait_for_leased_tap() {
    local tap
    local i
    for i in $(seq 1 100); do
        while IFS= read -r tap; do
            if [ -n "${tap}" ] &&
                ip -o link show "${tap}" | grep -q '<[^>]*UP'; then
                echo "${tap}"
                return 0
            fi
        done < <(list_cached_taps)
        sleep 0.1
    done
    fail "no leased TAP appeared on bridge ${BRIDGE_NAME}"
}

wait_for_cgroup_child() {
    local i
    local child=""
    for i in $(seq 1 100); do
        child="$(find "${CGROUP_DIR}" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | head -1)"
        if [ -n "${child}" ]; then
            echo "${child}"
            return 0
        fi
        sleep 0.1
    done
    fail "no cached cgroup appeared below ${CGROUP_DIR}"
}

wait_for_sandbox_cgroup() {
    local id="$1"
    local config="${SANDBOXD_ROOT}/containers/${id}/config.json"
    local path=""
    local child=""
    local i
    for i in $(seq 1 100); do
        if [ -f "${config}" ]; then
            path="$(jq -er '.linux.cgroupsPath // empty' "${config}" 2>/dev/null || true)"
            case "${path}" in
                "/${CGROUP_ROOT}/"*)
                    child="${CGROUP_DIR%/${CGROUP_ROOT}}${path}"
                    if [ -d "${child}" ]; then
                        echo "${child}"
                        return 0
                    fi
                    ;;
                "") ;;
                *) fail "sandbox ${id} cgroup ${path} is outside /${CGROUP_ROOT}" ;;
            esac
        fi
        sleep 0.1
    done
    fail "no cgroup appeared for sandbox ${id}"
}

wait_for_cgroup_count() {
    local expected="$1"
    local count=0
    local i
    for i in $(seq 1 100); do
        count="$(find "${CGROUP_DIR}" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | wc -l)"
        if [ "${count}" -eq "${expected}" ]; then
            return 0
        fi
        sleep 0.1
    done
    fail "cgroup child count did not reach ${expected}; last count: ${count}"
}

assert_virtiofsd_cgroups() {
    local comm_path
    local cgroup_path
    local pid
    local count=0
    for comm_path in /proc/[0-9]*/comm; do
        [ "$(cat "${comm_path}" 2>/dev/null || true)" = "virtiofsd" ] || continue
        cgroup_path="${comm_path%/comm}/cgroup"
        pid="${comm_path%/comm}"
        pid="${pid##*/}"
        grep -Eq "^[^:]*:[^:]*:/${CGROUP_ROOT}/" "${cgroup_path}" ||
            fail "virtiofsd pid ${pid} escaped ${CGROUP_ROOT} cgroups"
        count=$((count + 1))
    done
    [ "${count}" -ge "${STRESS_CONCURRENCY}" ] ||
        fail "found only ${count} virtiofsd processes for ${STRESS_CONCURRENCY} sandboxes"
}

wait_for_process_exit() {
    local pid="$1"
    local description="$2"
    local remaining=100
    local state=""
    while [ "${remaining}" -gt 0 ]; do
        if state="$(sed -n 's/^.*) \([^ ]\).*/\1/p' "/proc/${pid}/stat" 2>/dev/null)"; then
            [ "${state}" = Z ] && return 0
        elif [ ! -e "/proc/${pid}" ]; then
            return 0
        else
            fail "could not read process state for ${description} pid ${pid}"
        fi
        remaining=$((remaining - 1))
        sleep 0.1
    done
    fail "${description} pid ${pid} is still running"
}

assert_cgroup_limits() {
    local child="$1"
    local cpu_millicores="$2"
    local memory_mb="$3"
    local group_name
    group_name="$(basename "${child}")"
    local shares=$((cpu_millicores * 1024 / 1000))
    if [ "${shares}" -lt 2 ]; then
        shares=2
    fi
    local quota=$((cpu_millicores * 100))
    if [ "${quota}" -lt 1000 ]; then
        quota=1000
    fi
    local memory_bytes=$((memory_mb * 1024 * 1024))
    local pids_max
    pids_max="$(runtime_fixture_pids_max)"

    if [ "${CGROUP_MODE}" = "v2" ]; then
        if [ "${CPU_LIMIT_MODE}" = "quota" ]; then
            assert_eq "$(tr -d '\n' < "${child}/cpu.weight")" "100" "v2 default cpu.weight"
            assert_eq "$(tr -d '\n' < "${child}/cpu.max")" "${quota} 100000" "v2 cpu.max"
        else
            local weight=$((1 + (shares - 2) * 9999 / 262142))
            assert_eq "$(tr -d '\n' < "${child}/cpu.weight")" "${weight}" "v2 cpu.weight"
            assert_eq "$(tr -d '\n' < "${child}/cpu.max")" "max 100000" "v2 unlimited cpu.max"
        fi
        assert_eq "$(tr -d '\n' < "${child}/memory.max")" "${memory_bytes}" "v2 memory.max"
        assert_eq "$(tr -d '\n' < "${child}/pids.max")" "${pids_max}" "v2 pids.max"
    else
        local cpu_path="${CPU_CGROUP_DIR}/${CGROUP_ROOT}/${group_name}"
        if [ "${CPU_LIMIT_MODE}" = "quota" ]; then
            assert_eq "$(tr -d '\n' < "${cpu_path}/cpu.shares")" "1024" "v1 default cpu.shares"
            assert_eq "$(tr -d '\n' < "${cpu_path}/cpu.cfs_quota_us")" "${quota}" "v1 cpu quota"
            assert_eq "$(tr -d '\n' < "${cpu_path}/cpu.cfs_period_us")" "100000" "v1 cpu period"
        else
            assert_eq "$(tr -d '\n' < "${cpu_path}/cpu.shares")" "${shares}" "v1 cpu.shares"
            assert_eq "$(tr -d '\n' < "${cpu_path}/cpu.cfs_quota_us")" "-1" "v1 unlimited cpu quota"
        fi
        assert_eq "$(tr -d '\n' < "${child}/memory.limit_in_bytes")" "${memory_bytes}" "v1 memory.limit"
        assert_eq \
            "$(tr -d '\n' < "/sys/fs/cgroup/pids/${CGROUP_ROOT}/${group_name}/pids.max")" \
            "${pids_max}" \
            "v1 pids.max"
    fi
}

wait_for_exit_code_log() {
    local sandbox_id="$1"
    local exit_code="$2"
    local i
    for i in $(seq 1 100); do
        if grep -q \
            "wait sandbox ${sandbox_id} finished.*ExitCode:${exit_code}" \
            "${LOG_FILE}"; then
            return 0
        fi
        sleep 0.1
    done
    fail "sandbox ${sandbox_id} did not record exit code ${exit_code}"
}

assert_inspected_exit() {
    local sandbox_id="$1" reason="$2" code="$3" alternate="${4:-$2}" observed i
    for i in $(seq 1 100); do
        if observed="$(sbox_cmd inspect "${sandbox_id}" | jq -er --arg reason "${reason}" \
            --arg alternate "${alternate}" --argjson code "${code}" \
            'select(.exit_code == $code and .finished_at > 0) | .exit_reason | select(. == $reason or . == $alternate)')"; then
            log "inspect ${sandbox_id} reported ${observed} with exit code ${code}"
            return 0
        fi
        sleep 0.1
    done
    fail "inspect ${sandbox_id} did not report expected exit code ${code} and reason ${reason} or ${alternate}"
}

assert_wait_log() {
    local sandbox_id="$1"
    local oom="$2"
    local attempts="${3:-100}"
    local i
    for i in $(seq 1 "${attempts}"); do
        if grep -q "wait sandbox ${sandbox_id} finished.*oom: ${oom}" "${LOG_FILE}"; then
            return 0
        fi
        sleep 0.1
    done
    if [ "${CGROUP_MODE}" = "v2" ]; then
        find "${CGROUP_DIR}" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | while read -r dir; do
            log "${dir}/memory.events"
            cat "${dir}/memory.events" >&2 || true
        done
    fi
    fail "sandbox ${sandbox_id} did not record oom=${oom}"
}

run_stress_checks() {
    local runtime="${1:-runsc}"
    local rootfs="${2:-${ROOTFS}}"
    if [ "${STRESS_ROUNDS}" -eq 0 ]; then
        return
    fi

    local memory_mb=128
    local cpu_millicores=100
    if [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; then
        memory_mb=256
    fi
    local marker=""
    local workload="/bin/sleep 300"
    if [ -n "${STRESS_ROOTFS}" ]; then
        rootfs="${STRESS_ROOTFS}"
        cpu_millicores=1000
        local large_sha
        local small_sha
        local small_count
        large_sha="$(sha256sum "${rootfs}/stress-data/large.bin" | awk '{print $1}')"
        small_sha="$(sha256sum "${rootfs}/stress-data/small.master" | awk '{print $1}')"
        small_count="$(find "${rootfs}/stress-data/small" -type f | wc -l)"
        marker="${large_sha}:${small_sha}:${small_count}"
        workload='while :; do large="$(sha256sum /stress-data/large.bin)"; large="${large%% *}"; small="$(sha256sum /stress-data/small.master)"; small="${small%% *}"; find /stress-data/small -type f -exec cat {} + >/dev/null; count="$(find /stress-data/small -type f | wc -l)"; printf "%s:%s:%s\n" "$large" "$small" "$count" > /var/virtiofs-stress; done'
    fi

    log "running ${STRESS_ROUNDS} ${runtime} stress rounds at concurrency ${STRESS_CONCURRENCY}"
    local round
    local slot
    local id
    local request_file
    local checkpoint_dir
    local -a pids
    for round in $(seq 1 "${STRESS_ROUNDS}"); do
        STRESS_IDS=()
        pids=()
        for slot in $(seq 1 "${STRESS_CONCURRENCY}"); do
            id="sbox-e2e-stress-${round}-${slot}"
            STRESS_IDS+=("${id}")
            if [ "${STRESS_CHECKPOINT}" = "1" ] && [ "${slot}" = "1" ]; then
                request_file="${SANDBOXD_HOME}/stress-${round}.request.json"
                checkpoint-restore \
                    --action start \
                    --socket "${SOCKET}" \
                    --runtime "${runtime}" \
                    --rootfs "${rootfs}" \
                    --sandbox-id "${id}" \
                    --request-file "${request_file}" \
                    --cpu "${cpu_millicores}" \
                    --memory-mb "${memory_mb}" \
                    --storage-mb 64 \
                    --workload-cmd "${workload}" \
                    >"/tmp/${id}.start.log" 2>&1 &
            else
                sbox_cmd start \
                    --quiet \
                    --runtime "${runtime}" \
                    --sandbox-id "${id}" \
                    --rootfs "${rootfs}" \
                    --cpu-millicores "${cpu_millicores}" \
                    --memory-mb "${memory_mb}" \
                    /bin/sh -c "${workload}" \
                    >"/tmp/${id}.start.log" 2>&1 &
            fi
            pids+=("$!")
        done
        for slot in "${!pids[@]}"; do
            if ! wait "${pids[$slot]}"; then
                cat "/tmp/${STRESS_IDS[$slot]}.start.log" >&2
                if [ -f "${LOG_FILE}" ]; then
                    log "sandboxd log at failed stress start"
                    tail -300 "${LOG_FILE}" >&2
                fi
                fail "stress start failed for ${STRESS_IDS[$slot]}"
            fi
        done
        for id in "${STRESS_IDS[@]}"; do
            wait_for_state "${id}" "SANDBOX_STATE_RUNNING"
        done
        wait_for_cgroup_count "${STRESS_CONCURRENCY}"
        if { [ "${runtime}" = "firecracker" ] || [ "${runtime}" = "firecracker-pvm" ]; } && [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
            assert_virtiofsd_cgroups
        fi

        if [ -n "${marker}" ]; then
            for id in "${STRESS_IDS[@]}"; do
                local got=""
                local attempt
                for attempt in $(seq 1 1200); do
                    got="$(sbox_cmd exec "${id}" /bin/cat \
                        /var/virtiofs-stress 2>/dev/null || true)"
                    [ "${got}" = "${marker}" ] && break
                    sleep 0.1
                done
                [ "${got}" = "${marker}" ] ||
                    fail "stress read verification failed for ${id}: ${got@Q}"
            done
        fi

        if [ "${STRESS_CHECKPOINT}" = "1" ]; then
            local source_id="${STRESS_IDS[0]}"
            local restored_id="${source_id}-restored"
            checkpoint_dir="${SANDBOXD_HOME}/stress-${round}.checkpoint"
            checkpoint-restore \
                --action checkpoint \
                --socket "${SOCKET}" \
                --sandbox-id "${source_id}" \
                --checkpoint-dir "${checkpoint_dir}" \
                --checkpoint-timeout-seconds 180 \
                --compress=true \
                --leave-running=true
            [ -s "${checkpoint_dir}/virtiofs.state" ] ||
                fail "stress checkpoint lacks virtiofs.state"
            sbox_cmd delete "${source_id}"
            if ! checkpoint-restore \
                --action restore \
                --timeout 60s \
                --socket "${SOCKET}" \
                --target-id "${restored_id}" \
                --request-file "${request_file}" \
                --checkpoint-dir "${checkpoint_dir}" >/dev/null; then
                if [ -f "${LOG_FILE}" ]; then
                    log "sandboxd log at failed stress restore"
                    tail -300 "${LOG_FILE}" >&2
                fi
                fail "stress restore failed for ${restored_id}"
            fi
            STRESS_IDS[0]="${restored_id}"
            wait_for_state "${restored_id}" "SANDBOX_STATE_RUNNING" 300
            if [ -n "${marker}" ]; then
                wait_for_exec_output "${restored_id}" "${marker}" \
                    /bin/cat /var/virtiofs-stress
            fi
            wait_for_cgroup_count "${STRESS_CONCURRENCY}"
            assert_virtiofsd_cgroups
        fi

        pids=()
        for id in "${STRESS_IDS[@]}"; do
            sbox_cmd delete "${id}" >"/tmp/${id}.delete.log" 2>&1 &
            pids+=("$!")
        done
        for slot in "${!pids[@]}"; do
            if ! wait "${pids[$slot]}"; then
                cat "/tmp/${STRESS_IDS[$slot]}.delete.log" >&2
                fail "stress delete failed for ${STRESS_IDS[$slot]}"
            fi
        done
        wait_for_cgroup_count 1
        if [ "${STRESS_CHECKPOINT}" = "1" ]; then
            rm -rf -- "${checkpoint_dir}"
            rm -f -- "${request_file}"
        fi
        STRESS_IDS=()
    done
    log "stress checks passed"
}

run_storage_quota_check() {
    local runtime="${1:-runsc}"
    local rootfs="${2:-${ROOTFS}}"

    log "testing ${runtime} writable-layer storage quota"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${runtime}" \
        --sandbox-id sbox-e2e-storage \
        --rootfs "${rootfs}" \
        --storage-mb 16 \
        /bin/sleep 300)"
    [ -n "${SANDBOX_ID}" ] || fail "storage quota start returned empty sandbox id"

    local got
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'dd if=/dev/zero of=/var/within-quota bs=1M count=1 2>/dev/null && wc -c < /var/within-quota')"
    assert_eq "${got}" "1048576" "write below storage quota"

    if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'dd if=/dev/urandom of=/var/over-quota bs=1M count=32' \
        >/tmp/sbox-storage-quota.log 2>&1; then
        cat /tmp/sbox-storage-quota.log >&2
        fail "write above storage quota unexpectedly succeeded"
    fi
    if ! grep -qi "No space left on device" /tmp/sbox-storage-quota.log; then
        cat /tmp/sbox-storage-quota.log >&2
        fail "write above storage quota did not return ENOSPC"
    fi

    sbox_cmd exec "${SANDBOX_ID}" /bin/rm -f /var/within-quota /var/over-quota

    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

# Restart over a legacy status while one runtime record cannot be decoded.
# The guest gates its own exit so recovery must find this same attempt.
run_legacy_inventory_recovery() {
    local runtime="$1" rootfs="$2" native_file="$3" bundle
    log "testing ${runtime} recovery with incomplete ${native_file}"
    SANDBOX_ID="$(sbox_cmd start --quiet --runtime "${runtime}" --sandbox-id sbox-e2e-incomplete \
        --rootfs "${rootfs}" --cpu-millicores 500 --memory-mb 256 \
        /bin/sh -c 'echo ready >/tmp/ready; while [ ! -e /tmp/release ]; do sleep .2; done; exit 41')"
    wait_for_exec_output "${SANDBOX_ID}" ready /bin/cat /tmp/ready
    bundle="${SANDBOXD_ROOT}/containers/${SANDBOX_ID}"
    crash_sandboxd
    echo '{"Version":"v1","Pid":-1,"StartedAt":"2026-01-01T00:00:00Z","FinishedAt":"2026-01-01T00:01:00Z","ExitCode":128}' >"${bundle}/status"
    mount --bind /dev/null "${bundle}/${native_file}"
    start_sandboxd
    wait_for_state "${SANDBOX_ID}" SANDBOX_STATE_UNKNOWN
    sbox_cmd inspect "${SANDBOX_ID}" | jq -e '.exit_code == -1 and (.finished_at // 0) == 0' >/dev/null
    umount "${bundle}/${native_file}"
    wait_for_state "${SANDBOX_ID}" SANDBOX_STATE_RUNNING 600
    wait_for_exec_output "${SANDBOX_ID}" ready /bin/cat /tmp/ready
    # The guest can exit before exec returns from touching its release file.
    sbox_cmd exec "${SANDBOX_ID}" /bin/touch /tmp/release || true
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED 41
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

run_runc_checks() {
    log "testing runc directory rootfs, KVM injection, and recovery"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runc \
        --sandbox-id sbox-e2e-runc \
        --rootfs "${ROOTFS}" \
        --cwd / \
        --enable-kvm \
        --env E2E_MARKER=runc-env-ok \
        --mount "${HOST_MOUNT}:/mnt/host" \
        --cpu-millicores 200 \
        --memory-mb 128 \
        /bin/sh -c 'echo "$E2E_MARKER" > /tmp/start-env && exec sleep 300')"
    [ -n "${SANDBOX_ID}" ] || fail "runc start returned empty sandbox id"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"

    local got
    wait_for_exec_output "${SANDBOX_ID}" "runc-env-ok" /bin/cat /tmp/start-env
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'echo runc-write-ok > /tmp/runc-write && cat /tmp/runc-write')"
    assert_eq "${got}" "runc-write-ok" "runc writable overlay"
    [ ! -e "${ROOTFS}/tmp/runc-write" ] || fail "runc write escaped into the source rootfs"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
    assert_eq "${got}" "host-mount-ok" "runc host bind mount"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" "runc sandbox network"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/resolv.conf)"
    assert_eq "${got}" "$(cat "${CONFIG_DIR}/direct-resolv.conf")" "direct resolver on an ACL-enabled node"
    assert_direct_resolver_query
    run_network_acl_checks runc runc
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/resolv.conf)"
    assert_eq "${got}" "$(cat "${CONFIG_DIR}/direct-resolv.conf")" "direct resolver after ACL clear"
    assert_direct_resolver_query
    sbox_cmd exec "${SANDBOX_ID}" /bin/test -c /dev/kvm
    local tty_status=0
    printf 'exit 7\n' | sbox_cmd exec -t "${SANDBOX_ID}" /bin/sh || tty_status=$?
    assert_eq "${tty_status}" "7" "runc TTY exit status"

    [ -d "${FILESTORE}/.runc/${SANDBOX_ID}/upper" ] || fail "runc upperdir is not in the shared filestore"
    local netns_path="/var/run/netns/runc-${SANDBOX_ID}"
    [ -e "${netns_path}" ] || fail "runc named network namespace is missing"
    local cache_cgroup
    cache_cgroup="$(wait_for_cgroup_child)"
    [ -d "${cache_cgroup}/runc" ] || fail "runc did not use a child below the cached cgroup"

    # Resource-pool ownership is checkpointed periodically. Let that checkpoint
    # complete before simulating the same post-start crash used by runsc below.
    sleep 6
    crash_and_restart_sandboxd
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/echo recovered-runc)"
    assert_eq "${got}" "recovered-runc" "runc exec after sandboxd restart"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/resolv.conf)"
    assert_eq "${got}" "$(cat "${CONFIG_DIR}/direct-resolv.conf")" "direct resolver after sandboxd restart"
    assert_direct_resolver_query

    local deleted_id="${SANDBOX_ID}"
    sbox_cmd delete "${deleted_id}"
    SANDBOX_ID=""
    [ ! -e "${netns_path}" ] || fail "runc netns leaked after delete"
    [ ! -e "${FILESTORE}/.runc/${deleted_id}" ] || fail "runc storage leaked after delete"
    [ ! -e "${cache_cgroup}/runc" ] || fail "runc child cgroup leaked after delete"
    sbox_cmd delete "${deleted_id}"

    log "testing runc EROFS rootfs and EROFS mount"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runc \
        --sandbox-id sbox-e2e-runc-erofs \
        --rootfs "${EROFS_ROOTFS}" \
        --mount "${EROFS_MOUNT_IMAGE}:/mnt/erofs:erofs:ro" \
        --cpu-millicores 200 \
        --memory-mb 128 \
        /bin/sleep 300)"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/erofs/input.txt)"
    assert_eq "${got}" "erofs-mount-ok" "runc EROFS mount"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'echo erofs-overlay-ok > /tmp/overlay && cat /tmp/overlay')"
    assert_eq "${got}" "erofs-overlay-ok" "runc EROFS writable overlay"
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    run_legacy_inventory_recovery runc "${ROOTFS}" runtime.json

    log "testing runc natural exit"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runc \
        --sandbox-id sbox-e2e-runc-exit \
        --rootfs "${ROOTFS}" \
        --cpu-millicores 100 \
        --memory-mb 128 \
        /bin/sh -c 'exit 23')"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED"
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED 23
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

run_kata_checks() {
    log "testing Kata runtime-rs with a cached TAP endpoint"
    # Keep BusyBox ash from waiting as PID 1: Kata exec exits deliver SIGCHLD
    # to the container init process and can otherwise end its foreground sleep.
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime kata \
        --sandbox-id sbox-e2e-kata \
        --rootfs "${ROOTFS}" \
        --cwd / \
        --env E2E_MARKER=kata-env-ok \
        --mount "${HOST_MOUNT}:/mnt/host" \
        --cpu-millicores 500 \
        --memory-mb 512 \
        /bin/sh -c 'echo "$E2E_MARKER" > /tmp/start-env && exec sleep 300')"
    [ -n "${SANDBOX_ID}" ] || fail "Kata start returned empty sandbox id"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300

    local cached_tap
    cached_tap="$(wait_for_leased_tap)"
    if ! ip -o link show "${cached_tap}" | grep -q '<[^>]*UP'; then
        fail "leased Kata TAP ${cached_tap} is not administratively up"
    fi
    local dan_config="/run/kata-containers/dans/${SANDBOX_ID}.json"
    [ -f "${dan_config}" ] || fail "Kata DAN configuration is missing"
    jq -e --arg tap "${cached_tap}" \
        '.devices[0].device.type == "host-tap" and
         .devices[0].device.tap_name == $tap and
         .devices[0].name == "eth0"' \
        "${dan_config}" >/dev/null ||
        fail "Kata DAN configuration does not reference cached TAP ${cached_tap}"

    local cache_cgroup
    cache_cgroup="$(wait_for_cgroup_child)"
    assert_cgroup_limits "${cache_cgroup}" 500 512

    local got
    wait_for_exec_output "${SANDBOX_ID}" "kata-env-ok" /bin/cat /tmp/start-env
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo kata-write-ok > /tmp/kata-write && cat /tmp/kata-write')"
    assert_eq "${got}" "kata-write-ok" "Kata writable rootfs"
    [ ! -e "${ROOTFS}/tmp/kata-write" ] ||
        fail "Kata write escaped into the source rootfs"
    got="$(printf 'kata-stdin-ok' | sbox_cmd exec "${SANDBOX_ID}" /bin/cat)"
    assert_eq "${got}" "kata-stdin-ok" "Kata exec stdin"

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
    assert_eq "${got}" "host-mount-ok" "Kata host bind mount"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" "Kata cached TAP network"
    run_network_acl_checks "Kata" kata
    assert_sandbox_stats_field "${SANDBOX_ID}" "Memory Usage"

    local tty_status=0
    printf 'exit 7\n' | sbox_cmd exec -t "${SANDBOX_ID}" /bin/sh >/dev/null ||
        tty_status=$?
    assert_eq "${tty_status}" "7" "Kata TTY exit status"

    sleep 6
    crash_and_restart_sandboxd
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/echo recovered-kata)"
    assert_eq "${got}" "recovered-kata" "Kata exec after sandboxd restart"

    local deleted_id="${SANDBOX_ID}"
    sbox_cmd delete "${deleted_id}"
    SANDBOX_ID=""
    [ ! -e "${dan_config}" ] || fail "Kata DAN configuration leaked after delete"
    if ip -o link show "${cached_tap}" | grep -q '<[^>]*UP'; then
        fail "recycled Kata TAP ${cached_tap} remained administratively up"
    fi
    sbox_cmd delete "${deleted_id}"

    run_dnat_check kata "Kata" "${ROOTFS}" 256

    run_legacy_inventory_recovery kata "${ROOTFS}" address

    log "testing Kata natural exit"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime kata \
        --sandbox-id sbox-e2e-kata-exit \
        --rootfs "${ROOTFS}" \
        --cpu-millicores 100 \
        --memory-mb 256 \
        /bin/sh -c 'exit 23')"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED" 300
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED 23
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    log "testing a Kata shim that exits while sandboxd is down"
    SANDBOX_ID="$(sbox_cmd start --quiet --runtime kata --sandbox-id sbox-e2e-kata-offline \
        --rootfs "${ROOTFS}" --cpu-millicores 100 --memory-mb 256 /bin/sleep 300)"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 300
    local shim_pid
    shim_pid="$(cat "${SANDBOXD_ROOT}/containers/${SANDBOX_ID}/shim.pid")"
    [[ "${shim_pid}" =~ ^[0-9]+$ ]] && [ "${shim_pid}" -gt 1 ] || fail "invalid Kata shim PID"
    tr '\0' '\n' <"/proc/${shim_pid}/cmdline" | grep -Fx -- "${SANDBOX_ID}" >/dev/null || \
        fail "shim PID ${shim_pid} does not belong to ${SANDBOX_ID}"
    crash_sandboxd
    kill -KILL "${shim_pid}"
    wait_for_process_exit "${shim_pid}" "offline Kata shim"
    start_sandboxd
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_RUNTIME_STOPPED 255
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

run_firecracker_checks() {
    local fc_runtime=firecracker
    if [ "${E2E_RUNTIME}" = firecracker-pvm ]; then
        fc_runtime=firecracker-pvm
    fi
    local rootfs="${EROFS_ROOTFS}"
    local host_mount="${HOST_MOUNT}/input.txt:/mnt/host/input.txt:bind:ro"
    local root_description="EROFS"
    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        rootfs="${ROOTFS}"
        host_mount="${HOST_MOUNT}:/mnt/host:bind:ro"
        root_description="virtio-fs directory"
    fi
    log "testing Firecracker ${root_description} root, writable layer, exec, and network"
    local main_stdout="/tmp/firecracker-main.stdout"
    local main_stderr="/tmp/firecracker-main.stderr"
    rm -f "${main_stdout}" "${main_stderr}" /tmp/firecracker-exec.stderr

    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${fc_runtime}" \
        --sandbox-id sbox-e2e-firecracker \
        --rootfs "${rootfs}" \
        --cwd / \
        --env E2E_MARKER=firecracker-env-ok \
        --mount "${host_mount}" \
        --mount "${EROFS_MOUNT_IMAGE}:/mnt/erofs:erofs:ro" \
        --mount "tmpfs:/mnt/ram:tmpfs:rw,nosuid,nodev,noexec,size=1m,mode=0755" \
        --extra-config \
        '{"nativeWritableMounts":[{"target":"/var/lib/docker"}]}' \
        --stdout "${main_stdout}" \
        --stderr "${main_stderr}" \
        --cpu-millicores 1500 \
        --memory-mb 256 \
        /bin/sh -c 'echo "$E2E_MARKER" > /var/start-env; echo firecracker-main-stdout; while :; do sleep 300; done')"
    [ -n "${SANDBOX_ID}" ] || fail "Firecracker start returned empty sandbox id"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"

    local cached_tap
    cached_tap="$(wait_for_leased_tap)"
    if ! ip -o link show "${cached_tap}" | grep -q '<[^>]*UP'; then
        fail "leased Firecracker TAP ${cached_tap} is not administratively up"
    fi

    local cache_cgroup
    cache_cgroup="$(wait_for_cgroup_child)"
    assert_cgroup_limits "${cache_cgroup}" 1500 320

    local got
    wait_for_exec_output "${SANDBOX_ID}" "firecracker-env-ok" /bin/cat /var/start-env
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'for namespace in mnt pid uts ipc; do test "$(readlink /proc/self/ns/$namespace)" = "$(readlink /proc/1/ns/$namespace)" || exit 1; done; test "$(hostname)" = akernel; cat /proc/1/comm')"
    assert_eq "${got}" "sh" "Firecracker exec joined sandbox namespaces"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo firecracker-write-ok > /var/firecracker-write && cat /var/firecracker-write')"
    assert_eq "${got}" "firecracker-write-ok" "Firecracker writable overlay"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/awk \
        '$2 == "/var/lib/docker" { print $3 }' /proc/mounts)"
    assert_eq "${got}" "ext4" "Firecracker native writable mount filesystem"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo native-write-ok > /var/lib/docker/check && cat /var/lib/docker/check')"
    assert_eq "${got}" "native-write-ok" "Firecracker native writable mount"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo tmpfs-ok > /mnt/ram/check && cat /mnt/ram/check')"
    assert_eq "${got}" "tmpfs-ok" "Firecracker private tmpfs mount"
    sbox_cmd exec "${SANDBOX_ID}" /bin/mount | grep -Fq " on /mnt/ram type tmpfs "
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/nproc)"
    assert_eq "${got}" "2" "Firecracker guest vCPU count"

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
    assert_eq "${got}" "host-mount-ok" "Firecracker read-only file injection"
    if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo changed > /mnt/host/input.txt' >/tmp/firecracker-bind-write.log 2>&1; then
        cat /tmp/firecracker-bind-write.log >&2
        fail "Firecracker read-only injected file was writable"
    fi
    assert_eq "$(cat "${HOST_MOUNT}/input.txt")" "host-mount-ok" "Firecracker host file unchanged"
    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
            'echo changed > /mnt/host/new-file' \
            >/tmp/firecracker-directory-write.log 2>&1; then
            cat /tmp/firecracker-directory-write.log >&2
            fail "Firecracker read-only directory mount accepted a new file"
        fi
        [ ! -e "${HOST_MOUNT}/new-file" ] ||
            fail "Firecracker directory mount write escaped to the host"
    fi

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/erofs/input.txt)"
    assert_eq "${got}" "erofs-mount-ok" "Firecracker EROFS mount"
    wait_for_exec_output "${SANDBOX_ID}" "sandboxd-network-ok" \
        /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt"
    run_network_acl_checks "Firecracker" firecracker

    assert_sandbox_stats_field "${SANDBOX_ID}" "Memory Usage"

    local exec_status=0
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo firecracker-exec-stdout; echo firecracker-exec-stderr >&2; exit 19' \
        2>/tmp/firecracker-exec.stderr)" || exec_status=$?
    assert_eq "${exec_status}" "19" "Firecracker exec exit status"
    assert_eq "${got}" "firecracker-exec-stdout" "Firecracker exec stdout"
    assert_eq "$(tr -d '\r\n' < /tmp/firecracker-exec.stderr)" \
        "firecracker-exec-stderr" "Firecracker exec stderr"

    local tty_status=0
    printf 'exit 7\n' | sbox_cmd exec -t "${SANDBOX_ID}" /bin/sh >/dev/null || tty_status=$?
    assert_eq "${tty_status}" "7" "Firecracker TTY exit status"

    wait_for_file_text "${main_stdout}" "firecracker-main-stdout"

    local overlay="${FILESTORE}/.firecracker/${SANDBOX_ID}/overlay.ext4"
    [ -f "${overlay}" ] || fail "Firecracker writable layer is missing from the filestore"
    assert_eq "$(stat -c %s "${overlay}")" "${FIRECRACKER_OVERLAY_BYTES}" \
        "Firecracker default writable-layer size"

    set_network_policy "${SANDBOX_ID}" allow-http \
        --peer-address "${GATEWAY_IP}" \
        --peer-port "${HTTP_PORT}"
    sleep 6
    crash_and_restart_sandboxd
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /var/firecracker-write)"
    assert_eq "${got}" "firecracker-write-ok" "Firecracker exec after sandboxd restart"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" \
        "Firecracker active ACL after sandboxd restart"
    set_network_policy "${SANDBOX_ID}" deny-all
    if sbox_cmd exec "${SANDBOX_ID}" /bin/timeout 2 /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt" \
        >/tmp/firecracker-acl-restored-deny.log 2>&1; then
        cat /tmp/firecracker-acl-restored-deny.log >&2
        fail "Firecracker recovered ACL accepted a denied flow"
    fi

    local deleted_id="${SANDBOX_ID}"
    sbox_cmd delete "${deleted_id}"
    SANDBOX_ID=""
    [ ! -e "${FILESTORE}/.firecracker/${deleted_id}" ] || \
        fail "Firecracker writable layer leaked after delete"
    [ ! -e "${SANDBOXD_ROOT}/containers/${deleted_id}/firecracker" ] || \
        fail "Firecracker runtime artifacts leaked after delete"
    sbox_cmd delete "${deleted_id}"
    if ip -o link show "${cached_tap}" | grep -q '<[^>]*UP'; then
        fail "recycled Firecracker TAP ${cached_tap} remained administratively up"
    fi

    if [ "${FIRECRACKER_VIRTIOFS}" != "1" ]; then
        log "testing Firecracker rejects directory rootfs and mounts"
        local rejected_id
        if rejected_id="$(sbox_cmd start \
            --quiet \
            --runtime "${fc_runtime}" \
            --sandbox-id sbox-e2e-firecracker-directory-root \
            --rootfs "${ROOTFS}" \
            --cpu-millicores 100 \
            --memory-mb 256 \
            /bin/true 2>/tmp/firecracker-directory-root.log)"; then
            sbox_cmd delete "${rejected_id}" || true
            fail "Firecracker accepted a directory rootfs"
        fi
        if rejected_id="$(sbox_cmd start \
            --quiet \
            --runtime "${fc_runtime}" \
            --sandbox-id sbox-e2e-firecracker-directory-mount \
            --rootfs "${EROFS_ROOTFS}" \
            --mount "${EROFS_MOUNT_ROOT}:/mnt/dir:bind:ro" \
            --cpu-millicores 100 \
            --memory-mb 256 \
            /bin/true 2>/tmp/firecracker-directory-mount.log)"; then
            sbox_cmd delete "${rejected_id}" || true
            fail "Firecracker accepted a directory mount"
        fi
    fi

    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        log "testing Firecracker OCI/Nydus directory rootfs through virtio-fs"
        local oci_root_id="sbox-e2e-firecracker-oci-root"
        SANDBOX_ID="$(sbox_cmd start \
            --quiet \
            --runtime "${fc_runtime}" \
            --sandbox-id "${oci_root_id}" \
            --image-url "${OCI_ROOTFS_IMAGE}" \
            --cpu-millicores 100 \
            --memory-mb 256 \
            /bin/sh -c 'echo firecracker-oci-ready > /var/oci-rootfs; sleep 300')"
        wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
        wait_for_exec_output "${SANDBOX_ID}" "firecracker-oci-ready" \
            /bin/cat /var/oci-rootfs
        local redis_version
        redis_version="$(sbox_cmd exec "${SANDBOX_ID}" redis-server --version)"
        [[ "${redis_version}" == *"Redis server v="* ]] || \
            fail "Firecracker OCI/Nydus rootfs did not preserve image content: ${redis_version@Q}"
        sbox_cmd delete "${SANDBOX_ID}"
        SANDBOX_ID=""
    fi

    local cached_taps_before
    cached_taps_before="$(list_cached_taps)"
    log "testing Firecracker read-only ${root_description} root"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${fc_runtime}" \
        --sandbox-id sbox-e2e-firecracker-readonly \
        --rootfs "${rootfs}" \
        --rootfs-readonly \
        --mount "${EROFS_MOUNT_IMAGE}:/mnt/erofs-readonly:erofs:ro" \
        --cpu-millicores 100 \
        --memory-mb 256 \
        /bin/sleep 300)"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    local reused_tap
    reused_tap="$(wait_for_leased_tap)"
    local cached_taps_after
    cached_taps_after="$(list_cached_taps)"
    assert_eq "${cached_taps_after}" "${cached_taps_before}" \
        "Firecracker TAP cache did not allocate a new interface"
    if ! printf '%s\n' "${cached_taps_before}" | grep -Fxq "${reused_tap}"; then
        fail "Firecracker leased uncached TAP ${reused_tap}"
    fi
    if ! ip -o link show "${reused_tap}" | grep -q '<[^>]*UP'; then
        fail "reused Firecracker TAP ${reused_tap} is not administratively up"
    fi
    wait_for_exec_output "${SANDBOX_ID}" "firecracker-readonly-ready" \
        /bin/echo firecracker-readonly-ready
    if sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo unexpected > /var/read-only-check' >/tmp/firecracker-readonly.log 2>&1; then
        cat /tmp/firecracker-readonly.log >&2
        fail "Firecracker read-only root accepted a write"
    fi
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c \
        'echo tmpfs-ok > /tmp/read-only-check && cat /tmp/read-only-check')"
    assert_eq "${got}" "tmpfs-ok" "Firecracker read-only root runtime tmpfs"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/erofs-readonly/input.txt)"
    assert_eq "${got}" "erofs-mount-ok" "Firecracker read-only EROFS mount"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- \
        "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" \
        "Firecracker recycled TAP has no stale ACL"
    local readonly_root_id="${SANDBOX_ID}"
    local vmm_pid
    vmm_pid="$(jq -er --arg id "${SANDBOX_ID}" 'select(.id == $id) | .pid | select(. > 1)' \
        "${SANDBOXD_ROOT}/containers/${SANDBOX_ID}/firecracker/state.json")"
    tr '\0' '\n' <"/proc/${vmm_pid}/cmdline" | grep -Fx -- "${SANDBOX_ID}" >/dev/null || \
        fail "VMM PID ${vmm_pid} does not belong to ${SANDBOX_ID}"
    kill -KILL "${vmm_pid}"
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_RUNTIME_STOPPED 137
    # A killed VMM leaves its API socket behind. Keep the read-only mount
    # across a daemon restart so only the durable record can drive the retry.
    local bundle="${SANDBOXD_ROOT}/containers/${SANDBOX_ID}"
    local state="${bundle}/firecracker/state.json"
    local socket_path socket_dir delete_error
    socket_path="$(jq -er .api_path "${state}")"
    socket_dir="$(dirname "${socket_path}")"
    [ -S "${socket_path}" ] || fail "stopped Firecracker API socket is missing"
    mount --bind "${socket_dir}" "${socket_dir}"
    mount -o remount,bind,ro "${socket_dir}"
    if delete_error="$(sbox_cmd delete "${SANDBOX_ID}" 2>&1)"; then
        fail "sbox delete reported success with a read-only Firecracker socket directory"
    fi
    [[ "${delete_error}" == *"code = FailedPrecondition"* && "${delete_error}" == *"${socket_dir}"* && "${delete_error}" == *"read-only file system"* ]] ||
        fail "unexpected Firecracker delete error: ${delete_error}"
    [ -s "${state}" ] || fail "failed Firecracker delete lost its state"
    crash_sandboxd
    start_sandboxd
    umount "${socket_dir}"
    touch "${socket_dir}/write-probe"
    rm "${socket_dir}/write-probe"
    sbox_cmd delete "${SANDBOX_ID}"
    [ ! -e "${socket_dir}" ] && [ ! -e "${bundle}" ] || fail "Firecracker delete retry left runtime files"
    log "Firecracker delete retry after restoring write access and restarting sandboxd succeeded"
    SANDBOX_ID=""
    [ ! -e "${FILESTORE}/.firecracker/${readonly_root_id}" ] || \
        fail "Firecracker read-only writable layer leaked after delete"

    log "testing Firecracker natural exit while sandboxd is unavailable"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime "${fc_runtime}" \
        --sandbox-id sbox-e2e-firecracker-exit \
        --rootfs "${rootfs}" \
        --cpu-millicores 100 \
        --memory-mb 256 \
        /bin/sh -c 'sleep 2; exit 23')"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    local exit_cgroup
    exit_cgroup="$(wait_for_cgroup_child)"
    local exit_vmm_pid
    exit_vmm_pid="$(head -1 "${exit_cgroup}/cgroup.procs")"
    [ -n "${exit_vmm_pid}" ] || fail "Firecracker VMM PID is missing"
    crash_sandboxd
    sleep 3
    start_sandboxd
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED" 300
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED 23
    wait_for_process_exit "${exit_vmm_pid}" "exited Firecracker VMM"
    if sbox_cmd exec "${SANDBOX_ID}" /bin/true >/tmp/firecracker-exited-exec.log 2>&1; then
        cat /tmp/firecracker-exited-exec.log >&2
        fail "Firecracker accepted exec after the sandbox process exited"
    fi
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    if [ "${fc_runtime}" = firecracker ] && [ "${FIRECRACKER_CHECKPOINT_MODE:-full}" = full ] && [ "${FIRECRACKER_VIRTIOFS}" = 0 ]; then
        run_legacy_inventory_recovery "${fc_runtime}" "${rootfs}" firecracker/state.json
    fi
    run_dnat_check "${fc_runtime}" "Firecracker" "${rootfs}" 256

    run_checkpoint_restore_check "${fc_runtime}" "${rootfs}"
    if [ "${FIRECRACKER_VIRTIOFS}" = "1" ]; then
        run_host_mount_rw_check "${fc_runtime}" "${EROFS_ROOTFS}" firecracker-erofs
        run_host_mount_rw_check "${fc_runtime}" "${ROOTFS}" firecracker-directory
    fi
    run_storage_quota_check "${fc_runtime}" "${rootfs}"
    run_stress_checks "${fc_runtime}" "${rootfs}"
}

run_runsc_direct_dns_checks() {
    log "testing runsc direct DNS with network ACLs disabled"
    local memory_mb
    memory_mb="$(runsc_fixture_memory_mb)"
    # Change DNS mode on a drained node after shutdown flushes resource leases.
    # Keep the store across mode changes and crash recovery.
    local remaining
    remaining="$(sbox_cmd list | awk 'NR > 1 { print $1 }')"
    [ -z "${remaining}" ] || fail "DNS mode change requires a drained node: ${remaining}"
    stop_sandboxd
    sed -i 's/^enable_network_acl = true$/enable_network_acl = false/' "${CONFIG_FILE}"
    grep -qx 'enable_network_acl = false' "${CONFIG_FILE}" || fail "failed to disable network ACLs"
    start_sandboxd

    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-runsc-direct-dns \
        --rootfs "${ROOTFS}" \
        --cpu-millicores 1000 \
        --memory-mb "${memory_mb}" \
        /bin/sleep 300)"
    [ -n "${SANDBOX_ID}" ] || fail "direct DNS start returned empty sandbox id"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    local got
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/resolv.conf)"
    assert_eq "${got}" "$(cat "${CONFIG_DIR}/direct-resolv.conf")" "runsc direct resolver"
    assert_direct_resolver_query

    # Resource-pool ownership is checkpointed periodically. This DNS recovery
    # check requires that checkpoint to complete before the crash.
    sleep 6
    crash_and_restart_sandboxd
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /etc/resolv.conf)"
    assert_eq "${got}" "$(cat "${CONFIG_DIR}/direct-resolv.conf")" "runsc direct resolver after restart"
    assert_direct_resolver_query
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    # Restore managed DNS before the normal runsc lifecycle and ACL checks.
    remaining="$(sbox_cmd list | awk 'NR > 1 { print $1 }')"
    [ -z "${remaining}" ] || fail "DNS mode restore requires a drained node: ${remaining}"
    stop_sandboxd
    sed -i 's/^enable_network_acl = false$/enable_network_acl = true/' "${CONFIG_FILE}"
    grep -qx 'enable_network_acl = true' "${CONFIG_FILE}" || fail "failed to enable network ACLs"
    start_sandboxd
    log "runsc direct DNS checks passed"
}

runtime_fixture_pids_max() {
    # The limit includes transient setup threads as well as the gofer,
    # sentry and sidecars. Startup can exceed 64 tasks on large hosts.
    # Keep headroom and continue checking the finite kernel limit.
    case "${E2E_RUNTIME}" in
        all|runsc) printf '256\n' ;;
        *) printf '64\n' ;;
    esac
}

runsc_fixture_memory_mb() {
    # Functional fixtures need to fit runtime startup before any explicit OOM
    # injection. KVM's cgroup-v1 charges include memslot metadata and helper
    # runtimes; 128MiB can kill them before the intended workload is ready.
    if [ "${RUNSC_PLATFORM}" = kvm ]; then
        printf '256\n'
    else
        printf '128\n'
    fi
}

run_partial_oom_check() {
    log "testing OOM of one host task while sandbox init remains alive"
    local memory_mb
    memory_mb="$(runsc_fixture_memory_mb)"
    # Keep another sandbox alive so this cannot accidentally pass by picking
    # the first directory in a one-entry cache. It must survive the target OOM.
    PARTIAL_OOM_GUARD_ID="$(sbox_cmd start --quiet --runtime runsc \
        --sandbox-id sbox-e2e-oom-guard --rootfs "${ROOTFS}" \
        --cpu-millicores 1000 --memory-mb "${memory_mb}" /bin/sleep 300)"
    SANDBOX_ID="$(sbox_cmd start --quiet --runtime runsc \
        --sandbox-id sbox-e2e-partial-oom --rootfs "${ROOTFS}" \
        --cpu-millicores 1000 --memory-mb "${memory_mb}" /bin/sleep 300)"
    local child
    child="$(wait_for_sandbox_cgroup "${SANDBOX_ID}")"
    assert_cgroup_limits "${child}" 1000 "${memory_mb}"
    local guard_child
    guard_child="$(wait_for_sandbox_cgroup "${PARTIAL_OOM_GUARD_ID}")"
    [ "${child}" != "${guard_child}" ] || fail "OOM target and guard share a cgroup"
    log "partial OOM target ${SANDBOX_ID} cgroup ${child}; guard cgroup ${guard_child}"
    local oom_before=""
    if [ "${CGROUP_MODE}" = v2 ]; then
        oom_before="$(awk '$1 == "oom_kill" { print $2 }' "${child}/memory.events")"
    fi
    # Model the production failure: one high-score host worker is OOM-killed,
    # not the guest init. Runtime Wait alone cannot observe that failure.
    /bin/sh -c 'echo 1000 > /proc/self/oom_score_adj; echo $$ > "$1/cgroup.procs"; exec /usr/local/bin/oom-hog' sh "${child}" &
    local hog_pid=$!
    if [ "${CGROUP_MODE}" = v2 ]; then
        local oom_now="${oom_before}"
        local attempt
        # Capture whether host swap is delaying the injection, independently
        # of sandboxd's handling of an actual OOM notification.
        for attempt in $(seq 1 30); do
            oom_now="$(awk '$1 == "oom_kill" { print $2 }' "${child}/memory.events")"
            [ "${oom_now}" -gt "${oom_before}" ] && break
            sleep 0.1
        done
        log "partial OOM injection: oom_kill=${oom_before}->${oom_now}, memory.current=$(cat "${child}/memory.current"), memory.swap.current=$(cat "${child}/memory.swap.current"), memory.swap.max=$(cat "${child}/memory.swap.max")"
        # This test needs a resident-memory OOM, not exhaustion of a runner's
        # entire swap device. Change only this sandbox's test cgroup policy.
        echo 0 > "${child}/memory.swap.max"
        for attempt in $(seq 1 100); do
            oom_now="$(awk '$1 == "oom_kill" { print $2 }' "${child}/memory.events")"
            [ "${oom_now}" -gt "${oom_before}" ] && break
            sleep 0.1
        done
        if [ "${oom_now}" -le "${oom_before}" ]; then
            cat "${child}/memory.events" >&2
            fail "partial OOM injection did not increment target oom_kill"
        fi
        log "partial OOM injection confirmed: oom_kill=${oom_before}->${oom_now}"
    fi
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED"
    wait "${hog_pid}" || true
    assert_wait_log "${SANDBOX_ID}" true
    wait_for_exit_code_log "${SANDBOX_ID}" 137
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_OOM_KILLED 137
    if [ "${CGROUP_MODE}" = v2 ]; then
        local oom_after
        oom_after="$(awk '$1 == "oom_kill" { print $2 }' "${child}/memory.events")"
        [ "${oom_after}" -gt "${oom_before}" ] || fail "OOM counter did not increase in target cgroup"
        grep -q '^populated 0$' "${child}/cgroup.events" || fail "OOM left host tasks alive"
    fi
    wait_for_exec_output "${PARTIAL_OOM_GUARD_ID}" "oom-guard-alive" /bin/echo oom-guard-alive
    # The guard leased the pre-existing cache entry. Recycle it first so the
    # one-entry cache keeps that group for the later cached-reuse assertions.
    sbox_cmd delete "${PARTIAL_OOM_GUARD_ID}"
    if sbox_cmd inspect "${PARTIAL_OOM_GUARD_ID}" >/dev/null 2>&1; then
        fail "partial OOM guard still inspectable after delete"
    fi
    PARTIAL_OOM_GUARD_ID=""
    timeout 15 sbox --address "${SOCKET}" delete "${SANDBOX_ID}"
    if sbox_cmd inspect "${SANDBOX_ID}" >/dev/null 2>&1; then
        fail "partial OOM sandbox still inspectable after delete"
    fi
    SANDBOX_ID=""
}

# The saved init waits in the gVisor checkpoint FD and exits straight from
# the shell builtin on restore, without an exec or a post-restore RPC.
run_runsc_fast_restore_exit() {
    local root="${SANDBOXD_HOME}/e2e-checkpoints/fast-restore"
    local request="/tmp/runsc-fast-restore-request.json"
    local source="sbox-e2e-fast-restore-src"
    local target="sbox-e2e-fast-restore-dst"
    mkdir -p "${root}"
    SANDBOX_ID="$(checkpoint-restore --action start --socket "${SOCKET}" \
        --runtime runsc --rootfs "${ROOTFS}" --sandbox-id "${source}" \
        --request-file "${request}" --workload-cmd \
        'exec 3</proc/gvisor/checkpoint; echo ready > /tmp/wait-armed; IFS= read -r event <&3; if [ "$event" = restore ]; then exit 73; fi; exec /bin/sleep 300')"
    local attempt
    for attempt in $(seq 1 100); do
        if sbox_cmd exec "${source}" /bin/test -f /tmp/wait-armed >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    sbox_cmd exec "${source}" /bin/test -f /tmp/wait-armed
    checkpoint-restore --action checkpoint --socket "${SOCKET}" --sandbox-id "${source}" \
        --checkpoint-dir "${root}/image" --leave-running=true
    sbox_cmd delete "${source}"
    SANDBOX_ID=""
    SANDBOX_ID="$(checkpoint-restore --action restore --socket "${SOCKET}" \
        --request-file "${request}" --checkpoint-dir "${root}/image" --target-id "${target}")"
    # A native guest reply and a closed listener with only the root sentry
    # record have distinct reasons. Both must preserve the recognizable code.
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED 73 SANDBOX_EXIT_REASON_RUNTIME_STOPPED
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""
}

# Run inside a dedicated PID-1 systemd fixture with a private cgroup namespace.
run_systemd_restore_check() {
    [ "$(cat /proc/1/comm)" = systemd ] || fail "systemd must be PID 1"
    preflight systemd-restore
    write_config
    prepare_rootfs
    local unit="sandboxd-restore-e2e.service" work="${SANDBOXD_HOME}/observer-test"
    local hold="${work}/hold-restart" source="sbox-systemd-source" target="sbox-systemd-target"
    mkdir -p "${work}"
    systemd-run --quiet --unit="${unit}" --service-type=exec \
        -p KillMode=control-group -p Restart=on-failure -p RestartSec=100ms -p UnsetEnvironment=INVOCATION_ID \
        /bin/sh -ec 'while [ -f "$1" ]; do sleep .05; done; shift; exec "$@"' sh "${hold}" \
        /usr/local/bin/sandboxd --root "${SANDBOXD_HOME}" --config "${CONFIG_FILE}" \
        --socket "${SOCKET}" --log-level debug --log-file "${LOG_FILE}" --http-address 127.0.0.1:23001
    local attempt
    for attempt in $(seq 1 100); do
        if [ -S "${SOCKET}" ] && sbox_cmd list >/dev/null 2>&1; then break; fi
        sleep .1
    done
    sbox_cmd list >/dev/null
    SANDBOX_ID="$(checkpoint-restore --action start --socket "${SOCKET}" --runtime runsc \
        --rootfs "${ROOTFS}" --sandbox-id "${source}" --request-file "${work}/request" \
        --mount "${HOST_MOUNT}:/mnt/host:bind:ro" --workload-cmd \
        'while [ ! -f /mnt/host/release ]; do sleep .1; done; exit 73')"
    wait_for_state "${source}" SANDBOX_STATE_RUNNING
    checkpoint-restore --action checkpoint --socket "${SOCKET}" --sandbox-id "${source}" \
        --checkpoint-dir "${work}/image" --leave-running=true
    sbox_cmd delete "${source}"
    SANDBOX_ID="$(checkpoint-restore --action restore --socket "${SOCKET}" --target-id "${target}" \
        --request-file "${work}/request" --checkpoint-dir "${work}/image")"
    wait_for_state "${target}" SANDBOX_STATE_RUNNING
    sbox_cmd exec "${target}" /bin/true

    # The replacement daemon cannot reattach until after the guest exits.
    local pid state="${SANDBOXD_ROOT}/runsc/${target}_sandbox:${target}.state"
    pid="$(jq -er --arg id "${target}" 'select(.id == $id) | .sandbox.pid | select(. > 1)' "${state}")"
    touch "${hold}"
    systemctl kill --kill-whom=main --signal=KILL "${unit}"
    for attempt in $(seq 1 150); do
        if [ "$(systemctl show -p NRestarts --value "${unit}")" -gt 0 ]; then break; fi
        sleep .1
    done
    [ "$(systemctl show -p NRestarts --value "${unit}")" -gt 0 ] || fail "service did not restart"
    kill -0 "${pid}" || fail "restored workload died during service cleanup"
    touch "${HOST_MOUNT}/release"
    wait_for_process_exit "${pid}" "restored workload"
    rm -f "${hold}"
    for attempt in $(seq 1 150); do
        if [ -S "${SOCKET}" ] && sbox_cmd list >/dev/null 2>&1; then break; fi
        sleep .1
    done
    assert_inspected_exit "${target}" SANDBOX_EXIT_REASON_RUNTIME_STOPPED 73
    sbox_cmd delete "${target}"
    SANDBOX_ID=""
    systemctl stop "${unit}"
    log "systemd service cleanup and offline runsc exit passed"
}

run_runsc_checks() {
    log "starting sandbox"
    local memory_mb
    memory_mb="$(runsc_fixture_memory_mb)"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-runtime \
        --rootfs "${ROOTFS}" \
        --cwd / \
        --env E2E_MARKER=start-env-ok \
        --mount "${HOST_MOUNT}:/mnt/host" \
        --cpu-millicores 100 \
        --memory-mb "${memory_mb}" \
        /bin/sh -c 'echo "$E2E_MARKER" > /tmp/start-env && sleep 300')"
    [ -n "${SANDBOX_ID}" ] || fail "start returned empty sandbox id"
    log "sandbox started: ${SANDBOX_ID}"
    local cache_cgroup
    cache_cgroup="$(wait_for_cgroup_child)"
    assert_cgroup_limits "${cache_cgroup}" 100 "${memory_mb}"

    local list_line
    list_line="$(sbox_cmd list | grep "${SANDBOX_ID}")" || fail "sandbox not found in list"
    echo "${list_line}" | grep -q "SANDBOX_STATE_RUNNING" || fail "sandbox is not running: ${list_line}"

    local got
    wait_for_exec_output "${SANDBOX_ID}" "start-env-ok" /bin/cat /tmp/start-env

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'echo writable-ok > /tmp/e2e-write && cat /tmp/e2e-write')"
    assert_eq "${got}" "writable-ok" "writable overlay"
    grep -F -- "--overlay2=root:dir=${FILESTORE},size=64M" "${LOG_FILE}" >/dev/null || \
        fail "runsc did not use the configured file-backed root overlay"

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
    assert_eq "${got}" "host-mount-ok" "host bind mount read"

    sbox_cmd exec "${SANDBOX_ID}" /bin/sh -c 'echo from-sandbox > /mnt/host/from-sandbox.txt'
    got="$(cat "${HOST_MOUNT}/from-sandbox.txt")"
    assert_eq "${got}" "from-sandbox" "host bind mount write"

    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/wget -qO- "http://${GATEWAY_IP}:${HTTP_PORT}/health.txt")"
    assert_eq "${got}" "sandboxd-network-ok" "sandbox network"
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/grep '^nameserver ' /etc/resolv.conf)"
    assert_eq "${got}" "nameserver ${GATEWAY_IP}" "runsc managed resolver ignores direct override without a policy"
    run_network_acl_checks "runsc" runsc

    assert_sandbox_stats_field "${SANDBOX_ID}" "Memory Usage"

    log "deleting sandbox"
    sbox_cmd delete "${SANDBOX_ID}"
    local deleted_id="${SANDBOX_ID}"
    SANDBOX_ID=""
    if sbox_cmd inspect "${deleted_id}" >/tmp/sbox-inspect-after-delete.log 2>&1; then
        cat /tmp/sbox-inspect-after-delete.log >&2
        fail "sandbox still inspectable after delete"
    fi

    run_dnat_check runsc "runsc" "${ROOTFS}" "${memory_mb}"
    run_runsc_fast_restore_exit
    run_checkpoint_restore_check runsc "${ROOTFS}"
    run_host_mount_rw_check runsc "${ROOTFS}" "runsc-${RUNSC_PLATFORM}"
    run_storage_quota_check

    run_partial_oom_check

    # The init can exit before Start has finished persisting the sandbox.
    # Reuse the ID to catch stale results from earlier attempts as well.
    local code
    for code in 0 42 137; do
        SANDBOX_ID="$(sbox_cmd start --quiet --runtime runsc \
            --sandbox-id sbox-e2e-fast-exit --rootfs "${ROOTFS}" \
            --cpu-millicores 1000 --memory-mb "${memory_mb}" /bin/sh -c "exit ${code}")"
        assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_EXITED "${code}"
        sbox_cmd delete "${SANDBOX_ID}"
        SANDBOX_ID=""
    done

    log "starting immediate OOM sandbox"
    local oom_memory_mb
    local reused_memory_mb
    oom_memory_mb="$(runsc_fixture_memory_mb)"
    reused_memory_mb="$((oom_memory_mb * 2))"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-oom \
        --rootfs "${ROOTFS}" \
        --cpu-millicores 1000 \
        --memory-mb "${oom_memory_mb}" \
        /bin/oom-hog)"
    # Concurrent restored clones may replace the original one-entry cache.
    # Follow this sandbox's actual lease for OOM and subsequent reuse checks.
    cache_cgroup="$(wait_for_sandbox_cgroup "${SANDBOX_ID}")"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED" 600
    assert_wait_log "${SANDBOX_ID}" true
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_OOM_KILLED 137
    if [ "${CGROUP_MODE}" = "v2" ]; then
        local oom_kills
        oom_kills="$(awk '$1 == "oom_kill" { print $2 }' "${cache_cgroup}/memory.events")"
        [ "${oom_kills:-0}" -gt 0 ] || fail "v2 memory.events did not record oom_kill"
    fi
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    log "reusing OOM cgroup with different limits"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-reuse \
        --rootfs "${ROOTFS}" \
        --cpu-millicores 1500 \
        --memory-mb "${reused_memory_mb}" \
        /bin/sleep 300)"
    local reused_cgroup
    reused_cgroup="$(wait_for_sandbox_cgroup "${SANDBOX_ID}")"
    assert_eq "${reused_cgroup}" "${cache_cgroup}" "cached cgroup path"
    assert_cgroup_limits "${reused_cgroup}" 1500 "${reused_memory_mb}"
    if [ "${CPU_LIMIT_MODE}" = "quota" ]; then
        got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/nproc)"
        assert_eq "${got}" "2" "runsc guest CPU count"
    fi
    local terminate_status
    # Terminating PID 1 races with runsc exec reporting the helper's exit.
    # The helper may return normally or be terminated with the sandbox.
    set +e
    sbox_cmd exec "${SANDBOX_ID}" /bin/kill -TERM 1
    terminate_status=$?
    set -e
    case "${terminate_status}" in
        0 | 137 | 143)
            ;;
        *)
            fail "runsc init termination exec exited with ${terminate_status}"
            ;;
    esac
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_EXITED"
    assert_wait_log "${SANDBOX_ID}" false
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    log "testing legacy exit 128, crash recovery and OOM watcher reattachment"
    rm -f "${HOST_MOUNT}/oom-trigger"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-recovery \
        --rootfs "${ROOTFS}" \
        --mount "${HOST_MOUNT}:/mnt/host" \
        --cpu-millicores 1000 \
        --memory-mb "${oom_memory_mb}" \
        /bin/oom-hog --wait-file /mnt/host/oom-trigger)"
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING"
    crash_sandboxd
    # Older daemons wrote this record on a failed Wait for a live workload.
    # Restart immediately, including before the periodic cgroup lease save.
    local recovery_bundle="${SANDBOXD_ROOT}/containers/${SANDBOX_ID}"
    cat > "${recovery_bundle}/status" <<'EOF'
{"Version":"v1","Pid":-1,"StartedAt":"2026-01-01T00:00:00Z","FinishedAt":"2026-01-01T00:01:00Z","ExitCode":128}
EOF
    mount --bind "${recovery_bundle}" "${recovery_bundle}"
    mount -o remount,bind,ro "${recovery_bundle}"
    local native_root="${SANDBOXD_ROOT}/runsc" native_state="" sentry_pid
    if [ "${RUNSC_PLATFORM}" = "systrap" ] && [ -z "${RUNSC_CHECKPOINT_MODE}" ]; then
        native_state="${native_root}/${SANDBOX_ID}_sandbox:${SANDBOX_ID}.state"
        sentry_pid="$(runsc --root "${native_root}" state "${SANDBOX_ID}" | jq -er 'select(.status == "running" and .pid > 0) | .pid')"
        # Hide this record's contents while preserving its name and live sentry.
        mount --bind /dev/null "${native_state}"
        runsc --root "${native_root}" list --quiet | grep -Fx "${SANDBOX_ID}"
        runsc --root "${native_root}" list --format json |
            jq -e --arg id "${SANDBOX_ID}" 'all(.[]?; .id != $id)' >/dev/null
    fi
    start_sandboxd
    if [ -n "${native_state}" ]; then
        wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_UNKNOWN"
        sbox_cmd inspect "${SANDBOX_ID}" |
            jq -e '.exit_code == -1 and (.finished_at // 0) == 0' >/dev/null
        umount "${native_state}"
        assert_eq "$(runsc --root "${native_root}" state "${SANDBOX_ID}" | jq -er '.pid')" "${sentry_pid}" "surviving sentry PID"
    fi
    wait_for_state "${SANDBOX_ID}" "SANDBOX_STATE_RUNNING" 600
    assert_sandbox_stats_field "${SANDBOX_ID}" "Memory Limit"
    echo "trigger" > "${HOST_MOUNT}/oom-trigger"
    # Guest allocations can spend time in swap on CI. Use the same 60-second
    # OOM window as the ordinary workload while the checkpoint stays read-only.
    assert_wait_log "${SANDBOX_ID}" true 600
    jq -e '.ExitCode == 128' "${recovery_bundle}/status" >/dev/null
    umount "${recovery_bundle}"
    assert_inspected_exit "${SANDBOX_ID}" SANDBOX_EXIT_REASON_OOM_KILLED 137
    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    run_stress_checks
}

run_cgroup_disabled_checks() {
    log "starting sandbox without cgroup management"
    SANDBOX_ID="$(sbox_cmd start \
        --quiet \
        --runtime runsc \
        --sandbox-id sbox-e2e-no-cgroup \
        --rootfs "${ROOTFS}" \
        --cwd / \
        --env E2E_MARKER=no-cgroup-ok \
        --mount "${HOST_MOUNT}:/mnt/host" \
        --cpu-millicores 100 \
        --memory-mb 128 \
        /bin/sh -c 'echo "$E2E_MARKER" > /tmp/start-env && sleep 300')"
    [ -n "${SANDBOX_ID}" ] || fail "start returned empty sandbox id"

    local list_line
    list_line="$(sbox_cmd list | grep "${SANDBOX_ID}")" || fail "sandbox not found in list"
    echo "${list_line}" | grep -q "SANDBOX_STATE_RUNNING" || fail "sandbox is not running: ${list_line}"

    local got
    wait_for_exec_output "${SANDBOX_ID}" "no-cgroup-ok" /bin/cat /tmp/start-env
    got="$(sbox_cmd exec "${SANDBOX_ID}" /bin/cat /mnt/host/input.txt)"
    assert_eq "${got}" "host-mount-ok" "host bind mount read"

    sbox_cmd delete "${SANDBOX_ID}"
    SANDBOX_ID=""

    run_storage_quota_check
    if [ -n "${RUNSC_CHECKPOINT_MODE}" ]; then
        run_checkpoint_restore_check runsc "${ROOTFS}"
    fi
}

run_e2e() {
    preflight
    cleanup_cgroups
    write_config
    prepare_rootfs
    local test_reboot_fence=0
    if [ "${CGROUP_MODE}" = "v2" ] && [ "${E2E_RUNTIME}" = "runsc" ] &&
        [ "${RUNSC_PLATFORM}" = "systrap" ] && [ -z "${RUNSC_CHECKPOINT_MODE}" ] &&
        [ "${STRESS_ONLY}" = "0" ]; then
        local -x AKERNEL_REBOOT_FENCE_PATH
        AKERNEL_REBOOT_FENCE_PATH="$(mktemp -d "${SANDBOXD_HOME}/.reboot-fence.XXXXXX")/state" ||
            fail "could not create reboot fence fixture"
        test_reboot_fence=1
    fi
    start_sandboxd
    if [ "${test_reboot_fence}" = "1" ]; then
        run_reboot_fence_restart
    fi
    if [ "${DISABLE_CGROUP}" = "0" ] && {
        [ "${E2E_RUNTIME}" = "all" ] || [ "${E2E_RUNTIME}" = "runsc" ];
    }; then
        start_direct_dns_fixture
        run_runsc_direct_dns_checks
    fi
    # DNS mode changes recreate the bridge; bind the HTTP fixture afterwards.
    start_gateway_httpd
    if [ "${STRESS_ONLY}" = "1" ]; then
        run_stress_checks "${E2E_RUNTIME}" "${STRESS_ROOTFS:-${ROOTFS}}"
        log "e2e stress passed"
        return
    fi
    if [ "${DISABLE_CGROUP}" = "1" ]; then
        run_cgroup_disabled_checks
    else
        case "${E2E_RUNTIME}" in
            all)
                run_runsc_checks
                run_runc_checks
                ;;
            runsc) run_runsc_checks ;;
            runc)
                start_direct_dns_fixture
                run_runc_checks
                ;;
            kata) run_kata_checks ;;
            firecracker|firecracker-pvm) run_firecracker_checks ;;
        esac
        if [ "${NETWORK_SOAK}" = "1" ]; then
            run_network_soak "${E2E_RUNTIME}"
        fi
    fi
    log "e2e passed"
}

serve_sandboxd() {
    preflight serve
    cleanup_cgroups
    write_config
    mkdir -p "$(dirname "${LOG_FILE}")"
    log "starting sandboxd in manual debug mode"
    exec /usr/local/bin/sandboxd \
        --root "${SANDBOXD_HOME}" \
        --config "${CONFIG_FILE}" \
        --socket "${SOCKET}" \
        --log-level debug \
        --log-file "${LOG_FILE}" \
        --http-address "0.0.0.0:23001"
}

case "${1:-e2e}" in
    e2e)
        run_e2e
        ;;
    serve)
        serve_sandboxd
        ;;
    systemd-restore)
        run_systemd_restore_check
        ;;
    mount-contract)
        source /usr/local/libexec/sandboxd-mount-overrides.sh
        run_mount_contract_e2e
        ;;
    *)
        fail "unknown mode $1; expected e2e, serve, systemd-restore or mount-contract"
        ;;
esac
