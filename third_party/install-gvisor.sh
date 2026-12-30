#!/usr/bin/env bash
# Copyright (c) 2026 Ant Group Corporation.
# SPDX-License-Identifier: Apache-2.0

# Install a verified complete gVisor archive into a binary directory.
set -euo pipefail
export LC_ALL=C

if [[ ($# -ne 3 && $# -ne 4) || ! $2 =~ ^[[:xdigit:]]{128}$ ]]; then
    echo "usage: $0 ARCHIVE SHA512 BIN_DIRECTORY [GVISOR_RELEASE]" >&2
    exit 1
fi
archive="$(realpath "$1")"
digest="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
destination="$3"
release="${4:-${GVISOR_RELEASE:-}}"
if [[ -n "$release" && ( ${#release} -gt 128 || ! "$release" =~ ^[A-Za-z0-9._+-]+$ ) ]]; then
    echo "invalid GVISOR_RELEASE: $release" >&2
    exit 1
fi
printf '%s  %s\n' "$digest" "$archive" | sha512sum --check --status

# Accept only the controlled release layout: top-level runsc and
# containerd-shim-runsc-v1 plus regular helper binaries directly under
# gvisor-bin/. Pair tar -tvjf entry type flags 1-to-1 with tar -tjf member
# paths so validation does not depend on GNU vs BSD tar column counts or
# whitespace in owner/group names. Reject duplicates, links, special files,
# hidden files, leading dashes, nested subdirectories, and unexpected paths
# before extracting anything.
types=()
while IFS= read -r line; do
    types+=("${line:0:1}")
done < <(tar -tvjf "$archive")

raw_members=()
while IFS= read -r raw_member; do
    raw_members+=("$raw_member")
done < <(tar -tjf "$archive")

if [[ ${#types[@]} -ne ${#raw_members[@]} ]]; then
    echo "gVisor archive listing mismatch between verbose and plain tar output" >&2
    exit 1
fi
if [[ ${#raw_members[@]} -eq 0 ]]; then
    echo "empty gVisor archive" >&2
    exit 1
fi

members=()
has_runsc=0
has_shim=0
has_sentry=0
for ((i = 0; i < ${#raw_members[@]}; i++)); do
    entry_type="${types[$i]}"
    raw_member="${raw_members[$i]}"
    if [[ "$entry_type" == "d" ]]; then
        case "$raw_member" in
            .|./|gvisor-bin|./gvisor-bin|gvisor-bin/|./gvisor-bin/)
                continue
                ;;
            *)
                echo "unexpected archive directory: $raw_member" >&2
                exit 1
                ;;
        esac
    fi
    if [[ "$entry_type" != "-" ]]; then
        echo "unsupported gVisor archive member type ($entry_type): $raw_member" >&2
        exit 1
    fi
    member="${raw_member#./}"
    case "$member" in
        runsc)
            has_runsc=1
            ;;
        containerd-shim-runsc-v1)
            has_shim=1
            ;;
        gvisor-bin/*)
            helper="${member#gvisor-bin/}"
            if [[ ! "$helper" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || "$helper" == *..* ]]; then
                echo "unexpected gVisor archive member: $raw_member" >&2
                exit 1
            fi
            if [[ "$helper" == "gvisor_sentry" ]]; then
                has_sentry=1
            fi
            ;;
        *)
            echo "unexpected gVisor archive member: $raw_member" >&2
            exit 1
            ;;
    esac
    members+=("$member")
done

if [[ ${#members[@]} -eq 0 ]]; then
    echo "empty gVisor archive" >&2
    exit 1
fi
sorted_members="$(printf '%s\n' "${members[@]}" | sort)"
unique_members="$(printf '%s\n' "$sorted_members" | sort -u)"
if [[ "$sorted_members" != "$unique_members" ]]; then
    echo "duplicate gVisor archive member" >&2
    exit 1
fi
if [[ $has_runsc -ne 1 || $has_shim -ne 1 || $has_sentry -ne 1 ]]; then
    echo "incomplete gVisor archive: runsc, containerd-shim-runsc-v1, and gvisor-bin/gvisor_sentry are required" >&2
    exit 1
fi

mkdir -p "$destination"
destination="$(realpath "$destination")"
stage="$(mktemp -d "$destination/.gvisor-install.XXXXXX")"
trap 'chmod -R u+rwx -- "$stage" 2>/dev/null || true; rm -rf -- "$stage"' EXIT
tar -xjf "$archive" --no-same-owner --no-same-permissions -C "$stage"
mkdir -p "$destination/gvisor-bin"
while IFS= read -r member; do
    [[ -f "$stage/$member" && ! -L "$stage/$member" ]]
    install -m 0755 "$stage/$member" "$destination/$member"
done <<< "$unique_members"

printf '%s\n' "$digest" > "$stage/.gvisor-archive-sha512"
chmod 0644 "$stage/.gvisor-archive-sha512"
mv -f "$stage/.gvisor-archive-sha512" "$destination/.gvisor-archive-sha512"
if [[ -n "$release" ]]; then
    printf '%s\n' "$release" > "$stage/.gvisor-version"
    chmod 0644 "$stage/.gvisor-version"
    mv -f "$stage/.gvisor-version" "$destination/.gvisor-version"
else
    rm -f -- "$destination/.gvisor-version"
fi
