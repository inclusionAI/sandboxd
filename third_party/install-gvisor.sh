#!/usr/bin/env bash
# Copyright (c) 2026 Ant Group Corporation.
# SPDX-License-Identifier: Apache-2.0

# Install a verified complete gVisor archive into a binary directory.
set -euo pipefail

if [[ $# != 3 || ! $2 =~ ^[[:xdigit:]]{128}$ ]]; then
    echo "usage: $0 ARCHIVE SHA512 BIN_DIRECTORY" >&2
    exit 1
fi
archive="$(realpath "$1")"
digest="$2"
destination="$3"
printf '%s  %s\n' "$digest" "$archive" | sha512sum --check --status

# Accept only the controlled release layout: top-level runsc and
# containerd-shim-runsc-v1 plus regular helper binaries directly under
# gvisor-bin/. Reject duplicates, links, special files, hidden files, nested
# subdirectories, and unexpected paths before extracting anything.
tar -tvjf "$archive" | awk '
    {
        t = substr($1, 1, 1)
        if (t != "-" && t != "d") {
            bad = 1
            exit
        }
        if (t == "d") {
            if (NF != 6 || ($6 != "." && $6 != "./" && $6 != "gvisor-bin" && $6 != "./gvisor-bin" && $6 != "gvisor-bin/" && $6 != "./gvisor-bin/")) {
                bad = 1
                exit
            }
        } else if ($NF == "." || $NF == "./" || $NF == "gvisor-bin" || $NF == "./gvisor-bin") {
            bad = 1
            exit
        }
    }
    END { exit bad }
'

members=()
has_runsc=0
has_shim=0
has_sentry=0
while IFS= read -r raw_member; do
    case "$raw_member" in
        .|./|gvisor-bin|./gvisor-bin|gvisor-bin/|./gvisor-bin/)
            continue
            ;;
        */)
            echo "unexpected archive directory: $raw_member" >&2
            exit 1
            ;;
    esac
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
            if [[ ! "$helper" =~ ^[A-Za-z0-9._-]+$ || "$helper" == .* || "$helper" == *..* ]]; then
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
done < <(tar -tjf "$archive")

if [[ ${#members[@]} -eq 0 ]]; then
    echo "empty gVisor archive" >&2
    exit 1
fi
sorted_members="$(printf '%s\n' "${members[@]}" | LC_ALL=C sort)"
unique_members="$(printf '%s\n' "$sorted_members" | LC_ALL=C sort -u)"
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
trap 'rm -rf -- "$stage"' EXIT
tar -xjf "$archive" --no-same-owner --no-same-permissions -C "$stage"
mkdir -p "$destination/gvisor-bin"
while IFS= read -r member; do
    [[ -f "$stage/$member" && ! -L "$stage/$member" ]]
    install -m 0755 "$stage/$member" "$destination/$member"
done <<< "$unique_members"
