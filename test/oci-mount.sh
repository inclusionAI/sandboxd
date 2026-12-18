#!/usr/bin/env bash
# Copyright (c) 2026 Ant Group Corporation.
# SPDX-License-Identifier: Apache-2.0

# Called by make oci-mount-test inside a private mount namespace.
set -euo pipefail
work=$1
mkdir "$work/mnt"
for fs in ext4 xfs; do
    image="$work/$fs.img"
    truncate -s 512M "$image"
    case "$fs" in
        ext4) mkfs.ext4 -q "$image" ;;
        xfs) mkfs.xfs -q -m reflink=1 "$image" ;;
    esac
    mount -t "$fs" -o loop "$image" "$work/mnt"
    echo "Testing OCI mounts on $fs"
    TMPDIR="$work/mnt" SANDBOXD_OCI_OVERLAY_MOUNT_TEST=1 \
        "$work/oci.test" -test.v -test.timeout 120s -test.run 'KernelMount'
    umount "$work/mnt"
done
