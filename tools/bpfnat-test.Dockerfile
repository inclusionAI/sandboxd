# Copyright (c) 2026 Ant Group Corporation.
#
# SPDX-License-Identifier: Apache-2.0

ARG BPF_TOOL_IMAGE=sandboxd-bpf:clang-14.0.6-bpf2go-v0.9.1
FROM ${BPF_TOOL_IMAGE} AS tools

COPY go.mod go.sum /tmp/sandboxd-deps/

RUN cd /tmp/sandboxd-deps && go mod download

# The generator stays on its pinned Bookworm toolchain. Data plane tests
# need nft with bridge broute support, as shipped in Ubuntu 24.04.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
COPY --from=tools /usr/local/go /usr/local/go
COPY --from=tools /tmp/go-mod /tmp/go-mod
ENV PATH=/usr/local/go/bin:$PATH GOMODCACHE=/tmp/go-mod GOCACHE=/tmp/go-build
WORKDIR /workspace
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        iproute2 \
        ipset \
        iptables \
        nftables \
        iputils-ping \
        procps && \
    rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["make"]
CMD ["bpfnat-test-local"]
