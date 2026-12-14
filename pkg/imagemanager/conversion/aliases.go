// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// Operators must explicitly identify hostnames of the same physical
// registry. Never infer identity by stripping a substring such as "-vpc".
func registryAliases(config map[string]string) (map[string]string, error) {
	aliases := make(map[string]string, len(config))
	for from, to := range config {
		if !registryHost(from) || !registryHost(to) {
			return nil, errors.New("registry_aliases requires lowercase registry authorities")
		}
		if _, chained := config[to]; chained {
			return nil, errors.New("registry_aliases requires a single hop to a canonical registry")
		}
		aliases[from] = to
	}
	return aliases, nil
}

func registryHost(host string) bool {
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || strings.ToLower(host) != host || u.Hostname() == "" || strings.HasSuffix(host, ":") {
		return false
	}
	if s := u.Port(); s != "" {
		port, err := strconv.ParseUint(s, 10, 16)
		if err != nil || port == 0 {
			return false
		}
	}
	return net.ParseIP(u.Hostname()) != nil || len(validation.IsDNS1123Subdomain(u.Hostname())) == 0
}

// Use this identity for local deduplication, Lease hashing, stage names,
// task comparisons and repository pauses only. The wire references and
// credentials always use the original authority.
func (q *Queue) canonical(ref string) string {
	host, path, ok := strings.Cut(ref, "/")
	if !ok {
		return ref
	}
	// DNS is case-insensitive, while tags are case-sensitive.
	host = strings.ToLower(host)
	if to := q.aliases[host]; to != "" {
		host = to
	}
	return host + "/" + path
}

func (q *Queue) key(j job) job {
	return job{source: q.canonical(j.source), target: q.canonical(j.target)}
}
