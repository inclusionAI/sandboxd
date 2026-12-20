#!/usr/bin/env python3
"""Check rejection of incomplete or mispaired regression data."""

import copy
import unittest

from analyze import BASE, FC, METRICS, analyze, compact


def dataset():
    identity = {
        k: "a" * 64
        for k in (
            "vmm_sha256",
            "daemon_sha256",
            "initrd_sha256",
            "kernel_sha256",
            "verity",
        )
    }
    return [
        dict(
            {k: 10 for k in METRICS},
            **identity,
            schema=1,
            candidate="a" * 40,
            base=BASE,
            firecracker=FC,
            arm=arm,
            cache=cache,
            round=i,
            n=100,
            attempted=100,
            completed=100,
            ok=True,
            cleanup=True,
            verified_vmm=True,
            oom_kill=0,
        )
        for i in range(1, 6)
        for cache in ("hot", "lower-hot", "cold")
        for arm in "AB"
    ]


class SummaryTests(unittest.TestCase):
    def test_screen(self):
        data = dataset()
        self.assertFalse(analyze(data)["screen_pass"])
        for row in data:
            if row["arm"] == "B":
                row["memory_mib"] -= 1
        self.assertTrue(analyze(data)["screen_pass"])

    def test_reject(self):
        data = dataset()
        for key, value in [
            ("candidate", "c" * 40),
            ("completed", 99),
            ("round", 2),
            ("oom_kill", 1),
            ("ok", False),
            ("cleanup", False),
            ("total_p95", float("nan")),
            ("cache", "unexpected"),
            ("unapproved-field", "example"),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed = copy.deepcopy(data)
                changed[0][key] = value
                analyze(changed)
        with self.assertRaises(ValueError):
            analyze(data[:-1])
        with self.assertRaises(ValueError):
            compact(data)
