# Read-only pmem regression

The performance screen uses five complete A/B pairs of 100 restored instances for each temperature. For both warm settings, every paired memory saving must exceed the baseline median absolute deviation. For every temperature, the median paired P95 latency increase must stay within the larger of 20% of the baseline, 3 baseline MADs and 2 ms. Throughput loss is screened at the larger of 15% and 3 baseline MADs. These are descriptive regression screens for this test. Service SLOs require deployment-specific thresholds. Report every failure, preparation time, KVM diff allocation, pause and post-resume publication even if a screen fails.

