use anyhow::{Result, ensure};
use rustfs_stress::report::StressRunReport;
use std::collections::{BTreeMap, BTreeSet};

struct SuccessfulRequests {
    per_second: f64,
    p99_ms: f64,
}

// Use the counters and latency distribution from the same successfully completed attempts.
fn overload_steps(
    report: &StressRunReport,
    ceiling: usize,
) -> Result<BTreeMap<(&str, usize), SuccessfulRequests>> {
    let mut steps = BTreeMap::new();
    for scenario in &report.scenarios {
        for step in scenario
            .steps
            .iter()
            .filter(|step| step.concurrency > ceiling)
        {
            let key = (scenario.scenario.as_str(), step.concurrency);
            let first = step.first_attempts.as_ref().ok_or_else(|| {
                anyhow::anyhow!("{} c={}: missing first-attempt evidence", key.0, key.1)
            })?;
            let successes: u64 = first
                .operations
                .values()
                .chain(first.restart_target.values())
                .map(|op| op.success)
                .sum();
            ensure!(
                successes > 0
                    && successes == step.ok_2xx_count
                    && successes == step.ok_latency.count
                    && step.duration_secs.is_finite()
                    && step.duration_secs > 0.0
                    && step.ok_latency.p99_ms.is_finite()
                    && step.ok_latency.p99_ms > 0.0,
                "{} c={}: missing or inconsistent successful-request samples, duration or P99",
                key.0,
                key.1
            );
            let observed = SuccessfulRequests {
                per_second: successes as f64 / step.duration_secs,
                p99_ms: step.ok_latency.p99_ms,
            };
            ensure!(
                steps.insert(key, observed).is_none(),
                "{} c={}: duplicate step",
                key.0,
                key.1
            );
        }
    }
    ensure!(!steps.is_empty(), "no overload steps above c={ceiling}");
    Ok(steps)
}

pub(super) fn violations(
    baseline: &StressRunReport,
    candidate: &StressRunReport,
    min_goodput: f64,
    max_p99: f64,
) -> Result<Vec<String>> {
    ensure!(
        min_goodput.is_finite() && min_goodput > 0.0 && max_p99.is_finite() && max_p99 > 0.0,
        "overload comparison ratios must be positive and finite"
    );
    ensure!(
        baseline.profile_name == candidate.profile_name
            && baseline.cluster_mode == candidate.cluster_mode
            && baseline.endpoints.len() == candidate.endpoints.len(),
        "profile, cluster mode or endpoint count differs"
    );
    let ceiling = baseline
        .safe_concurrency_ceiling
        .ok_or_else(|| anyhow::anyhow!("baseline lacks a recorded safe concurrency ceiling"))?;
    ensure!(
        candidate.safe_concurrency_ceiling == Some(ceiling),
        "candidate concurrency ceiling missing or different"
    );
    let workload = baseline
        .comparison_workload
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("baseline lacks effective workload configuration"))?;
    ensure!(
        candidate.comparison_workload.as_ref() == Some(workload),
        "effective workload or client settings missing or different"
    );
    let before = overload_steps(baseline, ceiling)?;
    let after = overload_steps(candidate, ceiling)?;
    ensure!(
        before.keys().eq(after.keys()),
        "baseline and candidate overload steps differ"
    );
    let expected: BTreeSet<_> = workload
        .scenarios
        .iter()
        .filter(|sc| sc.enabled)
        .flat_map(|sc| {
            sc.concurrency_steps
                .iter()
                .copied()
                .map(|c| (sc.kind.as_str(), c))
        })
        .filter(|(_, c)| *c > ceiling)
        .collect();
    ensure!(
        before.keys().copied().eq(expected),
        "reported overload steps differ from the configured workload"
    );
    let mut failures = Vec::new();
    for ((scenario, concurrency), base) in before {
        let candidate = &after[&(scenario, concurrency)];
        let goodput_ratio = candidate.per_second / base.per_second;
        let p99_ratio = candidate.p99_ms / base.p99_ms;
        if goodput_ratio < min_goodput || p99_ratio > max_p99 {
            failures.push(format!("{scenario} c={concurrency}: successful 2xx/s ratio {goodput_ratio:.4}, P99 ratio {p99_ratio:.4}"));
        }
    }
    Ok(failures)
}
