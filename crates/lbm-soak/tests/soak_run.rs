//! Integration test: one short live soak through the real LBM 0.1 pipeline.

use lbm_soak::{
    DEFAULT_MAX_RSS_GROWTH_BYTES, REPORT_SCHEMA, REQUIRED_SOAK_SECONDS, SoakOptions,
    compute_gate_eligible, run_soak, validate_report,
};

#[test]
fn short_live_soak_is_honest_and_internally_consistent() {
    let options = SoakOptions {
        target_seconds: 1,
        sample_interval_ms: 200,
        max_rss_growth_bytes: DEFAULT_MAX_RSS_GROWTH_BYTES,
    };
    let mut progress_calls = 0usize;
    let report = run_soak(&options, &mut |_status| progress_calls += 1).expect("short soak runs");
    // A one-second run never crosses the 10 s progress tick, so only the
    // final `finished` callback fires.
    assert_eq!(progress_calls, 1);

    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.target_seconds, 1);
    assert_eq!(report.required_seconds, REQUIRED_SOAK_SECONDS);
    assert_eq!(REQUIRED_SOAK_SECONDS, 604_800);
    assert!(
        report.measured_seconds >= 1,
        "measured_seconds={}",
        report.measured_seconds
    );
    assert!(
        report.measured_seconds < 600,
        "a 1 s soak should finish promptly, measured_seconds={}",
        report.measured_seconds
    );

    assert!(report.iterations > 0);
    assert_eq!(report.verifications, report.iterations);
    assert_eq!(report.cache_hits + report.cache_misses, report.iterations);
    assert!(
        report.cache_misses >= 1,
        "warm-up must exercise the real verifier"
    );
    assert!(report.cache_hits >= 1, "cache hits must be exercised");
    assert_eq!(report.executions, report.iterations);
    assert!(
        report.failures.is_empty(),
        "unexpected failures: {:?}",
        report.failures
    );

    assert!(report.registry_reload_ok);
    assert!(
        (1..=3).contains(&report.registry_objects),
        "unexpected registry_objects={}",
        report.registry_objects
    );
    assert!(report.registry_bytes > 0);

    assert!(report.drift.module_hash_stable);
    assert!(report.drift.verdicts_stable);
    assert!(report.drift.evidence_digest_stable);

    assert!(report.latency_p50_us <= report.latency_p99_us);
    assert!(report.latency_p99_us <= report.latency_max_us);
    assert!(
        report.latency_max_us > 0,
        "debug-build iterations should take at least one microsecond"
    );

    // A one-second run can never be gate evidence.
    assert!(!report.gate_eligible);
    assert!(!compute_gate_eligible(&report));
    let problems = validate_report(&report);
    assert!(problems.is_empty(), "invariant violations: {problems:?}");

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        assert!(report.rss_available, "RSS sampling should work here");
        assert!(report.rss_start_bytes > 0);
        assert!(report.rss_end_bytes > 0);
        assert!(report.rss_peak_bytes >= report.rss_start_bytes);
        assert!(report.rss_peak_bytes >= report.rss_end_bytes);
        let expected_growth = report.rss_end_bytes as i128 - report.rss_start_bytes as i128;
        assert_eq!(i128::from(report.rss_growth_bytes), expected_growth);
        assert!(
            report.rss_growth_bytes <= report.rss_growth_limit_bytes as i64,
            "unexpected RSS growth {} bytes over a one-second run",
            report.rss_growth_bytes
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        assert!(!report.rss_available);
        assert_eq!(report.rss_start_bytes, 0);
        assert_eq!(report.rss_end_bytes, 0);
        assert_eq!(report.rss_peak_bytes, 0);
        assert_eq!(report.rss_growth_bytes, 0);
    }
}
