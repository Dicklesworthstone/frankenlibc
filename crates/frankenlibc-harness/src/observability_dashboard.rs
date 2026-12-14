//! Operator-facing observability dashboard aggregation for metrics JSONL streams.
//!
//! Bead: `bd-282v`
//!
//! This module ingests the existing membrane/healing/runtime JSONL exports and
//! produces a compact dashboard bundle in four formats:
//! - machine-readable JSON summary,
//! - Prometheus exposition text,
//! - StatsD lines,
//! - a Grafana dashboard template targeting the Prometheus names above.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use frankenlibc_abi::malloc_abi::{
    export_alloc_stats_snapshot_jsonl, malloc_stats_record_alloc_for_harness,
    malloc_stats_record_free_for_harness, malloc_stats_reset_for_harness,
};
use frankenlibc_membrane::config::SafetyLevel;
use frankenlibc_membrane::metrics::{MembraneMetrics, global_metrics};
use frankenlibc_membrane::runtime_math::{ApiFamily, RuntimeContext, RuntimeMathKernel};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const OBSERVABILITY_BEAD_ID: &str = "bd-282v";
const LATENCY_HISTOGRAM_BUCKETS_NS: [u64; 8] =
    [100, 500, 1_000, 5_000, 10_000, 50_000, 100_000, 500_000];
const CAPTURE_ALLOCATOR_ALLOCS: [usize; 2] = [256, 128];
const CAPTURE_ALLOCATOR_FREES: [usize; 1] = [128];
const CAPTURE_RUNTIME_DECISIONS: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ObservabilityDashboardReport {
    pub schema_version: String,
    pub bead: String,
    pub generated_at_utc: String,
    pub input_files: Vec<String>,
    pub summary: DashboardSummary,
    pub validation: ValidationDashboard,
    pub healing: HealingDashboard,
    pub cache: CacheDashboard,
    pub allocator: AllocatorDashboard,
    pub runtime_math: RuntimeMathDashboard,
    pub artifact_refs: Vec<String>,
    pub alerts: Vec<DashboardAlert>,
    pub alert_rules: Vec<DashboardAlertRule>,
}

#[derive(Debug, Clone)]
pub struct ObservabilityCaptureBundle {
    pub input_paths: Vec<PathBuf>,
    pub output: PathBuf,
    pub prometheus_output: PathBuf,
    pub statsd_output: PathBuf,
    pub grafana_output: PathBuf,
    pub alerts_output: PathBuf,
    pub report: ObservabilityDashboardReport,
}

impl ObservabilityDashboardReport {
    #[must_use]
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|err| format!("{{\"error\":\"{err}\"}}"))
    }

    #[must_use]
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP frankenlibc_observability_input_rows_total Total non-empty JSONL rows seen by the observability dashboard.\n");
        out.push_str("# TYPE frankenlibc_observability_input_rows_total counter\n");
        let _ = writeln!(
            &mut out,
            "frankenlibc_observability_input_rows_total {}",
            self.summary.total_rows
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc_observability_parsed_rows_total {}",
            self.summary.parsed_rows
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc_observability_invalid_rows_total {}",
            self.summary.invalid_rows
        );

        out.push_str("# HELP frankenlibc_validations_total Total membrane validations from the latest snapshot or observed events.\n");
        out.push_str("# TYPE frankenlibc_validations_total gauge\n");
        let _ = writeln!(
            &mut out,
            "frankenlibc_validations_total {}",
            self.validation.validations_total
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc_validation_events_total {}",
            self.validation.events_observed
        );
        for (outcome, count) in &self.validation.by_outcome {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_validation_outcomes_total",
                &[("outcome", outcome.as_str())],
                &count.to_string(),
            );
        }
        for (stage, count) in &self.validation.by_stage {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_validation_stage_events_total",
                &[("stage", stage.as_str())],
                &count.to_string(),
            );
        }
        out.push_str("# HELP frankenlibc_validation_latency_ns Membrane validation latency histogram in nanoseconds.\n");
        out.push_str("# TYPE frankenlibc_validation_latency_ns histogram\n");
        for bucket in &self.validation.latency_histogram {
            let bound = bucket
                .le
                .map_or_else(|| String::from("+Inf"), |value| value.to_string());
            write_prometheus_sample(
                &mut out,
                "frankenlibc_validation_latency_ns_bucket",
                &[("le", bound.as_str())],
                &bucket.cumulative_count.to_string(),
            );
        }
        let latency_sum = self
            .validation
            .latency_ns
            .mean
            .map(|mean| mean * self.validation.latency_ns.count as f64)
            .unwrap_or(0.0);
        let _ = writeln!(
            &mut out,
            "frankenlibc_validation_latency_ns_sum {}",
            latency_sum
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc_validation_latency_ns_count {}",
            self.validation.latency_ns.count
        );

        out.push_str("# HELP frankenlibc_heals_total Total heals observed across membrane-heal rows and snapshots.\n");
        out.push_str("# TYPE frankenlibc_heals_total gauge\n");
        let _ = writeln!(
            &mut out,
            "frankenlibc_heals_total {}",
            self.healing.heals_total
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc_healing_escalated_total {}",
            self.healing.escalated_total
        );
        for (action, count) in &self.healing.by_action {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_healing_actions_total",
                &[("action", action.as_str())],
                &count.to_string(),
            );
        }
        for (api_family, count) in &self.healing.by_api_family {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_healing_api_family_total",
                &[("api_family", api_family.as_str())],
                &count.to_string(),
            );
        }

        if let Some(value) = self.cache.tls_cache_hits {
            let _ = writeln!(&mut out, "frankenlibc_tls_cache_hits_total {}", value);
        }
        if let Some(value) = self.cache.tls_cache_misses {
            let _ = writeln!(&mut out, "frankenlibc_tls_cache_misses_total {}", value);
        }
        if let Some(value) = self.cache.tls_cache_hit_rate {
            let _ = writeln!(&mut out, "frankenlibc_tls_cache_hit_rate {}", value);
        }
        if let Some(value) = self.cache.bloom_hits {
            let _ = writeln!(&mut out, "frankenlibc_bloom_hits_total {}", value);
        }
        if let Some(value) = self.cache.bloom_misses {
            let _ = writeln!(&mut out, "frankenlibc_bloom_misses_total {}", value);
        }
        if let Some(value) = self.cache.bloom_hit_rate {
            let _ = writeln!(&mut out, "frankenlibc_bloom_hit_rate {}", value);
        }

        if let Some(value) = self.allocator.allocations_total {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_allocations_total {}",
                value
            );
        }
        if let Some(value) = self.allocator.frees_total {
            let _ = writeln!(&mut out, "frankenlibc_allocator_frees_total {}", value);
        }
        if let Some(value) = self.allocator.active_allocations {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_active_allocations {}",
                value
            );
        }
        if let Some(value) = self.allocator.bytes_allocated {
            let _ = writeln!(&mut out, "frankenlibc_allocator_bytes_allocated {}", value);
        }
        if let Some(value) = self.allocator.quarantine_depth {
            let _ = writeln!(&mut out, "frankenlibc_allocator_quarantine_depth {}", value);
        }
        if let Some(value) = self.allocator.arena_utilization_ppm {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_arena_utilization_ppm {}",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_hits {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_thread_cache_hits_total {}",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_misses {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_thread_cache_misses_total {}",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_hit_rate {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_thread_cache_hit_rate {}",
                value
            );
        }
        if let Some(value) = self.allocator.central_bin_hits {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_central_bin_hits_total {}",
                value
            );
        }
        if let Some(value) = self.allocator.spills_to_central {
            let _ = writeln!(
                &mut out,
                "frankenlibc_allocator_spills_to_central_total {}",
                value
            );
        }

        out.push_str(
            "# HELP frankenlibc_runtime_decisions_total Total runtime decision rows seen.\n",
        );
        out.push_str("# TYPE frankenlibc_runtime_decisions_total counter\n");
        let _ = writeln!(
            &mut out,
            "frankenlibc_runtime_decisions_total {}",
            self.runtime_math.decision_total
        );
        for (decision, count) in &self.runtime_math.by_decision {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_runtime_decisions_by_decision_total",
                &[("decision", decision.as_str())],
                &count.to_string(),
            );
        }
        for (action, count) in &self.runtime_math.by_action {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_runtime_decisions_by_action_total",
                &[("action", action.as_str())],
                &count.to_string(),
            );
        }
        for (policy, count) in &self.runtime_math.overload_policies {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_runtime_overload_policy_total",
                &[("policy", policy.as_str())],
                &count.to_string(),
            );
        }
        write_optional_summary_gauge(
            &mut out,
            "frankenlibc_runtime_risk_upper_bound_ppm",
            &self.runtime_math.risk_upper_bound_ppm,
        );
        if let Some(value) = self.runtime_math.snapshot_decisions {
            let _ = writeln!(
                &mut out,
                "frankenlibc_runtime_snapshot_decisions_total {}",
                value
            );
        }
        if let Some(value) = self.runtime_math.snapshot_consistency_faults {
            let _ = writeln!(
                &mut out,
                "frankenlibc_runtime_snapshot_consistency_faults {}",
                value
            );
        }
        if let Some(value) = self.runtime_math.snapshot_regret_milli {
            let _ = writeln!(
                &mut out,
                "frankenlibc_runtime_snapshot_regret_milli {}",
                value
            );
        }
        let _ = writeln!(
            &mut out,
            "frankenlibc_runtime_snapshot_field_out_of_range_total {}",
            self.runtime_math.snapshot_field_out_of_range_total
        );

        let _ = writeln!(
            &mut out,
            "frankenlibc_observability_alerts_total {}",
            self.alerts.len()
        );
        for alert in &self.alerts {
            write_prometheus_sample(
                &mut out,
                "frankenlibc_observability_alert_active",
                &[
                    ("name", alert.name.as_str()),
                    ("severity", alert.severity.as_str()),
                ],
                "1",
            );
        }

        out
    }

    #[must_use]
    pub fn to_alert_rules_yaml(&self) -> String {
        #[derive(Serialize)]
        struct RuleLabels<'a> {
            severity: &'a str,
        }

        #[derive(Serialize)]
        struct RuleAnnotations<'a> {
            summary: &'a str,
        }

        #[derive(Serialize)]
        struct Rule<'a> {
            alert: &'a str,
            expr: &'a str,
            #[serde(rename = "for")]
            for_window: &'a str,
            labels: RuleLabels<'a>,
            annotations: RuleAnnotations<'a>,
        }

        #[derive(Serialize)]
        struct RuleGroup<'a> {
            name: &'a str,
            rules: Vec<Rule<'a>>,
        }

        #[derive(Serialize)]
        struct RuleFile<'a> {
            groups: Vec<RuleGroup<'a>>,
        }

        let rules = self
            .alert_rules
            .iter()
            .map(|rule| Rule {
                alert: rule.alert.as_str(),
                expr: rule.expr.as_str(),
                for_window: rule.for_window.as_str(),
                labels: RuleLabels {
                    severity: rule.severity.as_str(),
                },
                annotations: RuleAnnotations {
                    summary: rule.summary.as_str(),
                },
            })
            .collect();
        serde_yaml::to_string(&RuleFile {
            groups: vec![RuleGroup {
                name: "frankenlibc-observability",
                rules,
            }],
        })
        .unwrap_or_else(|err| format!("error: {err}\n"))
    }

    #[must_use]
    pub fn to_statsd_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "frankenlibc.observability.input_rows_total:{}|c",
            self.summary.total_rows
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc.observability.invalid_rows_total:{}|c",
            self.summary.invalid_rows
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc.validation.validations_total:{}|g",
            self.validation.validations_total
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc.validation.events_total:{}|c",
            self.validation.events_observed
        );
        for (outcome, count) in &self.validation.by_outcome {
            let key = sanitize_metric_component(outcome);
            let _ = writeln!(
                &mut out,
                "frankenlibc.validation.outcome.{}:{}|c",
                key, count
            );
        }
        for (stage, count) in &self.validation.by_stage {
            let key = sanitize_metric_component(stage);
            let _ = writeln!(&mut out, "frankenlibc.validation.stage.{}:{}|c", key, count);
        }
        write_statsd_summary(
            &mut out,
            "frankenlibc.validation.latency_ns",
            &self.validation.latency_ns,
        );

        let _ = writeln!(
            &mut out,
            "frankenlibc.healing.total:{}|g",
            self.healing.heals_total
        );
        let _ = writeln!(
            &mut out,
            "frankenlibc.healing.escalated_total:{}|g",
            self.healing.escalated_total
        );
        for (action, count) in &self.healing.by_action {
            let key = sanitize_metric_component(action);
            let _ = writeln!(&mut out, "frankenlibc.healing.action.{}:{}|c", key, count);
        }
        for (family, count) in &self.healing.by_api_family {
            let key = sanitize_metric_component(family);
            let _ = writeln!(&mut out, "frankenlibc.healing.family.{}:{}|c", key, count);
        }

        if let Some(value) = self.cache.tls_cache_hits {
            let _ = writeln!(&mut out, "frankenlibc.cache.tls_hits:{}|g", value);
        }
        if let Some(value) = self.cache.tls_cache_misses {
            let _ = writeln!(&mut out, "frankenlibc.cache.tls_misses:{}|g", value);
        }
        if let Some(value) = self.cache.tls_cache_hit_rate {
            let _ = writeln!(&mut out, "frankenlibc.cache.tls_hit_rate:{}|g", value);
        }
        if let Some(value) = self.cache.bloom_hits {
            let _ = writeln!(&mut out, "frankenlibc.cache.bloom_hits:{}|g", value);
        }
        if let Some(value) = self.cache.bloom_misses {
            let _ = writeln!(&mut out, "frankenlibc.cache.bloom_misses:{}|g", value);
        }
        if let Some(value) = self.cache.bloom_hit_rate {
            let _ = writeln!(&mut out, "frankenlibc.cache.bloom_hit_rate:{}|g", value);
        }

        if let Some(value) = self.allocator.allocations_total {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.allocations_total:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.frees_total {
            let _ = writeln!(&mut out, "frankenlibc.allocator.frees_total:{}|g", value);
        }
        if let Some(value) = self.allocator.active_allocations {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.active_allocations:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.bytes_allocated {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.bytes_allocated:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.quarantine_depth {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.quarantine_depth:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.arena_utilization_ppm {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.arena_utilization_ppm:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_hits {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.thread_cache_hits:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_misses {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.thread_cache_misses:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.thread_cache_hit_rate {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.thread_cache_hit_rate:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.central_bin_hits {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.central_bin_hits:{}|g",
                value
            );
        }
        if let Some(value) = self.allocator.spills_to_central {
            let _ = writeln!(
                &mut out,
                "frankenlibc.allocator.spills_to_central:{}|g",
                value
            );
        }

        let _ = writeln!(
            &mut out,
            "frankenlibc.runtime.decisions_total:{}|c",
            self.runtime_math.decision_total
        );
        for (decision, count) in &self.runtime_math.by_decision {
            let key = sanitize_metric_component(decision);
            let _ = writeln!(&mut out, "frankenlibc.runtime.decision.{}:{}|c", key, count);
        }
        for (action, count) in &self.runtime_math.by_action {
            let key = sanitize_metric_component(action);
            let _ = writeln!(&mut out, "frankenlibc.runtime.action.{}:{}|c", key, count);
        }
        for (policy, count) in &self.runtime_math.overload_policies {
            let key = sanitize_metric_component(policy);
            let _ = writeln!(
                &mut out,
                "frankenlibc.runtime.overload_policy.{}:{}|c",
                key, count
            );
        }
        write_statsd_summary(
            &mut out,
            "frankenlibc.runtime.risk_upper_bound_ppm",
            &self.runtime_math.risk_upper_bound_ppm,
        );

        out
    }

    #[must_use]
    pub fn to_grafana_dashboard_json(&self) -> String {
        let dashboard = json!({
            "schemaVersion": 39,
            "title": "FrankenLibC Observability Dashboard",
            "uid": "frankenlibc-observability",
            "tags": ["frankenlibc", "observability", OBSERVABILITY_BEAD_ID],
            "timezone": "utc",
            "time": {"from": "now-6h", "to": "now"},
            "templating": {"list": []},
            "panels": [
                grafana_stat_panel(
                    1,
                    "Validations",
                    "frankenlibc_validations_total",
                    "count"
                ),
                grafana_stat_panel(
                    2,
                    "Heals",
                    "frankenlibc_heals_total",
                    "count"
                ),
                grafana_stat_panel(
                    3,
                    "TLS Cache Hit Rate",
                    "frankenlibc_tls_cache_hit_rate",
                    "percentunit"
                ),
                grafana_stat_panel(
                    7,
                    "Allocator Live Bytes",
                    "frankenlibc_allocator_bytes_allocated",
                    "bytes"
                ),
                grafana_stat_panel(
                    8,
                    "Allocator Quarantine Depth",
                    "frankenlibc_allocator_quarantine_depth",
                    "short"
                ),
                grafana_stat_panel(
                    9,
                    "Arena Utilization",
                    "frankenlibc_allocator_arena_utilization_ppm / 1000000",
                    "percentunit"
                ),
                grafana_timeseries_panel(
                    4,
                    "Validation Outcomes",
                    "sum by (outcome) (frankenlibc_validation_outcomes_total)"
                ),
                grafana_timeseries_panel(
                    5,
                    "Runtime Decisions",
                    "sum by (decision) (frankenlibc_runtime_decisions_by_decision_total)"
                ),
                grafana_timeseries_panel(
                    6,
                    "Runtime Risk Upper Bound",
                    "frankenlibc_runtime_risk_upper_bound_ppm{stat=\"p95\"}"
                ),
                grafana_timeseries_panel(
                    10,
                    "Active Allocations",
                    "frankenlibc_allocator_active_allocations"
                ),
                grafana_timeseries_panel(
                    11,
                    "Allocator Cache Efficiency",
                    "frankenlibc_allocator_thread_cache_hit_rate"
                )
            ],
            "annotations": {"list": []},
            "links": [],
            "fiscalYearStartMonth": 0,
            "description": format!(
                "Generated from {} input file(s); available sections: {}",
                self.input_files.len(),
                self.summary.available_sections.join(", ")
            ),
            "meta": {
                "bead": self.bead,
                "generated_at_utc": self.generated_at_utc,
                "alerts": self.alerts,
            }
        });
        serde_json::to_string_pretty(&dashboard)
            .unwrap_or_else(|err| format!("{{\"error\":\"{err}\"}}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardSummary {
    pub total_rows: u64,
    pub parsed_rows: u64,
    pub invalid_rows: u64,
    pub controllers_seen: Vec<String>,
    pub modes_seen: Vec<String>,
    pub api_families_seen: Vec<String>,
    pub available_sections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationDashboard {
    pub validations_total: u64,
    pub events_observed: u64,
    pub by_outcome: BTreeMap<String, u64>,
    pub by_stage: BTreeMap<String, u64>,
    pub latency_ns: ScalarSummary,
    pub latency_histogram: Vec<HistogramBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealingDashboard {
    pub heals_total: u64,
    pub escalated_total: u64,
    pub by_action: BTreeMap<String, u64>,
    pub by_api_family: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CacheDashboard {
    pub tls_cache_hits: Option<u64>,
    pub tls_cache_misses: Option<u64>,
    pub tls_cache_hit_rate: Option<f64>,
    pub bloom_hits: Option<u64>,
    pub bloom_misses: Option<u64>,
    pub bloom_hit_rate: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AllocatorDashboard {
    pub available: bool,
    pub allocations_total: Option<u64>,
    pub frees_total: Option<u64>,
    pub active_allocations: Option<u64>,
    pub bytes_allocated: Option<u64>,
    pub quarantine_depth: Option<u64>,
    pub arena_utilization_ppm: Option<u64>,
    pub thread_cache_hits: Option<u64>,
    pub thread_cache_misses: Option<u64>,
    pub thread_cache_hit_rate: Option<f64>,
    pub central_bin_hits: Option<u64>,
    pub spills_to_central: Option<u64>,
    pub source_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeMathDashboard {
    pub decision_total: u64,
    pub by_decision: BTreeMap<String, u64>,
    pub by_action: BTreeMap<String, u64>,
    pub overload_policies: BTreeMap<String, u64>,
    pub risk_upper_bound_ppm: ScalarSummary,
    pub snapshot_decisions: Option<u64>,
    pub snapshot_consistency_faults: Option<u64>,
    pub snapshot_regret_milli: Option<u64>,
    pub snapshot_cap_enforcements: Option<u64>,
    pub snapshot_exhausted_families: Option<u64>,
    pub snapshot_field_out_of_range_total: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct ScalarSummary {
    pub count: u64,
    pub min: Option<u64>,
    pub p50: Option<u64>,
    pub p95: Option<u64>,
    pub p99: Option<u64>,
    pub max: Option<u64>,
    pub mean: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistogramBucket {
    pub le: Option<u64>,
    pub cumulative_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardAlert {
    pub name: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardAlertRule {
    pub alert: String,
    pub expr: String,
    #[serde(rename = "for")]
    pub for_window: String,
    pub severity: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct SnapshotMetrics {
    validations: u64,
    heals: u64,
    tls_cache_hits: u64,
    tls_cache_misses: u64,
    bloom_hits: u64,
    bloom_misses: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct AllocatorSnapshotMetrics {
    allocations_total: u64,
    frees_total: u64,
    active_allocations: u64,
    bytes_allocated: u64,
    thread_cache_hits: u64,
    thread_cache_misses: u64,
    central_bin_hits: u64,
    spills_to_central: u64,
}

#[derive(Debug, Default)]
struct AggregationState {
    total_rows: u64,
    parsed_rows: u64,
    invalid_rows: u64,
    controllers_seen: BTreeSet<String>,
    modes_seen: BTreeSet<String>,
    api_families_seen: BTreeSet<String>,
    artifact_refs: BTreeSet<String>,
    validation_events: u64,
    validation_by_outcome: BTreeMap<String, u64>,
    validation_by_stage: BTreeMap<String, u64>,
    validation_latencies_ns: Vec<u64>,
    healing_total: u64,
    healing_escalated_total: u64,
    healing_by_action: BTreeMap<String, u64>,
    healing_by_api_family: BTreeMap<String, u64>,
    latest_snapshot_metrics: Option<SnapshotMetrics>,
    latest_allocator_snapshot: Option<AllocatorSnapshotMetrics>,
    runtime_decision_total: u64,
    runtime_by_decision: BTreeMap<String, u64>,
    runtime_by_action: BTreeMap<String, u64>,
    runtime_overload_policies: BTreeMap<String, u64>,
    runtime_risk_upper_bound_ppm: Vec<u64>,
    runtime_snapshot_decisions: Option<u64>,
    runtime_snapshot_consistency_faults: Option<u64>,
    runtime_snapshot_regret_milli: Option<u64>,
    runtime_snapshot_cap_enforcements: Option<u64>,
    runtime_snapshot_exhausted_families: Option<u64>,
    runtime_snapshot_quarantine_depth: Option<u64>,
    runtime_snapshot_arena_utilization_ppm: Option<u64>,
    runtime_snapshot_field_out_of_range_total: u64,
}

pub fn build_from_paths(paths: &[PathBuf]) -> Result<ObservabilityDashboardReport, String> {
    if paths.is_empty() {
        return Err("observability dashboard requires at least one --input path".to_string());
    }

    let mut state = AggregationState::default();
    for path in paths {
        let content = std::fs::read_to_string(path)
            .map_err(|err| format!("failed reading '{}': {err}", path.display()))?;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            state.total_rows += 1;

            let value: Value = match serde_json::from_str(line) {
                Ok(value) => value,
                Err(_) => {
                    state.invalid_rows += 1;
                    continue;
                }
            };
            let Some(obj) = value.as_object() else {
                state.invalid_rows += 1;
                continue;
            };
            state.parsed_rows += 1;
            state.ingest_object(obj);
        }
    }

    Ok(state.finalize(paths))
}

pub fn write_bundle(
    inputs: &[PathBuf],
    output: &Path,
    prometheus_output: &Path,
    statsd_output: &Path,
    grafana_output: &Path,
    alerts_output: &Path,
) -> Result<ObservabilityDashboardReport, String> {
    let report = build_from_paths(inputs)?;
    write_text_file(output, &report.to_json_pretty())?;
    write_text_file(prometheus_output, &report.to_prometheus_text())?;
    write_text_file(statsd_output, &report.to_statsd_text())?;
    write_text_file(grafana_output, &report.to_grafana_dashboard_json())?;
    write_text_file(alerts_output, &report.to_alert_rules_yaml())?;
    Ok(report)
}

pub fn capture_bundle(
    out_dir: &Path,
    bead_id: &str,
    run_id: &str,
    mode: &str,
    seed_sample: bool,
) -> Result<ObservabilityCaptureBundle, String> {
    let safety_level = parse_capture_mode(mode)?;
    let mode_label = capture_mode_label(safety_level);
    let inputs_dir = out_dir.join("inputs");
    std::fs::create_dir_all(&inputs_dir)
        .map_err(|err| format!("failed creating '{}': {err}", inputs_dir.display()))?;

    let membrane_input = inputs_dir.join("membrane_metrics.jsonl");
    let allocator_input = inputs_dir.join("allocator_metrics.jsonl");
    let runtime_input = inputs_dir.join("runtime_math.jsonl");

    write_text_file(
        &membrane_input,
        &build_membrane_export(bead_id, run_id, mode_label, seed_sample),
    )?;
    write_text_file(
        &allocator_input,
        &build_allocator_export(bead_id, run_id, mode_label, seed_sample),
    )?;
    write_text_file(
        &runtime_input,
        &build_runtime_export(bead_id, run_id, safety_level, seed_sample),
    )?;

    let output = out_dir.join("observability_dashboard.current.v1.json");
    let prometheus_output = out_dir.join("observability_dashboard.prom");
    let statsd_output = out_dir.join("observability_dashboard.statsd");
    let grafana_output = out_dir.join("observability_dashboard.grafana.json");
    let alerts_output = out_dir.join("observability_dashboard.alerts.yaml");
    let input_paths = vec![membrane_input, allocator_input, runtime_input];
    let report = write_bundle(
        &input_paths,
        &output,
        &prometheus_output,
        &statsd_output,
        &grafana_output,
        &alerts_output,
    )?;

    Ok(ObservabilityCaptureBundle {
        input_paths,
        output,
        prometheus_output,
        statsd_output,
        grafana_output,
        alerts_output,
        report,
    })
}

fn parse_capture_mode(mode: &str) -> Result<SafetyLevel, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "strict" => Ok(SafetyLevel::Strict),
        "hardened" => Ok(SafetyLevel::Hardened),
        "off" => Ok(SafetyLevel::Off),
        other => Err(format!(
            "unsupported observability capture mode '{other}' (expected strict, hardened, or off)"
        )),
    }
}

fn capture_mode_label(mode: SafetyLevel) -> &'static str {
    match mode {
        SafetyLevel::Strict => "strict",
        SafetyLevel::Hardened => "hardened",
        SafetyLevel::Off => "off",
    }
}

fn build_membrane_export(bead_id: &str, run_id: &str, mode: &str, seed_sample: bool) -> String {
    if seed_sample {
        let metrics = MembraneMetrics::new();
        for _ in 0..7 {
            MembraneMetrics::inc(&metrics.validations);
        }
        for _ in 0..5 {
            MembraneMetrics::inc(&metrics.tls_cache_hits);
            MembraneMetrics::inc(&metrics.bloom_hits);
        }
        for _ in 0..2 {
            MembraneMetrics::inc(&metrics.tls_cache_misses);
            MembraneMetrics::inc(&metrics.arena_lookups);
            MembraneMetrics::inc(&metrics.fingerprint_passes);
            MembraneMetrics::inc(&metrics.canary_passes);
        }
        MembraneMetrics::inc(&metrics.bloom_misses);
        MembraneMetrics::inc(&metrics.heals);
        MembraneMetrics::inc(&metrics.size_clamps);
        metrics.export_snapshot_jsonl(
            bead_id,
            run_id,
            mode,
            "pointer_validation",
            "membrane::ptr_validator::validate",
        )
    } else {
        global_metrics().export_snapshot_jsonl(
            bead_id,
            run_id,
            mode,
            "pointer_validation",
            "membrane::ptr_validator::validate",
        )
    }
}

fn build_allocator_export(bead_id: &str, run_id: &str, mode: &str, seed_sample: bool) -> String {
    if seed_sample {
        malloc_stats_reset_for_harness();
        for size in CAPTURE_ALLOCATOR_ALLOCS {
            malloc_stats_record_alloc_for_harness(size);
        }
        for size in CAPTURE_ALLOCATOR_FREES {
            malloc_stats_record_free_for_harness(size);
        }
    }
    export_alloc_stats_snapshot_jsonl(bead_id, run_id, mode)
}

fn build_runtime_export(
    bead_id: &str,
    run_id: &str,
    mode: SafetyLevel,
    seed_sample: bool,
) -> String {
    let kernel = RuntimeMathKernel::new_for_mode(mode);
    if seed_sample {
        let contexts = capture_runtime_contexts();
        for idx in 0..CAPTURE_RUNTIME_DECISIONS {
            let _ = kernel.decide(mode, contexts[idx % contexts.len()]);
        }
    }
    kernel.export_runtime_math_log_jsonl(mode, bead_id, run_id)
}

fn capture_runtime_contexts() -> [RuntimeContext; 3] {
    [
        RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x1000,
            requested_bytes: 256,
            is_write: true,
            contention_hint: 3,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::StringMemory,
            addr_hint: 0x2000,
            requested_bytes: 96,
            is_write: false,
            contention_hint: 1,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::PointerValidation,
            addr_hint: 0x3000,
            requested_bytes: 0,
            is_write: false,
            contention_hint: 0,
            bloom_negative: true,
        },
    ]
}

impl AggregationState {
    fn ingest_object(&mut self, obj: &serde_json::Map<String, Value>) {
        if let Some(controller) = obj.get("controller_id").and_then(Value::as_str) {
            self.controllers_seen.insert(controller.to_string());
        }
        if let Some(mode) = extract_mode(obj) {
            self.modes_seen.insert(mode.to_string());
        }
        if let Some(api_family) = obj.get("api_family").and_then(Value::as_str) {
            self.api_families_seen.insert(api_family.to_string());
        }
        if let Some(artifact_refs) = obj.get("artifact_refs").and_then(Value::as_array) {
            for artifact_ref in artifact_refs.iter().filter_map(Value::as_str) {
                self.artifact_refs.insert(artifact_ref.to_string());
            }
        }

        if is_membrane_snapshot(obj) {
            self.ingest_membrane_snapshot(obj);
        }
        if is_allocator_snapshot(obj) {
            self.ingest_allocator_snapshot(obj);
        }
        if is_validation_row(obj) {
            self.ingest_validation(obj);
        }
        if is_healing_row(obj) {
            self.ingest_healing(obj);
        }
        if obj.get("event").and_then(Value::as_str) == Some("runtime_decision") {
            self.ingest_runtime_decision(obj);
        }
        if obj.get("event").and_then(Value::as_str) == Some("runtime_snapshot") {
            self.ingest_runtime_snapshot(obj);
        }
        if obj.get("event").and_then(Value::as_str) == Some("runtime_snapshot_field_out_of_range") {
            self.runtime_snapshot_field_out_of_range_total += 1;
        }
    }

    fn ingest_membrane_snapshot(&mut self, obj: &serde_json::Map<String, Value>) {
        let Some(metrics) = obj.get("metrics").and_then(Value::as_object) else {
            return;
        };
        self.latest_snapshot_metrics = Some(SnapshotMetrics {
            validations: metrics
                .get("validations")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            heals: metrics.get("heals").and_then(Value::as_u64).unwrap_or(0),
            tls_cache_hits: metrics
                .get("tls_cache_hits")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            tls_cache_misses: metrics
                .get("tls_cache_misses")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            bloom_hits: metrics
                .get("bloom_hits")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            bloom_misses: metrics
                .get("bloom_misses")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        });
    }

    fn ingest_allocator_snapshot(&mut self, obj: &serde_json::Map<String, Value>) {
        self.latest_allocator_snapshot = Some(AllocatorSnapshotMetrics {
            allocations_total: obj
                .get("allocations_total")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            frees_total: obj.get("frees_total").and_then(Value::as_u64).unwrap_or(0),
            active_allocations: obj
                .get("active_allocations")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            bytes_allocated: obj
                .get("bytes_allocated")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            thread_cache_hits: obj
                .get("thread_cache_hits")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            thread_cache_misses: obj
                .get("thread_cache_misses")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            central_bin_hits: obj
                .get("central_bin_hits")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            spills_to_central: obj
                .get("spills_to_central")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        });
    }

    fn ingest_validation(&mut self, obj: &serde_json::Map<String, Value>) {
        self.validation_events += 1;
        if let Some(outcome) = obj.get("outcome").and_then(Value::as_str) {
            increment_counter(&mut self.validation_by_outcome, outcome);
        }
        if let Some(stage) = obj.get("stage").and_then(Value::as_str) {
            increment_counter(&mut self.validation_by_stage, stage);
        }
        if let Some(latency_ns) = obj.get("latency_ns").and_then(Value::as_u64) {
            self.validation_latencies_ns.push(latency_ns);
        }
    }

    fn ingest_healing(&mut self, obj: &serde_json::Map<String, Value>) {
        self.healing_total += 1;
        if obj
            .get("escalated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            self.healing_escalated_total += 1;
        }
        if let Some(action) = obj.get("healing_action").and_then(Value::as_str) {
            increment_counter(&mut self.healing_by_action, action);
        }
        if let Some(api_family) = obj.get("api_family").and_then(Value::as_str) {
            increment_counter(&mut self.healing_by_api_family, api_family);
        }
    }

    fn ingest_runtime_decision(&mut self, obj: &serde_json::Map<String, Value>) {
        self.runtime_decision_total += 1;
        if let Some(decision) = obj.get("decision").and_then(Value::as_str) {
            increment_counter(&mut self.runtime_by_decision, decision);
        }
        if let Some(action) = obj.get("decision_action").and_then(Value::as_str) {
            increment_counter(&mut self.runtime_by_action, action);
        }
        if let Some(policy) = obj.get("overload_policy").and_then(Value::as_str) {
            increment_counter(&mut self.runtime_overload_policies, policy);
        }
        if let Some(risk) = obj.get("risk_upper_bound_ppm").and_then(Value::as_u64) {
            self.runtime_risk_upper_bound_ppm.push(risk);
        }
    }

    fn ingest_runtime_snapshot(&mut self, obj: &serde_json::Map<String, Value>) {
        self.runtime_snapshot_decisions = obj.get("decisions").and_then(Value::as_u64);
        self.runtime_snapshot_consistency_faults =
            obj.get("consistency_faults").and_then(Value::as_u64);
        self.runtime_snapshot_regret_milli = obj
            .get("pareto_cumulative_regret_milli")
            .and_then(Value::as_u64);
        self.runtime_snapshot_cap_enforcements =
            obj.get("pareto_cap_enforcements").and_then(Value::as_u64);
        self.runtime_snapshot_exhausted_families =
            obj.get("pareto_exhausted_families").and_then(Value::as_u64);
        self.runtime_snapshot_quarantine_depth =
            obj.get("quarantine_depth").and_then(Value::as_u64);
        self.runtime_snapshot_arena_utilization_ppm =
            obj.get("arena_utilization_ppm").and_then(Value::as_u64);
    }

    fn finalize(self, paths: &[PathBuf]) -> ObservabilityDashboardReport {
        let validation_summary = summarize_u64s(&self.validation_latencies_ns);
        let validation_histogram = build_cumulative_histogram(
            &self.validation_latencies_ns,
            &LATENCY_HISTOGRAM_BUCKETS_NS,
        );
        let runtime_risk_summary = summarize_u64s(&self.runtime_risk_upper_bound_ppm);
        let snapshot_metrics = self.latest_snapshot_metrics.unwrap_or_default();
        let allocator_snapshot = self.latest_allocator_snapshot.unwrap_or_default();

        let validation_total = if snapshot_metrics.validations > 0 {
            snapshot_metrics.validations
        } else {
            self.validation_events
        };
        let healing_total = if snapshot_metrics.heals > 0 {
            snapshot_metrics.heals.max(self.healing_total)
        } else {
            self.healing_total
        };

        let cache = if snapshot_metrics.tls_cache_hits > 0
            || snapshot_metrics.tls_cache_misses > 0
            || snapshot_metrics.bloom_hits > 0
            || snapshot_metrics.bloom_misses > 0
        {
            let tls_total = snapshot_metrics.tls_cache_hits + snapshot_metrics.tls_cache_misses;
            let bloom_total = snapshot_metrics.bloom_hits + snapshot_metrics.bloom_misses;
            CacheDashboard {
                tls_cache_hits: Some(snapshot_metrics.tls_cache_hits),
                tls_cache_misses: Some(snapshot_metrics.tls_cache_misses),
                tls_cache_hit_rate: (tls_total > 0)
                    .then_some(snapshot_metrics.tls_cache_hits as f64 / tls_total as f64),
                bloom_hits: Some(snapshot_metrics.bloom_hits),
                bloom_misses: Some(snapshot_metrics.bloom_misses),
                bloom_hit_rate: (bloom_total > 0)
                    .then_some(snapshot_metrics.bloom_hits as f64 / bloom_total as f64),
            }
        } else {
            CacheDashboard {
                tls_cache_hits: None,
                tls_cache_misses: None,
                tls_cache_hit_rate: None,
                bloom_hits: None,
                bloom_misses: None,
                bloom_hit_rate: None,
            }
        };

        let validation = ValidationDashboard {
            validations_total: validation_total,
            events_observed: self.validation_events,
            by_outcome: self.validation_by_outcome,
            by_stage: self.validation_by_stage,
            latency_ns: validation_summary,
            latency_histogram: validation_histogram,
        };
        let healing = HealingDashboard {
            heals_total: healing_total,
            escalated_total: self.healing_escalated_total,
            by_action: self.healing_by_action,
            by_api_family: self.healing_by_api_family,
        };
        let runtime_math = RuntimeMathDashboard {
            decision_total: self.runtime_decision_total,
            by_decision: self.runtime_by_decision,
            by_action: self.runtime_by_action,
            overload_policies: self.runtime_overload_policies,
            risk_upper_bound_ppm: runtime_risk_summary,
            snapshot_decisions: self.runtime_snapshot_decisions,
            snapshot_consistency_faults: self.runtime_snapshot_consistency_faults,
            snapshot_regret_milli: self.runtime_snapshot_regret_milli,
            snapshot_cap_enforcements: self.runtime_snapshot_cap_enforcements,
            snapshot_exhausted_families: self.runtime_snapshot_exhausted_families,
            snapshot_field_out_of_range_total: self.runtime_snapshot_field_out_of_range_total,
        };

        let allocator_thread_cache_total =
            allocator_snapshot.thread_cache_hits + allocator_snapshot.thread_cache_misses;
        let allocator = if allocator_snapshot.allocations_total > 0
            || allocator_snapshot.frees_total > 0
            || allocator_snapshot.active_allocations > 0
            || allocator_snapshot.bytes_allocated > 0
            || self.runtime_snapshot_quarantine_depth.is_some()
            || self.runtime_snapshot_arena_utilization_ppm.is_some()
        {
            AllocatorDashboard {
                available: true,
                allocations_total: (allocator_snapshot.allocations_total > 0)
                    .then_some(allocator_snapshot.allocations_total),
                frees_total: (allocator_snapshot.frees_total > 0)
                    .then_some(allocator_snapshot.frees_total),
                active_allocations: (allocator_snapshot.active_allocations > 0)
                    .then_some(allocator_snapshot.active_allocations),
                bytes_allocated: (allocator_snapshot.bytes_allocated > 0)
                    .then_some(allocator_snapshot.bytes_allocated),
                quarantine_depth: self.runtime_snapshot_quarantine_depth,
                arena_utilization_ppm: self.runtime_snapshot_arena_utilization_ppm.or_else(|| {
                    self.runtime_snapshot_quarantine_depth
                        .map(quarantine_depth_to_utilization_ppm)
                }),
                thread_cache_hits: (allocator_snapshot.thread_cache_hits > 0)
                    .then_some(allocator_snapshot.thread_cache_hits),
                thread_cache_misses: (allocator_snapshot.thread_cache_misses > 0)
                    .then_some(allocator_snapshot.thread_cache_misses),
                thread_cache_hit_rate: (allocator_thread_cache_total > 0).then_some(
                    allocator_snapshot.thread_cache_hits as f64
                        / allocator_thread_cache_total as f64,
                ),
                central_bin_hits: (allocator_snapshot.central_bin_hits > 0)
                    .then_some(allocator_snapshot.central_bin_hits),
                spills_to_central: (allocator_snapshot.spills_to_central > 0)
                    .then_some(allocator_snapshot.spills_to_central),
                source_note: "Allocator KPIs are sourced from allocator_metrics_snapshot rows and runtime_snapshot pressure fields.".to_string(),
            }
        } else {
            AllocatorDashboard {
                available: false,
                allocations_total: None,
                frees_total: None,
                active_allocations: None,
                bytes_allocated: None,
                quarantine_depth: None,
                arena_utilization_ppm: None,
                thread_cache_hits: None,
                thread_cache_misses: None,
                thread_cache_hit_rate: None,
                central_bin_hits: None,
                spills_to_central: None,
                source_note: "Allocator counters are not emitted by the currently ingested JSONL streams; only runtime/healing/cache data is currently exported.".to_string(),
            }
        };

        let mut available_sections = Vec::new();
        if validation.validations_total > 0 || validation.events_observed > 0 {
            available_sections.push("validation".to_string());
        }
        if healing.heals_total > 0 {
            available_sections.push("healing".to_string());
        }
        if cache.tls_cache_hits.is_some() || cache.bloom_hits.is_some() {
            available_sections.push("cache".to_string());
        }
        if allocator.available {
            available_sections.push("allocator".to_string());
        }
        if runtime_math.decision_total > 0
            || runtime_math.snapshot_decisions.is_some()
            || runtime_math.snapshot_field_out_of_range_total > 0
        {
            available_sections.push("runtime_math".to_string());
        }

        let mut alerts = Vec::new();
        if self.invalid_rows > 0 {
            alerts.push(DashboardAlert {
                name: "invalid_rows_present".to_string(),
                severity: "warn".to_string(),
                message: format!(
                    "{} input row(s) failed JSON parsing or were not objects",
                    self.invalid_rows
                ),
            });
        }
        if healing.escalated_total > 0 {
            alerts.push(DashboardAlert {
                name: "escalated_healing_actions".to_string(),
                severity: "warn".to_string(),
                message: format!(
                    "{} escalated healing action(s) observed",
                    healing.escalated_total
                ),
            });
        }
        if runtime_math.snapshot_field_out_of_range_total > 0 {
            alerts.push(DashboardAlert {
                name: "runtime_snapshot_contract_drift".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "{} runtime snapshot field(s) were out of contract range",
                    runtime_math.snapshot_field_out_of_range_total
                ),
            });
        }
        if validation.latency_ns.p95.is_some_and(|p95| p95 > 5_000) {
            alerts.push(DashboardAlert {
                name: "validation_latency_p95_budget".to_string(),
                severity: "warn".to_string(),
                message: format!(
                    "validation latency p95={}ns exceeds 5000ns dashboard warning budget",
                    validation.latency_ns.p95.unwrap_or_default()
                ),
            });
        }
        if allocator
            .arena_utilization_ppm
            .is_some_and(|utilization| utilization >= 850_000)
        {
            alerts.push(DashboardAlert {
                name: "allocator_arena_pressure".to_string(),
                severity: "warn".to_string(),
                message: format!(
                    "allocator arena utilization {}ppm exceeds 850000ppm warning budget",
                    allocator.arena_utilization_ppm.unwrap_or_default()
                ),
            });
        }
        if allocator
            .thread_cache_hit_rate
            .is_some_and(|hit_rate| hit_rate < 0.60)
        {
            alerts.push(DashboardAlert {
                name: "allocator_thread_cache_efficiency".to_string(),
                severity: "warn".to_string(),
                message: format!(
                    "allocator thread-cache hit rate {:.3} is below 0.600 warning floor",
                    allocator.thread_cache_hit_rate.unwrap_or_default()
                ),
            });
        }

        ObservabilityDashboardReport {
            schema_version: "v1".to_string(),
            bead: OBSERVABILITY_BEAD_ID.to_string(),
            generated_at_utc: crate::structured_log::now_utc(),
            input_files: paths
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            summary: DashboardSummary {
                total_rows: self.total_rows,
                parsed_rows: self.parsed_rows,
                invalid_rows: self.invalid_rows,
                controllers_seen: self.controllers_seen.into_iter().collect(),
                modes_seen: self.modes_seen.into_iter().collect(),
                api_families_seen: self.api_families_seen.into_iter().collect(),
                available_sections,
            },
            validation,
            healing,
            cache,
            allocator,
            runtime_math,
            artifact_refs: self.artifact_refs.into_iter().collect(),
            alerts,
            alert_rules: default_alert_rules(),
        }
    }
}

fn is_membrane_snapshot(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("event").and_then(Value::as_str) == Some("membrane_metrics_snapshot")
        && obj.get("metrics").is_some()
}

fn is_allocator_snapshot(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("event").and_then(Value::as_str) == Some("allocator_metrics_snapshot")
        && obj.get("api_family").and_then(Value::as_str) == Some("allocator")
}

fn is_validation_row(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("api_family").and_then(Value::as_str) == Some("pointer_validation")
        || obj
            .get("event")
            .and_then(Value::as_str)
            .is_some_and(|event| event.starts_with("validation_"))
}

fn is_healing_row(obj: &serde_json::Map<String, Value>) -> bool {
    let is_membrane_heal = obj.get("api_family").and_then(Value::as_str) == Some("membrane-heal")
        || obj
            .get("trace_id")
            .and_then(Value::as_str)
            .is_some_and(|trace_id| trace_id.starts_with("membrane::heal"));
    is_membrane_heal
        && obj.get("outcome").and_then(Value::as_str) == Some("repair")
        && obj.get("healing_action").and_then(Value::as_str).is_some()
}

fn extract_mode(obj: &serde_json::Map<String, Value>) -> Option<&str> {
    obj.get("mode")
        .and_then(Value::as_str)
        .or_else(|| obj.get("runtime_mode").and_then(Value::as_str))
}

fn increment_counter(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(key.to_string()).or_default() += 1;
}

fn summarize_u64s(values: &[u64]) -> ScalarSummary {
    if values.is_empty() {
        return ScalarSummary::default();
    }

    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    let sum = sorted
        .iter()
        .fold(0u128, |acc, value| acc + u128::from(*value));

    ScalarSummary {
        count,
        min: sorted.first().copied(),
        p50: percentile(&sorted, 50, 100),
        p95: percentile(&sorted, 95, 100),
        p99: percentile(&sorted, 99, 100),
        max: sorted.last().copied(),
        mean: Some(sum as f64 / count as f64),
    }
}

fn percentile(sorted: &[u64], numer: u64, denom: u64) -> Option<u64> {
    if sorted.is_empty() || denom == 0 {
        return None;
    }
    let last_index = u128::try_from(sorted.len().saturating_sub(1)).ok()?;
    let idx = (last_index * u128::from(numer)).div_ceil(u128::from(denom));
    sorted.get(usize::try_from(idx).ok()?).copied()
}

fn build_cumulative_histogram(values: &[u64], buckets: &[u64]) -> Vec<HistogramBucket> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();

    let mut histogram = Vec::with_capacity(buckets.len() + 1);
    for bucket in buckets {
        let count = sorted.partition_point(|value| *value <= *bucket);
        histogram.push(HistogramBucket {
            le: Some(*bucket),
            cumulative_count: u64::try_from(count).unwrap_or(u64::MAX),
        });
    }
    histogram.push(HistogramBucket {
        le: None,
        cumulative_count: u64::try_from(sorted.len()).unwrap_or(u64::MAX),
    });
    histogram
}

fn quarantine_depth_to_utilization_ppm(depth: u64) -> u64 {
    if depth <= 64 {
        0
    } else if depth >= 65_536 {
        1_000_000
    } else {
        ((depth - 64) * 1_000_000) / (65_536 - 64)
    }
}

fn default_alert_rules() -> Vec<DashboardAlertRule> {
    vec![
        DashboardAlertRule {
            alert: "FrankenLibCInvalidObservabilityRows".to_string(),
            expr: "increase(frankenlibc_observability_invalid_rows_total[5m]) > 0".to_string(),
            for_window: "2m".to_string(),
            severity: "warning".to_string(),
            summary: "Observability ingestion is receiving malformed JSONL rows.".to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCValidationLatencyBudget".to_string(),
            expr: "frankenlibc_validation_latency_ns{stat=\"p95\"} > 5000".to_string(),
            for_window: "10m".to_string(),
            severity: "warning".to_string(),
            summary: "Membrane validation latency p95 is above the operator budget.".to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCEscalatedHealing".to_string(),
            expr: "frankenlibc_healing_escalated_total > 0".to_string(),
            for_window: "1m".to_string(),
            severity: "warning".to_string(),
            summary: "Escalated healing actions were observed in the membrane.".to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCRuntimeSnapshotContractDrift".to_string(),
            expr: "frankenlibc_runtime_snapshot_field_out_of_range_total > 0".to_string(),
            for_window: "1m".to_string(),
            severity: "critical".to_string(),
            summary: "Runtime snapshot fields drifted outside their proof-carrying contract."
                .to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCAllocatorArenaPressure".to_string(),
            expr: "frankenlibc_allocator_arena_utilization_ppm > 850000".to_string(),
            for_window: "10m".to_string(),
            severity: "warning".to_string(),
            summary: "Allocator arena utilization is approaching the fragmentation budget."
                .to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCAllocatorThreadCacheHitRateLow".to_string(),
            expr: "frankenlibc_allocator_thread_cache_hit_rate < 0.60".to_string(),
            for_window: "15m".to_string(),
            severity: "warning".to_string(),
            summary: "Allocator thread-cache hit rate is persistently low.".to_string(),
        },
        DashboardAlertRule {
            alert: "FrankenLibCRuntimeRiskUpperBoundHigh".to_string(),
            expr: "frankenlibc_runtime_risk_upper_bound_ppm{stat=\"p95\"} > 250000".to_string(),
            for_window: "10m".to_string(),
            severity: "warning".to_string(),
            summary: "Runtime risk upper-bound p95 has breached the hardened budget.".to_string(),
        },
    ]
}

fn write_text_file(path: &Path, body: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed creating '{}': {err}", parent.display()))?;
    }
    std::fs::write(path, body).map_err(|err| format!("failed writing '{}': {err}", path.display()))
}

fn write_prometheus_sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: &str) {
    if labels.is_empty() {
        let _ = writeln!(out, "{name} {value}");
        return;
    }

    out.push_str(name);
    out.push('{');
    for (idx, (key, label_value)) in labels.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{key}="{}""#,
            escape_prometheus_label_value(label_value)
        );
    }
    let _ = writeln!(out, "}} {value}");
}

fn write_optional_summary_gauge(out: &mut String, name: &str, summary: &ScalarSummary) {
    for (stat, value) in [
        ("min", summary.min.map(|value| value.to_string())),
        ("p50", summary.p50.map(|value| value.to_string())),
        ("p95", summary.p95.map(|value| value.to_string())),
        ("p99", summary.p99.map(|value| value.to_string())),
        ("max", summary.max.map(|value| value.to_string())),
        ("mean", summary.mean.map(|value| value.to_string())),
    ] {
        if let Some(value) = value {
            write_prometheus_sample(out, name, &[("stat", stat)], &value);
        }
    }
}

fn escape_prometheus_label_value(value: &str) -> String {
    value
        .chars()
        .flat_map(|ch| match ch {
            '\\' => ['\\', '\\'].into_iter().collect::<Vec<_>>(),
            '"' => ['\\', '"'].into_iter().collect::<Vec<_>>(),
            '\n' => ['\\', 'n'].into_iter().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect()
}

fn write_statsd_summary(out: &mut String, prefix: &str, summary: &ScalarSummary) {
    let _ = writeln!(out, "{prefix}.count:{}|g", summary.count);
    if let Some(value) = summary.min {
        let _ = writeln!(out, "{prefix}.min:{}|g", value);
    }
    if let Some(value) = summary.p50 {
        let _ = writeln!(out, "{prefix}.p50:{}|g", value);
    }
    if let Some(value) = summary.p95 {
        let _ = writeln!(out, "{prefix}.p95:{}|g", value);
    }
    if let Some(value) = summary.p99 {
        let _ = writeln!(out, "{prefix}.p99:{}|g", value);
    }
    if let Some(value) = summary.max {
        let _ = writeln!(out, "{prefix}.max:{}|g", value);
    }
    if let Some(value) = summary.mean {
        let _ = writeln!(out, "{prefix}.mean:{}|g", value);
    }
}

fn sanitize_metric_component(component: &str) -> String {
    let sanitized: String = component
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    sanitized.trim_matches('_').to_string()
}

fn grafana_stat_panel(id: u64, title: &str, expr: &str, unit: &str) -> Value {
    let row = (id - 1) / 3;
    json!({
        "id": id,
        "type": "stat",
        "title": title,
        "datasource": {"type": "prometheus", "uid": "prometheus"},
        "gridPos": {"h": 8, "w": 8, "x": ((id - 1) % 3) * 8, "y": row * 8},
        "targets": [{"refId": "A", "expr": expr}],
        "fieldConfig": {"defaults": {"unit": unit}}
    })
}

fn grafana_timeseries_panel(id: u64, title: &str, expr: &str) -> Value {
    json!({
        "id": id,
        "type": "timeseries",
        "title": title,
        "datasource": {"type": "prometheus", "uid": "prometheus"},
        "gridPos": {"h": 9, "w": 12, "x": if id.is_multiple_of(2) { 12 } else { 0 }, "y": 8 + (((id - 4) / 2) * 9)},
        "targets": [{"refId": "A", "expr": expr}],
        "fieldConfig": {"defaults": {"unit": "short"}}
    })
}

// ============================================================================
// Interactive Parity, Latency, and Healing Inspector (bd-reality-202609-lx578q.64/.65)
// ============================================================================

const INTERACTIVE_INSPECTOR_SCHEMA_VERSION: &str = "interactive_inspector.v1";
const INTERACTIVE_INSPECTOR_BEAD_ID: &str = "bd-reality-202609-lx578q.64";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSourceKind {
    FixtureCheck,
    IndependentReference,
    ExpectedPolicyDivergence,
    ActualCExecution,
    LegacyBooleanNoProvenance,
    RpcCopiedText,
    MissingReference,
    Unknown,
}

impl EvidenceSourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FixtureCheck => "fixture_check",
            Self::IndependentReference => "independent_reference",
            Self::ExpectedPolicyDivergence => "expected_policy_divergence",
            Self::ActualCExecution => "actual_c_execution",
            Self::LegacyBooleanNoProvenance => "legacy_boolean_no_provenance",
            Self::RpcCopiedText => "rpc_copied_text",
            Self::MissingReference => "missing_reference",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub const fn supports_parity_verdict(self) -> bool {
        matches!(
            self,
            Self::FixtureCheck | Self::IndependentReference | Self::ActualCExecution
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum InspectorOutcome {
    Fail,
    Unknown,
    ExpectedPolicyDivergence,
    Skip,
    Pass,
}

impl InspectorOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::ExpectedPolicyDivergence => "expected_policy_divergence",
            Self::Skip => "skip",
            Self::Pass => "pass",
        }
    }

    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Fail => "FAIL",
            Self::Unknown => "UNK",
            Self::ExpectedPolicyDivergence => "POL_DIV",
            Self::Skip => "SKIP",
            Self::Pass => "PASS",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LatencyScope {
    PairedEligible,
    StressOnly,
    Missing,
}

impl LatencyScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PairedEligible => "paired_eligible",
            Self::StressOnly => "stress_only",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InspectorSort {
    FailuresFirst,
    PairedLatencyDesc,
    RepairCostDesc,
    CaseIdAsc,
}

impl InspectorSort {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailuresFirst => "failures",
            Self::PairedLatencyDesc => "paired_latency",
            Self::RepairCostDesc => "repair_cost",
            Self::CaseIdAsc => "case_id",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::FailuresFirst => Self::PairedLatencyDesc,
            Self::PairedLatencyDesc => Self::RepairCostDesc,
            Self::RepairCostDesc => Self::CaseIdAsc,
            Self::CaseIdAsc => Self::FailuresFirst,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct InspectorCaseKey {
    pub run_id: String,
    pub provider: String,
    pub mode: String,
    pub family: String,
    pub case_id: String,
}

impl InspectorCaseKey {
    #[must_use]
    pub fn compact_id(&self) -> String {
        format!(
            "{}::{}::{}::{}::{}",
            self.run_id, self.provider, self.mode, self.family, self.case_id
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectorRow {
    pub key: InspectorCaseKey,
    pub symbol: String,
    pub outcome: InspectorOutcome,
    pub raw_outcome: String,
    pub evidence_source: EvidenceSourceKind,
    pub eligible_for_parity: bool,
    pub latency_scope: LatencyScope,
    pub paired_latency_ns: ScalarSummary,
    pub stress_only_latency_ns: ScalarSummary,
    pub repair_count: u64,
    pub repair_cost_ns: u64,
    pub repair_actions: BTreeMap<String, u64>,
    pub decision_actions: BTreeMap<String, u64>,
    pub expected_output: Option<String>,
    pub actual_output: Option<String>,
    pub expected_errno: Option<i64>,
    pub actual_errno: Option<i64>,
    pub stale: bool,
    pub missing_reference: bool,
    pub duplicate_records_merged: u64,
    pub artifact_refs: Vec<String>,
    pub trace_ids: Vec<String>,
    pub source_refs: Vec<String>,
    pub diagnostic_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectorDataset {
    pub schema_version: String,
    pub bead: String,
    pub input_files: Vec<String>,
    pub total_raw_lines: u64,
    pub parsed_rows: u64,
    pub invalid_or_truncated_lines: u64,
    pub truncated_diagnostics: Vec<String>,
    pub rows: Vec<InspectorRow>,
    pub run_ids: Vec<String>,
    pub providers: Vec<String>,
    pub modes: Vec<String>,
    pub families: Vec<String>,
    pub mixed_runs: bool,
    pub mixed_providers: bool,
    pub stale_runs_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectorSummary {
    pub total_cases: u64,
    pub pass_count: u64,
    pub fail_count: u64,
    pub skip_count: u64,
    pub expected_policy_divergence_count: u64,
    pub unknown_count: u64,
    pub observed_parity_numerator: u64,
    pub eligible_parity_denominator: u64,
    pub parity_percentage: Option<f64>,
    pub parity_percentage_disabled: bool,
    pub parity_disable_reasons: Vec<String>,
    pub by_evidence_source: BTreeMap<String, u64>,
    pub paired_latency_eligible_cases: u64,
    pub stress_only_latency_cases: u64,
    pub missing_latency_cases: u64,
    pub paired_latency_summary: ScalarSummary,
    pub stress_only_latency_summary: ScalarSummary,
    pub latency_ranking_disabled: bool,
    pub latency_disable_reasons: Vec<String>,
    pub total_repairs: u64,
    pub total_repair_cost_ns: u64,
    pub repairs_by_action: BTreeMap<String, u64>,
    pub run_ids_in_view: Vec<String>,
    pub providers_in_view: Vec<String>,
    pub stale_cases_in_view: u64,
    pub truncated_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectorCommand {
    MoveDown,
    MoveUp,
    CycleMode,
    SelectMode(Option<String>),
    CycleFamily,
    SelectFamily(Option<String>),
    CycleSort,
    SetSort(InspectorSort),
    ToggleDiff,
    Resize { width: u16, height: u16 },
    ResetFilters,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectorProjection {
    pub schema_version: String,
    pub bead: String,
    pub width: u16,
    pub height: u16,
    pub mode_filter: Option<String>,
    pub family_filter: Option<String>,
    pub sort: InspectorSort,
    pub show_diff: bool,
    pub selected_index: usize,
    pub selected_case_id: Option<String>,
    pub selected_row: Option<InspectorRow>,
    pub selected_diff: String,
    pub commands_applied: Vec<String>,
    pub summary: InspectorSummary,
    pub visible_case_ids: Vec<String>,
    pub visible_rows: Vec<InspectorRow>,
    pub truncated_diagnostics: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct InspectorState {
    pub dataset: InspectorDataset,
    pub mode_filter: Option<String>,
    pub family_filter: Option<String>,
    pub sort: InspectorSort,
    pub selected_index: usize,
    pub show_diff: bool,
    pub width: u16,
    pub height: u16,
    pub quit_requested: bool,
    pub commands_applied: Vec<String>,
}

/// Redact raw 64-bit hex addresses and credential-like tokens before display or export.
#[must_use]
pub fn redact_inspector_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'0' && i + 2 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - start >= 8 {
                out.push_str("0x[REDACTED_PTR]");
                i = end;
                continue;
            }
        }
        let rest = &input[i..];
        let lower_prefix: String = rest
            .chars()
            .take(16)
            .map(|ch| ch.to_ascii_lowercase())
            .collect();
        let matched_secret = [
            ("authorization:", true),
            ("bearer ", false),
            ("password=", false),
            ("api_key=", false),
            ("apikey=", false),
            ("secret=", false),
            ("token=", false),
        ]
        .iter()
        .find_map(|&(prefix, has_scheme)| {
            lower_prefix
                .starts_with(prefix)
                .then_some((prefix.len(), has_scheme))
        });
        if let Some((prefix_len, has_scheme)) = matched_secret {
            out.push_str(&input[i..i + prefix_len]);
            i += prefix_len;
            while i < bytes.len() && bytes[i] == b' ' {
                out.push(' ');
                i += 1;
            }
            if has_scheme {
                // Preserve optional HTTP auth scheme ("Bearer ", "Basic ", "Token ")
                // so the credential token that follows it is redacted instead of leaked.
                let after = &input[i..];
                let lower_after: String = after
                    .chars()
                    .take(8)
                    .map(|ch| ch.to_ascii_lowercase())
                    .collect();
                for scheme in ["bearer ", "basic ", "token ", "digest "] {
                    if lower_after.starts_with(scheme) {
                        out.push_str(&input[i..i + scheme.len()]);
                        i += scheme.len();
                        while i < bytes.len() && bytes[i] == b' ' {
                            out.push(' ');
                            i += 1;
                        }
                        break;
                    }
                }
            }
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}')
            {
                i += 1;
            }
            out.push_str("[REDACTED]");
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[derive(Debug, Default)]
struct InspectorRowBuilder {
    symbol: String,
    outcome: Option<InspectorOutcome>,
    raw_outcome: String,
    evidence_source: Option<EvidenceSourceKind>,
    paired_latencies: Vec<u64>,
    stress_latencies: Vec<u64>,
    repair_count: u64,
    repair_cost_ns: u64,
    repair_actions: BTreeMap<String, u64>,
    decision_actions: BTreeMap<String, u64>,
    expected_output: Option<String>,
    actual_output: Option<String>,
    expected_errno: Option<i64>,
    actual_errno: Option<i64>,
    stale: bool,
    missing_reference: bool,
    duplicate_records_merged: u64,
    seen_record_fingerprints: BTreeSet<String>,
    artifact_refs: BTreeSet<String>,
    trace_ids: BTreeSet<String>,
    source_refs: BTreeSet<String>,
    diagnostic_notes: BTreeSet<String>,
}

fn value_as_nonempty_str(row: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = row.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn value_as_bool(row: &Value, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(b) = row.get(*key).and_then(Value::as_bool) {
            return Some(b);
        }
    }
    None
}

fn value_as_u64(row: &Value, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(n) = row.get(*key).and_then(Value::as_u64) {
            return Some(n);
        }
    }
    None
}

fn value_as_i64(row: &Value, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(n) = row.get(*key).and_then(Value::as_i64) {
            return Some(n);
        }
    }
    None
}

fn value_as_display_string(row: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(v) = row.get(*key)
            && !v.is_null()
        {
            return Some(match v {
                Value::String(s) => redact_inspector_text(s),
                other => redact_inspector_text(&other.to_string()),
            });
        }
    }
    None
}

fn classify_evidence_source(row: &Value, notes: &mut BTreeSet<String>) -> EvidenceSourceKind {
    let copied_rpc =
        value_as_bool(row, &["copied_rpc_text", "rpc_copied_text", "copied_text"]).unwrap_or(false);
    let raw_source = value_as_nonempty_str(
        row,
        &[
            "evidence_source",
            "provenance",
            "reference_kind",
            "reference_origin",
        ],
    )
    .map(|s| s.to_ascii_lowercase());
    let raw_provider = value_as_nonempty_str(row, &["provider", "reference_provider"])
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if copied_rpc
        || raw_source.as_deref().is_some_and(|s| {
            s.contains("rpc_copied") || s.contains("copied_rpc") || s.contains("copied_text")
        })
        || raw_provider.contains("rpc_copied")
        || raw_provider.contains("copied_rpc")
    {
        notes.insert("rpc_copied_text_unsupported".to_string());
        return EvidenceSourceKind::RpcCopiedText;
    }

    let missing_ref = value_as_bool(row, &["missing_reference", "reference_absent"])
        .unwrap_or(false)
        || value_as_bool(row, &["reference_present"]) == Some(false)
        || matches!(
            raw_source.as_deref(),
            Some("missing_reference" | "absent_reference" | "missing" | "none")
        );
    if missing_ref {
        notes.insert("absent_reference".to_string());
        return EvidenceSourceKind::MissingReference;
    }

    if let Some(src) = raw_source.as_deref() {
        return match src {
            "fixture_check" | "fixture" | "conformance_fixture" => EvidenceSourceKind::FixtureCheck,
            "independent_reference" | "host_glibc" | "glibc_differential" | "independent" => {
                EvidenceSourceKind::IndependentReference
            }
            "expected_policy_divergence" | "policy_divergence" | "hardened_policy_divergence" => {
                EvidenceSourceKind::ExpectedPolicyDivergence
            }
            "actual_c_execution" | "c_fixture" | "c_execution" | "direct_c" => {
                EvidenceSourceKind::ActualCExecution
            }
            "legacy_boolean" | "legacy_boolean_no_provenance" => {
                notes.insert("legacy_boolean_without_provenance".to_string());
                EvidenceSourceKind::LegacyBooleanNoProvenance
            }
            _ => EvidenceSourceKind::Unknown,
        };
    }

    if row.get("pass").and_then(Value::as_bool).is_some()
        && row.get("controller_id").is_none()
        && row.get("event").is_none()
    {
        notes.insert("legacy_boolean_without_provenance".to_string());
        return EvidenceSourceKind::LegacyBooleanNoProvenance;
    }

    EvidenceSourceKind::Unknown
}

fn classify_outcome(
    row: &Value,
    evidence_source: EvidenceSourceKind,
    expected_output: Option<&str>,
    actual_output: Option<&str>,
    expected_errno: Option<i64>,
    actual_errno: Option<i64>,
    notes: &mut BTreeSet<String>,
) -> (Option<InspectorOutcome>, String, bool) {
    let raw_outcome = value_as_nonempty_str(row, &["outcome", "status", "verdict"])
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| {
            row.get("pass").and_then(Value::as_bool).map(|b| {
                if b {
                    "pass".to_string()
                } else {
                    "fail".to_string()
                }
            })
        })
        .unwrap_or_default();

    // Pure telemetry / latency / healing supplemental rows without parity status should not
    // overwrite or fabricate parity outcomes when joined onto a parity case.
    let is_telemetry_only = raw_outcome.is_empty()
        || matches!(
            raw_outcome.as_str(),
            "snapshot" | "observe" | "allow" | "repair" | "deny" | "latency_sample"
        );
    if is_telemetry_only
        && matches!(
            evidence_source,
            EvidenceSourceKind::Unknown | EvidenceSourceKind::FixtureCheck
        )
        && expected_output.is_none()
        && actual_output.is_none()
        && expected_errno.is_none()
        && row.get("pass").is_none()
    {
        return (None, raw_outcome, false);
    }

    if matches!(
        evidence_source,
        EvidenceSourceKind::RpcCopiedText
            | EvidenceSourceKind::MissingReference
            | EvidenceSourceKind::LegacyBooleanNoProvenance
    ) {
        return (Some(InspectorOutcome::Unknown), raw_outcome, false);
    }

    if raw_outcome == "skip" || raw_outcome == "skipped" {
        return (Some(InspectorOutcome::Skip), raw_outcome, false);
    }

    if evidence_source == EvidenceSourceKind::ExpectedPolicyDivergence
        || matches!(
            raw_outcome.as_str(),
            "expected_policy_divergence" | "policy_divergence" | "diverged_expected"
        )
    {
        return (
            Some(InspectorOutcome::ExpectedPolicyDivergence),
            raw_outcome,
            false,
        );
    }

    let errno_mismatch = expected_errno
        .zip(actual_errno)
        .is_some_and(|(exp, act)| exp != act);
    let output_mismatch = expected_output
        .zip(actual_output)
        .is_some_and(|(exp, act)| exp != act);

    if errno_mismatch {
        if !output_mismatch && expected_output.is_some() && actual_output.is_some() {
            notes.insert("errno_mismatch_under_matching_output".to_string());
        } else {
            notes.insert("errno_mismatch".to_string());
        }
        if evidence_source.supports_parity_verdict() {
            return (Some(InspectorOutcome::Fail), raw_outcome, true);
        }
        return (Some(InspectorOutcome::Unknown), raw_outcome, false);
    }

    if !evidence_source.supports_parity_verdict() {
        notes.insert("unsupported_or_missing_provenance".to_string());
        return (Some(InspectorOutcome::Unknown), raw_outcome, false);
    }

    if output_mismatch {
        if matches!(raw_outcome.as_str(), "pass" | "passed" | "ok") {
            notes.insert("output_mismatch_overrode_pass".to_string());
        }
        return (Some(InspectorOutcome::Fail), raw_outcome, true);
    }

    match raw_outcome.as_str() {
        "pass" | "passed" | "ok" => (Some(InspectorOutcome::Pass), raw_outcome, true),
        "fail" | "failed" | "error" | "timeout" | "crash" | "mismatch" => {
            (Some(InspectorOutcome::Fail), raw_outcome, true)
        }
        _ => (Some(InspectorOutcome::Unknown), raw_outcome, false),
    }
}

fn outcome_severity_rank(outcome: InspectorOutcome) -> u8 {
    match outcome {
        InspectorOutcome::Fail => 0,
        InspectorOutcome::Unknown => 1,
        InspectorOutcome::ExpectedPolicyDivergence => 2,
        InspectorOutcome::Skip => 3,
        InspectorOutcome::Pass => 4,
    }
}

fn merge_evidence_source(
    existing: Option<EvidenceSourceKind>,
    incoming: EvidenceSourceKind,
) -> EvidenceSourceKind {
    match existing {
        None => incoming,
        Some(prev) => {
            if matches!(
                prev,
                EvidenceSourceKind::RpcCopiedText | EvidenceSourceKind::MissingReference
            ) {
                return prev;
            }
            if matches!(
                incoming,
                EvidenceSourceKind::RpcCopiedText | EvidenceSourceKind::MissingReference
            ) {
                return incoming;
            }
            if incoming.supports_parity_verdict() && !prev.supports_parity_verdict() {
                return incoming;
            }
            if prev == EvidenceSourceKind::Unknown && incoming != EvidenceSourceKind::Unknown {
                return incoming;
            }
            prev
        }
    }
}

fn merge_outcome(
    existing: Option<InspectorOutcome>,
    incoming: Option<InspectorOutcome>,
) -> Option<InspectorOutcome> {
    match (existing, incoming) {
        (None, inc) => inc,
        (ex, None) => ex,
        (Some(a), Some(b)) => {
            // Fail overrides Pass/Skip; Unknown from taint overrides Pass; valid Pass/Fail upgrades telemetry None.
            if a == InspectorOutcome::Fail || b == InspectorOutcome::Fail {
                Some(InspectorOutcome::Fail)
            } else if a == InspectorOutcome::Unknown || b == InspectorOutcome::Unknown {
                Some(InspectorOutcome::Unknown)
            } else if a == InspectorOutcome::ExpectedPolicyDivergence
                || b == InspectorOutcome::ExpectedPolicyDivergence
            {
                Some(InspectorOutcome::ExpectedPolicyDivergence)
            } else if a == InspectorOutcome::Pass || b == InspectorOutcome::Pass {
                Some(InspectorOutcome::Pass)
            } else {
                Some(InspectorOutcome::Skip)
            }
        }
    }
}

/// Load and join recorded harness JSONL streams into a deterministic interactive inspector dataset.
pub fn load_inspector_dataset(paths: &[PathBuf]) -> Result<InspectorDataset, String> {
    if paths.is_empty() {
        return Err("interactive inspector requires at least one --input path".to_string());
    }

    let mut total_raw_lines = 0u64;
    let mut parsed_rows = 0u64;
    let mut invalid_or_truncated_lines = 0u64;
    let mut truncated_diagnostics = Vec::new();
    let mut builders: BTreeMap<InspectorCaseKey, InspectorRowBuilder> = BTreeMap::new();

    for path in paths {
        let content = std::fs::read_to_string(path)
            .map_err(|err| format!("failed reading '{}': {err}", path.display()))?;
        let display_path = redact_inspector_text(&path.display().to_string());
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            total_raw_lines += 1;
            let line_no = idx + 1;
            let row: Value = match serde_json::from_str::<Value>(line) {
                Ok(val) if val.is_object() => val,
                Ok(_) => {
                    invalid_or_truncated_lines += 1;
                    truncated_diagnostics.push(redact_inspector_text(&format!(
                        "{display_path}:{line_no}: non-object JSONL line ignored"
                    )));
                    continue;
                }
                Err(err) => {
                    invalid_or_truncated_lines += 1;
                    truncated_diagnostics.push(redact_inspector_text(&format!(
                        "{display_path}:{line_no}: truncated/malformed JSONL line ({err})"
                    )));
                    continue;
                }
            };
            parsed_rows += 1;

            let run_id = value_as_nonempty_str(&row, &["run_id", "scenario_id", "campaign"])
                .unwrap_or_else(|| "default_run".to_string());
            let provider = value_as_nonempty_str(
                &row,
                &[
                    "provider",
                    "reference_provider",
                    "reference",
                    "controller_id",
                ],
            )
            .unwrap_or_else(|| "unknown_provider".to_string());
            let mode = value_as_nonempty_str(&row, &["mode", "runtime_mode"])
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "unknown".to_string());
            let family = value_as_nonempty_str(&row, &["family", "api_family"])
                .unwrap_or_else(|| "unknown".to_string());
            let case_id = value_as_nonempty_str(
                &row,
                &["case_id", "case", "id", "symbol", "trace_id", "event"],
            )
            .unwrap_or_else(|| format!("line_{line_no}"));
            let symbol =
                value_as_nonempty_str(&row, &["symbol"]).unwrap_or_else(|| case_id.clone());

            let key = InspectorCaseKey {
                run_id: redact_inspector_text(&run_id),
                provider: redact_inspector_text(&provider),
                mode: redact_inspector_text(&mode),
                family: redact_inspector_text(&family),
                case_id: redact_inspector_text(&case_id),
            };
            let entry = builders.entry(key).or_default();
            if entry.symbol.is_empty() {
                entry.symbol = redact_inspector_text(&symbol);
            }
            entry
                .source_refs
                .insert(format!("{display_path}:{line_no}"));

            // Deduplicate exact repeated JSON records for the same composite key so
            // re-ingesting or repeated runs never double-count parity, latency, or repairs.
            let canonical_fingerprint =
                serde_json::to_string(&row).unwrap_or_else(|_| line.to_string());
            if !entry.seen_record_fingerprints.insert(canonical_fingerprint) {
                entry.duplicate_records_merged += 1;
                entry
                    .diagnostic_notes
                    .insert("duplicate_record_deduplicated".to_string());
                continue;
            }

            let expected_output = value_as_display_string(&row, &["expected_output", "expected"]);
            let actual_output = value_as_display_string(&row, &["actual_output", "actual"]);
            let expected_errno = value_as_i64(&row, &["expected_errno", "reference_errno"]);
            let actual_errno = value_as_i64(&row, &["actual_errno", "errno"]);

            if let Some(exp) = expected_output.clone() {
                entry.expected_output = Some(exp);
            }
            if let Some(act) = actual_output.clone() {
                entry.actual_output = Some(act);
            }
            if let Some(exp_e) = expected_errno {
                entry.expected_errno = Some(exp_e);
            }
            if let Some(act_e) = actual_errno {
                entry.actual_errno = Some(act_e);
            }

            let row_stale = value_as_bool(&row, &["stale", "artifact_stale"]).unwrap_or(false)
                || value_as_nonempty_str(&row, &["run_freshness", "freshness"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("stale"));
            if row_stale {
                entry.stale = true;
                entry
                    .diagnostic_notes
                    .insert("stale_run_record".to_string());
            }

            let incoming_source = classify_evidence_source(&row, &mut entry.diagnostic_notes);
            if incoming_source == EvidenceSourceKind::MissingReference {
                entry.missing_reference = true;
            }
            let effective_source = merge_evidence_source(entry.evidence_source, incoming_source);
            entry.evidence_source = Some(effective_source);

            let source_for_row = if incoming_source == EvidenceSourceKind::Unknown
                && effective_source.supports_parity_verdict()
            {
                effective_source
            } else {
                incoming_source
            };
            let (incoming_outcome, raw_outcome, _incoming_eligible) = classify_outcome(
                &row,
                source_for_row,
                entry.expected_output.as_deref(),
                entry.actual_output.as_deref(),
                entry.expected_errno,
                entry.actual_errno,
                &mut entry.diagnostic_notes,
            );
            if !raw_outcome.is_empty() && entry.raw_outcome.is_empty() {
                entry.raw_outcome = raw_outcome;
            }
            entry.outcome = merge_outcome(entry.outcome, incoming_outcome);

            // Re-check cross-row output/errno mismatch after join (e.g. expected in row 1, actual in row 2).
            if let Some((exp, act)) = entry
                .expected_output
                .as_deref()
                .zip(entry.actual_output.as_deref())
                && exp != act
                && effective_source.supports_parity_verdict()
                && !matches!(
                    entry.outcome,
                    Some(InspectorOutcome::Skip | InspectorOutcome::ExpectedPolicyDivergence)
                )
            {
                if matches!(entry.outcome, Some(InspectorOutcome::Pass)) {
                    entry
                        .diagnostic_notes
                        .insert("output_mismatch_overrode_pass".to_string());
                }
                entry.outcome = Some(InspectorOutcome::Fail);
            }
            if let Some((exp, act)) = entry.expected_errno.zip(entry.actual_errno)
                && exp != act
            {
                if entry
                    .expected_output
                    .as_deref()
                    .zip(entry.actual_output.as_deref())
                    .is_some_and(|(e, a)| e == a)
                {
                    entry
                        .diagnostic_notes
                        .insert("errno_mismatch_under_matching_output".to_string());
                }
                if effective_source.supports_parity_verdict() {
                    entry.outcome = Some(InspectorOutcome::Fail);
                }
            }

            if matches!(
                effective_source,
                EvidenceSourceKind::RpcCopiedText
                    | EvidenceSourceKind::MissingReference
                    | EvidenceSourceKind::LegacyBooleanNoProvenance
            ) {
                entry.outcome = Some(InspectorOutcome::Unknown);
            }

            let is_stress_only = value_as_bool(&row, &["stress_only"]).unwrap_or(false)
                || value_as_nonempty_str(&row, &["latency_scope", "measurement_scope"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("stress_only"));
            if let Some(lat) = value_as_u64(
                &row,
                &[
                    "paired_latency_ns",
                    "latency_ns",
                    "duration_ns",
                    "elapsed_ns",
                ],
            ) {
                let is_zero_snapshot = lat == 0
                    && value_as_nonempty_str(&row, &["event"])
                        .is_some_and(|e| e.ends_with("_snapshot"));
                if !is_zero_snapshot {
                    if is_stress_only {
                        entry.stress_latencies.push(lat);
                        entry
                            .diagnostic_notes
                            .insert("stress_only_latency_excluded_from_paired".to_string());
                    } else {
                        entry.paired_latencies.push(lat);
                    }
                }
            }

            if let Some(action) = value_as_nonempty_str(&row, &["healing_action"]) {
                let count = value_as_u64(&row, &["repair_count"]).unwrap_or(1);
                entry.repair_count += count;
                *entry.repair_actions.entry(action).or_insert(0) += count;
                let cost = value_as_u64(&row, &["repair_cost_ns", "latency_ns"]).unwrap_or(0);
                entry.repair_cost_ns += cost;
            } else if let Some(count) = value_as_u64(&row, &["repair_count"])
                && count > 0
            {
                entry.repair_count += count;
                entry.repair_cost_ns += value_as_u64(&row, &["repair_cost_ns"]).unwrap_or(0);
            }

            if let Some(decision) = value_as_nonempty_str(&row, &["decision_action", "decision"]) {
                *entry.decision_actions.entry(decision).or_insert(0) += 1;
            }

            if let Some(trace_id) = value_as_nonempty_str(&row, &["trace_id"]) {
                entry.trace_ids.insert(redact_inspector_text(&trace_id));
            }
            if let Some(refs) = row.get("artifact_refs").and_then(Value::as_array) {
                for r in refs.iter().filter_map(Value::as_str) {
                    if !r.trim().is_empty() {
                        entry.artifact_refs.insert(redact_inspector_text(r.trim()));
                    }
                }
            }
            if let Some(r) = value_as_nonempty_str(&row, &["artifact_ref", "evidence_ref"]) {
                entry.artifact_refs.insert(redact_inspector_text(&r));
            }
        }
    }

    let mut run_ids = BTreeSet::new();
    let mut providers = BTreeSet::new();
    let mut modes = BTreeSet::new();
    let mut families = BTreeSet::new();
    let mut stale_runs_present = false;
    let mut rows = Vec::with_capacity(builders.len());

    for (key, builder) in builders {
        run_ids.insert(key.run_id.clone());
        providers.insert(key.provider.clone());
        modes.insert(key.mode.clone());
        families.insert(key.family.clone());
        if builder.stale {
            stale_runs_present = true;
        }
        let evidence_source = builder
            .evidence_source
            .unwrap_or(EvidenceSourceKind::Unknown);
        let outcome = builder.outcome.unwrap_or(InspectorOutcome::Unknown);
        let eligible_for_parity = evidence_source.supports_parity_verdict()
            && matches!(outcome, InspectorOutcome::Pass | InspectorOutcome::Fail);
        let latency_scope = if !builder.paired_latencies.is_empty() {
            LatencyScope::PairedEligible
        } else if !builder.stress_latencies.is_empty() {
            LatencyScope::StressOnly
        } else {
            LatencyScope::Missing
        };
        let paired_latency_ns = summarize_u64s(&builder.paired_latencies);
        let stress_only_latency_ns = summarize_u64s(&builder.stress_latencies);

        rows.push(InspectorRow {
            key,
            symbol: builder.symbol,
            outcome,
            raw_outcome: builder.raw_outcome,
            evidence_source,
            eligible_for_parity,
            latency_scope,
            paired_latency_ns,
            stress_only_latency_ns,
            repair_count: builder.repair_count,
            repair_cost_ns: builder.repair_cost_ns,
            repair_actions: builder.repair_actions,
            decision_actions: builder.decision_actions,
            expected_output: builder.expected_output,
            actual_output: builder.actual_output,
            expected_errno: builder.expected_errno,
            actual_errno: builder.actual_errno,
            stale: builder.stale,
            missing_reference: builder.missing_reference,
            duplicate_records_merged: builder.duplicate_records_merged,
            artifact_refs: builder.artifact_refs.into_iter().collect(),
            trace_ids: builder.trace_ids.into_iter().collect(),
            source_refs: builder.source_refs.into_iter().collect(),
            diagnostic_notes: builder.diagnostic_notes.into_iter().collect(),
        });
    }

    Ok(InspectorDataset {
        schema_version: INTERACTIVE_INSPECTOR_SCHEMA_VERSION.to_string(),
        bead: INTERACTIVE_INSPECTOR_BEAD_ID.to_string(),
        input_files: paths
            .iter()
            .map(|p| redact_inspector_text(&p.display().to_string()))
            .collect(),
        total_raw_lines,
        parsed_rows,
        invalid_or_truncated_lines,
        truncated_diagnostics,
        rows,
        mixed_runs: run_ids.len() > 1,
        mixed_providers: providers.len() > 1,
        run_ids: run_ids.into_iter().collect(),
        providers: providers.into_iter().collect(),
        modes: modes.into_iter().collect(),
        families: families.into_iter().collect(),
        stale_runs_present,
    })
}

impl InspectorState {
    #[must_use]
    pub fn new(dataset: InspectorDataset, width: u16, height: u16) -> Self {
        Self {
            dataset,
            mode_filter: None,
            family_filter: None,
            sort: InspectorSort::FailuresFirst,
            selected_index: 0,
            show_diff: false,
            width: width.max(40),
            height: height.max(12),
            quit_requested: false,
            commands_applied: Vec::new(),
        }
    }

    #[must_use]
    pub fn filtered_rows(&self) -> Vec<&InspectorRow> {
        let mut out: Vec<&InspectorRow> = self
            .dataset
            .rows
            .iter()
            .filter(|row| {
                self.mode_filter
                    .as_deref()
                    .is_none_or(|m| row.key.mode.eq_ignore_ascii_case(m))
            })
            .filter(|row| {
                self.family_filter
                    .as_deref()
                    .is_none_or(|f| row.key.family.eq_ignore_ascii_case(f))
            })
            .collect();

        out.sort_by(|a, b| match self.sort {
            InspectorSort::FailuresFirst => outcome_severity_rank(a.outcome)
                .cmp(&outcome_severity_rank(b.outcome))
                .then_with(|| b.repair_cost_ns.cmp(&a.repair_cost_ns))
                .then_with(|| b.paired_latency_ns.p95.cmp(&a.paired_latency_ns.p95))
                .then_with(|| a.key.cmp(&b.key)),
            InspectorSort::PairedLatencyDesc => {
                let rank_a = match a.latency_scope {
                    LatencyScope::PairedEligible => 0u8,
                    LatencyScope::StressOnly => 1u8,
                    LatencyScope::Missing => 2u8,
                };
                let rank_b = match b.latency_scope {
                    LatencyScope::PairedEligible => 0u8,
                    LatencyScope::StressOnly => 1u8,
                    LatencyScope::Missing => 2u8,
                };
                rank_a
                    .cmp(&rank_b)
                    .then_with(|| b.paired_latency_ns.p95.cmp(&a.paired_latency_ns.p95))
                    .then_with(|| b.paired_latency_ns.max.cmp(&a.paired_latency_ns.max))
                    .then_with(|| a.key.cmp(&b.key))
            }
            InspectorSort::RepairCostDesc => b
                .repair_cost_ns
                .cmp(&a.repair_cost_ns)
                .then_with(|| b.repair_count.cmp(&a.repair_count))
                .then_with(|| {
                    outcome_severity_rank(a.outcome).cmp(&outcome_severity_rank(b.outcome))
                })
                .then_with(|| a.key.cmp(&b.key)),
            InspectorSort::CaseIdAsc => a.key.cmp(&b.key),
        });
        out
    }

    #[must_use]
    pub fn selected_row(&self) -> Option<&InspectorRow> {
        let rows = self.filtered_rows();
        if rows.is_empty() {
            None
        } else {
            rows.get(self.selected_index.min(rows.len() - 1)).copied()
        }
    }

    fn clamp_selection(&mut self) {
        let count = self.filtered_rows().len();
        if count == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= count {
            self.selected_index = count - 1;
        }
    }

    pub fn apply(&mut self, cmd: InspectorCommand) {
        match cmd {
            InspectorCommand::MoveDown => {
                self.commands_applied.push("move_down".to_string());
                let count = self.filtered_rows().len();
                if count > 0 && self.selected_index + 1 < count {
                    self.selected_index += 1;
                }
            }
            InspectorCommand::MoveUp => {
                self.commands_applied.push("move_up".to_string());
                self.selected_index = self.selected_index.saturating_sub(1);
            }
            InspectorCommand::CycleMode => {
                self.commands_applied.push("cycle_mode".to_string());
                if self.dataset.modes.is_empty() {
                    self.mode_filter = None;
                } else {
                    self.mode_filter = match &self.mode_filter {
                        None => Some(self.dataset.modes[0].clone()),
                        Some(current) => {
                            let pos = self.dataset.modes.iter().position(|m| m == current);
                            match pos {
                                Some(idx) if idx + 1 < self.dataset.modes.len() => {
                                    Some(self.dataset.modes[idx + 1].clone())
                                }
                                _ => None,
                            }
                        }
                    };
                }
                self.selected_index = 0;
            }
            InspectorCommand::SelectMode(mode) => {
                self.commands_applied
                    .push(format!("select_mode:{}", mode.as_deref().unwrap_or("all")));
                self.mode_filter = mode;
                self.selected_index = 0;
            }
            InspectorCommand::CycleFamily => {
                self.commands_applied.push("cycle_family".to_string());
                if self.dataset.families.is_empty() {
                    self.family_filter = None;
                } else {
                    self.family_filter = match &self.family_filter {
                        None => Some(self.dataset.families[0].clone()),
                        Some(current) => {
                            let pos = self.dataset.families.iter().position(|f| f == current);
                            match pos {
                                Some(idx) if idx + 1 < self.dataset.families.len() => {
                                    Some(self.dataset.families[idx + 1].clone())
                                }
                                _ => None,
                            }
                        }
                    };
                }
                self.selected_index = 0;
            }
            InspectorCommand::SelectFamily(family) => {
                self.commands_applied.push(format!(
                    "select_family:{}",
                    family.as_deref().unwrap_or("all")
                ));
                self.family_filter = family;
                self.selected_index = 0;
            }
            InspectorCommand::CycleSort => {
                self.sort = self.sort.next();
                self.commands_applied
                    .push(format!("cycle_sort:{}", self.sort.as_str()));
                self.selected_index = 0;
            }
            InspectorCommand::SetSort(sort) => {
                self.sort = sort;
                self.commands_applied
                    .push(format!("set_sort:{}", self.sort.as_str()));
                self.selected_index = 0;
            }
            InspectorCommand::ToggleDiff => {
                self.show_diff = !self.show_diff;
                self.commands_applied
                    .push(format!("toggle_diff:{}", self.show_diff));
            }
            InspectorCommand::Resize { width, height } => {
                self.width = width.max(40);
                self.height = height.max(12);
                self.commands_applied
                    .push(format!("resize:{}x{}", self.width, self.height));
            }
            InspectorCommand::ResetFilters => {
                self.commands_applied.push("reset_filters".to_string());
                self.mode_filter = None;
                self.family_filter = None;
                self.sort = InspectorSort::FailuresFirst;
                self.selected_index = 0;
                self.show_diff = false;
            }
            InspectorCommand::Quit => {
                self.commands_applied.push("quit".to_string());
                self.quit_requested = true;
            }
        }
        self.clamp_selection();
    }

    /// Apply a scripted sequence of tokens (comma-separated commands like `"m,f,s,j,d,resize:60x16,q"`
    /// or compact single-character key sequences like `"mfsjdq"`).
    pub fn apply_key_sequence(&mut self, keys: &str) {
        let trimmed = keys.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.contains(',') || trimmed.contains(':') {
            for raw_token in trimmed.split(',') {
                let tok = raw_token.trim();
                if tok.is_empty() {
                    continue;
                }
                if let Some(dim) = tok.strip_prefix("resize:")
                    && let Some((w, h)) = dim.split_once('x')
                    && let (Ok(width), Ok(height)) = (w.parse::<u16>(), h.parse::<u16>())
                {
                    self.apply(InspectorCommand::Resize { width, height });
                    continue;
                }
                if let Some(m) = tok.strip_prefix("mode:") {
                    let next = if m.eq_ignore_ascii_case("all") || m.is_empty() {
                        None
                    } else {
                        Some(m.to_string())
                    };
                    self.apply(InspectorCommand::SelectMode(next));
                    continue;
                }
                if let Some(f) = tok.strip_prefix("family:") {
                    let next = if f.eq_ignore_ascii_case("all") || f.is_empty() {
                        None
                    } else {
                        Some(f.to_string())
                    };
                    self.apply(InspectorCommand::SelectFamily(next));
                    continue;
                }
                if let Some(s) = tok.strip_prefix("sort:") {
                    let sort = match s {
                        "failures" => InspectorSort::FailuresFirst,
                        "latency" | "paired_latency" => InspectorSort::PairedLatencyDesc,
                        "repair" | "repair_cost" => InspectorSort::RepairCostDesc,
                        "case_id" => InspectorSort::CaseIdAsc,
                        _ => self.sort.next(),
                    };
                    self.apply(InspectorCommand::SetSort(sort));
                    continue;
                }
                for ch in tok.chars() {
                    if let Some(cmd) = char_to_inspector_command(ch) {
                        self.apply(cmd);
                    }
                }
            }
        } else {
            for ch in trimmed.chars() {
                if let Some(cmd) = char_to_inspector_command(ch) {
                    self.apply(cmd);
                }
            }
        }
    }

    #[must_use]
    pub fn summary(&self) -> InspectorSummary {
        let rows = self.filtered_rows();
        let mut pass_count = 0u64;
        let mut fail_count = 0u64;
        let mut skip_count = 0u64;
        let mut expected_policy_divergence_count = 0u64;
        let mut unknown_count = 0u64;
        let mut by_evidence_source: BTreeMap<String, u64> = BTreeMap::new();
        let mut paired_latency_eligible_cases = 0u64;
        let mut stress_only_latency_cases = 0u64;
        let mut missing_latency_cases = 0u64;
        let mut paired_p50_samples = Vec::new();
        let mut stress_p50_samples = Vec::new();
        let mut total_repairs = 0u64;
        let mut total_repair_cost_ns = 0u64;
        let mut repairs_by_action: BTreeMap<String, u64> = BTreeMap::new();
        let mut run_ids_in_view = BTreeSet::new();
        let mut providers_in_view = BTreeSet::new();
        let mut stale_cases_in_view = 0u64;

        for row in &rows {
            run_ids_in_view.insert(row.key.run_id.clone());
            providers_in_view.insert(row.key.provider.clone());
            if row.stale {
                stale_cases_in_view += 1;
            }
            *by_evidence_source
                .entry(row.evidence_source.as_str().to_string())
                .or_insert(0) += 1;
            match row.outcome {
                InspectorOutcome::Pass => pass_count += 1,
                InspectorOutcome::Fail => fail_count += 1,
                InspectorOutcome::Skip => skip_count += 1,
                InspectorOutcome::ExpectedPolicyDivergence => expected_policy_divergence_count += 1,
                InspectorOutcome::Unknown => unknown_count += 1,
            }
            match row.latency_scope {
                LatencyScope::PairedEligible => {
                    paired_latency_eligible_cases += 1;
                    if let Some(val) = row.paired_latency_ns.p50 {
                        paired_p50_samples.push(val);
                    }
                }
                LatencyScope::StressOnly => {
                    stress_only_latency_cases += 1;
                    if let Some(val) = row.stress_only_latency_ns.p50 {
                        stress_p50_samples.push(val);
                    }
                }
                LatencyScope::Missing => {
                    missing_latency_cases += 1;
                }
            }
            total_repairs += row.repair_count;
            total_repair_cost_ns += row.repair_cost_ns;
            for (action, count) in &row.repair_actions {
                *repairs_by_action.entry(action.clone()).or_insert(0) += count;
            }
        }

        let eligible_parity_denominator = pass_count + fail_count;
        let observed_parity_numerator = pass_count;

        let mut parity_disable_reasons = Vec::new();
        if eligible_parity_denominator == 0 {
            parity_disable_reasons.push("zero_eligible_observations".to_string());
        }
        if run_ids_in_view.len() > 1 {
            parity_disable_reasons.push("mixed_run_ids".to_string());
        }
        if providers_in_view.len() > 1 {
            parity_disable_reasons.push("mixed_providers".to_string());
        }
        if stale_cases_in_view > 0 {
            parity_disable_reasons.push("stale_run_present".to_string());
        }
        let parity_percentage_disabled = !parity_disable_reasons.is_empty();
        let parity_percentage = if parity_percentage_disabled {
            None
        } else {
            Some((observed_parity_numerator as f64 * 100.0) / (eligible_parity_denominator as f64))
        };

        let mut latency_disable_reasons = Vec::new();
        if paired_latency_eligible_cases == 0 {
            latency_disable_reasons.push("no_eligible_paired_latency_samples".to_string());
            if stress_only_latency_cases > 0 {
                latency_disable_reasons
                    .push("stress_only_excluded_from_paired_ranking".to_string());
            }
        }
        if run_ids_in_view.len() > 1 {
            latency_disable_reasons.push("mixed_run_ids".to_string());
        }
        if providers_in_view.len() > 1 {
            latency_disable_reasons.push("mixed_providers".to_string());
        }
        if stale_cases_in_view > 0 {
            latency_disable_reasons.push("stale_run_present".to_string());
        }
        let latency_ranking_disabled = !latency_disable_reasons.is_empty();

        InspectorSummary {
            total_cases: rows.len() as u64,
            pass_count,
            fail_count,
            skip_count,
            expected_policy_divergence_count,
            unknown_count,
            observed_parity_numerator,
            eligible_parity_denominator,
            parity_percentage,
            parity_percentage_disabled,
            parity_disable_reasons,
            by_evidence_source,
            paired_latency_eligible_cases,
            stress_only_latency_cases,
            missing_latency_cases,
            paired_latency_summary: summarize_u64s(&paired_p50_samples),
            stress_only_latency_summary: summarize_u64s(&stress_p50_samples),
            latency_ranking_disabled,
            latency_disable_reasons,
            total_repairs,
            total_repair_cost_ns,
            repairs_by_action,
            run_ids_in_view: run_ids_in_view.into_iter().collect(),
            providers_in_view: providers_in_view.into_iter().collect(),
            stale_cases_in_view,
            truncated_lines: self.dataset.invalid_or_truncated_lines,
        }
    }

    #[must_use]
    pub fn selected_diff_text(&self) -> String {
        let Some(row) = self.selected_row() else {
            return "[no case selected]".to_string();
        };
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "case={} symbol={} outcome={} source={} eligible={} scope={}",
            row.key.compact_id(),
            row.symbol,
            row.outcome.as_str(),
            row.evidence_source.as_str(),
            row.eligible_for_parity,
            row.latency_scope.as_str()
        );
        if let (Some(exp_e), Some(act_e)) = (row.expected_errno, row.actual_errno) {
            let _ = writeln!(
                &mut out,
                "errno: expected={exp_e} actual={act_e} ({})",
                if exp_e == act_e { "match" } else { "MISMATCH" }
            );
        } else if row.expected_errno.is_some() || row.actual_errno.is_some() {
            let _ = writeln!(
                &mut out,
                "errno: expected={:?} actual={:?}",
                row.expected_errno, row.actual_errno
            );
        }
        match (row.expected_output.as_deref(), row.actual_output.as_deref()) {
            (Some(exp), Some(act)) => {
                let diff = crate::diff::render_diff(exp, act);
                let _ = writeln!(&mut out, "output_diff:\n{diff}");
            }
            (None, Some(act)) => {
                let _ = writeln!(&mut out, "output_diff: [missing expected] actual={act}");
            }
            (Some(exp), None) => {
                let _ = writeln!(&mut out, "output_diff: expected={exp} [missing actual]");
            }
            (None, None) => {
                let _ = writeln!(
                    &mut out,
                    "output_diff: [no recorded expected/actual payload]"
                );
            }
        }
        if !row.artifact_refs.is_empty() {
            let _ = writeln!(&mut out, "artifact_refs: {}", row.artifact_refs.join(", "));
        }
        if !row.trace_ids.is_empty() {
            let _ = writeln!(&mut out, "trace_ids: {}", row.trace_ids.join(", "));
        }
        if !row.source_refs.is_empty() {
            let _ = writeln!(&mut out, "source_refs: {}", row.source_refs.join(", "));
        }
        if !row.diagnostic_notes.is_empty() {
            let _ = writeln!(&mut out, "diagnostics: {}", row.diagnostic_notes.join(", "));
        }
        out
    }

    #[must_use]
    pub fn projection(&self) -> InspectorProjection {
        let rows = self.filtered_rows();
        let selected_row = self.selected_row().cloned();
        InspectorProjection {
            schema_version: INTERACTIVE_INSPECTOR_SCHEMA_VERSION.to_string(),
            bead: INTERACTIVE_INSPECTOR_BEAD_ID.to_string(),
            width: self.width,
            height: self.height,
            mode_filter: self.mode_filter.clone(),
            family_filter: self.family_filter.clone(),
            sort: self.sort,
            show_diff: self.show_diff,
            selected_index: self.selected_index,
            selected_case_id: selected_row.as_ref().map(|r| r.key.compact_id()),
            selected_diff: self.selected_diff_text(),
            selected_row,
            commands_applied: self.commands_applied.clone(),
            summary: self.summary(),
            visible_case_ids: rows.iter().map(|r| r.key.compact_id()).collect(),
            visible_rows: rows.into_iter().cloned().collect(),
            truncated_diagnostics: self.dataset.truncated_diagnostics.clone(),
        }
    }
}

#[must_use]
pub fn char_to_inspector_command(ch: char) -> Option<InspectorCommand> {
    match ch {
        'j' | 'J' => Some(InspectorCommand::MoveDown),
        'k' | 'K' => Some(InspectorCommand::MoveUp),
        'm' | 'M' => Some(InspectorCommand::CycleMode),
        'f' | 'F' => Some(InspectorCommand::CycleFamily),
        's' | 'S' => Some(InspectorCommand::CycleSort),
        'd' | 'D' | '\r' | '\n' => Some(InspectorCommand::ToggleDiff),
        'r' | 'R' => Some(InspectorCommand::ResetFilters),
        'q' | 'Q' => Some(InspectorCommand::Quit),
        _ => None,
    }
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Deterministic plain-text renderer with ZERO ANSI escape codes (safe for redirected stdout
/// and `--no-default-features` builds).
#[must_use]
pub fn render_inspector_plain(state: &InspectorState) -> String {
    let summary = state.summary();
    let rows = state.filtered_rows();
    let width = usize::from(state.width.max(40));
    let mut out = String::new();

    let mode_lbl = state.mode_filter.as_deref().unwrap_or("all");
    let fam_lbl = state.family_filter.as_deref().unwrap_or("all");
    let _ = writeln!(
        &mut out,
        "FrankenLibC Interactive Inspector [{}x{}] mode={} family={} sort={} runs={} providers={}",
        state.width,
        state.height,
        mode_lbl,
        fam_lbl,
        state.sort.as_str(),
        summary.run_ids_in_view.join("|"),
        summary.providers_in_view.join("|")
    );

    let parity_str = match summary.parity_percentage {
        Some(pct) => format!(
            "{pct:.2}% ({}/{})",
            summary.observed_parity_numerator, summary.eligible_parity_denominator
        ),
        None => format!(
            "DISABLED ({}/{}; reasons={})",
            summary.observed_parity_numerator,
            summary.eligible_parity_denominator,
            summary.parity_disable_reasons.join(",")
        ),
    };
    let _ = writeln!(
        &mut out,
        "Parity: {parity_str} | pass={} fail={} skip={} policy_div={} unknown={} stale={} truncated={}",
        summary.pass_count,
        summary.fail_count,
        summary.skip_count,
        summary.expected_policy_divergence_count,
        summary.unknown_count,
        summary.stale_cases_in_view,
        summary.truncated_lines
    );

    let sources_line = if summary.by_evidence_source.is_empty() {
        "none".to_string()
    } else {
        summary
            .by_evidence_source
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(&mut out, "Sources: {sources_line}");

    let paired_lat_str = if summary.latency_ranking_disabled {
        format!(
            "UNAVAILABLE (eligible={}; reasons={})",
            summary.paired_latency_eligible_cases,
            summary.latency_disable_reasons.join(",")
        )
    } else {
        format!(
            "p50={}ns p95={}ns max={}ns (n={})",
            summary.paired_latency_summary.p50.unwrap_or(0),
            summary.paired_latency_summary.p95.unwrap_or(0),
            summary.paired_latency_summary.max.unwrap_or(0),
            summary.paired_latency_eligible_cases
        )
    };
    let stress_lat_str = if summary.stress_only_latency_cases > 0 {
        format!(
            "p50={}ns (n={})",
            summary.stress_only_latency_summary.p50.unwrap_or(0),
            summary.stress_only_latency_cases
        )
    } else {
        "none (n=0)".to_string()
    };
    let _ = writeln!(
        &mut out,
        "Latency: paired={paired_lat_str} | stress_only={stress_lat_str} | missing={} | Repairs: count={} cost={}ns",
        summary.missing_latency_cases, summary.total_repairs, summary.total_repair_cost_ns
    );
    let _ = writeln!(&mut out, "{}", "-".repeat(width.min(120)));

    let max_rows = usize::from(
        state
            .height
            .saturating_sub(if state.show_diff { 10 } else { 7 }),
    )
    .max(3)
    .min(rows.len());
    let start_idx = if rows.len() <= max_rows || state.selected_index < max_rows {
        0
    } else {
        state.selected_index + 1 - max_rows
    };

    for (offset, row) in rows.iter().skip(start_idx).take(max_rows).enumerate() {
        let idx = start_idx + offset;
        let marker = if idx == state.selected_index {
            ">"
        } else {
            " "
        };
        let lat_col = match row.latency_scope {
            LatencyScope::PairedEligible => {
                format!("P:{}ns", row.paired_latency_ns.p95.unwrap_or(0))
            }
            LatencyScope::StressOnly => {
                format!("S:{}ns", row.stress_only_latency_ns.p95.unwrap_or(0))
            }
            LatencyScope::Missing => "MISSING".to_string(),
        };
        let line = format!(
            "{marker} {}/{}/{} [{}] src={} lat={} rep={}({}ns) prov={} run={}",
            row.key.mode,
            row.key.family,
            row.key.case_id,
            row.outcome.short_label(),
            row.evidence_source.as_str(),
            lat_col,
            row.repair_count,
            row.repair_cost_ns,
            row.key.provider,
            row.key.run_id
        );
        let _ = writeln!(&mut out, "{}", truncate_cell(&line, width));
    }

    if rows.is_empty() {
        let _ = writeln!(&mut out, "  [no cases match current filter]");
    }

    let _ = writeln!(&mut out, "{}", "-".repeat(width.min(120)));
    if state.show_diff {
        let _ = writeln!(&mut out, "[DETAIL & DIFF]");
        for line in state.selected_diff_text().lines() {
            let _ = writeln!(&mut out, "{}", truncate_cell(line, width));
        }
    } else if let Some(sel) = state.selected_row() {
        let _ = writeln!(
            &mut out,
            "Selected: {} | refs={} | notes={} (press 'd' for diff, j/k move, m mode, f family, s sort, q quit)",
            sel.key.compact_id(),
            if sel.artifact_refs.is_empty() {
                "none".to_string()
            } else {
                sel.artifact_refs.join(",")
            },
            if sel.diagnostic_notes.is_empty() {
                "none".to_string()
            } else {
                sel.diagnostic_notes.join(",")
            }
        );
    }
    if !state.dataset.truncated_diagnostics.is_empty() {
        let _ = writeln!(
            &mut out,
            "Truncated/Malformed Diagnostics ({}): {}",
            state.dataset.truncated_diagnostics.len(),
            state.dataset.truncated_diagnostics.join(" ; ")
        );
    }
    out
}

/// Interactive FrankentUI renderer for parity, latency, and healing inspection.
/// Uses `ftui_widgets::table::Table` rendered into `ftui_render::frame::Frame` and
/// exported through `ftui_harness::buffer_to_text` (no ANSI) or `buffer_to_ansi`.
#[cfg(feature = "frankentui-ui")]
#[must_use]
pub fn render_inspector_ftui(state: &InspectorState, ansi: bool) -> String {
    use ftui_core::geometry::Rect;
    use ftui_layout::Constraint;
    use ftui_render::cell::PackedRgba;
    use ftui_render::frame::Frame;
    use ftui_render::grapheme_pool::GraphemePool;
    use ftui_style::Style;
    use ftui_widgets::Widget;
    use ftui_widgets::block::Block;
    use ftui_widgets::borders::{BorderType, Borders};
    use ftui_widgets::table::{Row, Table};

    let width = state.width.max(40);
    let height = state.height.max(12);
    let narrow = width < 100;
    let summary = state.summary();
    let rows = state.filtered_rows();

    // Panel 1: Summary & Eligibility Banner
    let parity_val = match summary.parity_percentage {
        Some(pct) => format!(
            "{pct:.2}% ({}/{})",
            summary.observed_parity_numerator, summary.eligible_parity_denominator
        ),
        None => format!(
            "DISABLED ({}/{}: {})",
            summary.observed_parity_numerator,
            summary.eligible_parity_denominator,
            summary.parity_disable_reasons.join(",")
        ),
    };
    let lat_val = if summary.latency_ranking_disabled {
        format!(
            "UNAVAILABLE ({})",
            summary.latency_disable_reasons.join(",")
        )
    } else {
        format!(
            "paired p50={}ns p95={}ns (n={}) | stress_only n={}",
            summary.paired_latency_summary.p50.unwrap_or(0),
            summary.paired_latency_summary.p95.unwrap_or(0),
            summary.paired_latency_eligible_cases,
            summary.stress_only_latency_cases
        )
    };
    let healing_val = format!(
        "repairs={} cost={}ns | pass={} fail={} skip={} pol_div={} unk={} trunc={}",
        summary.total_repairs,
        summary.total_repair_cost_ns,
        summary.pass_count,
        summary.fail_count,
        summary.skip_count,
        summary.expected_policy_divergence_count,
        summary.unknown_count,
        summary.truncated_lines
    );
    let scope_val = format!(
        "mode={} fam={} sort={} runs={} prov={}",
        state.mode_filter.as_deref().unwrap_or("all"),
        state.family_filter.as_deref().unwrap_or("all"),
        state.sort.as_str(),
        summary.run_ids_in_view.join("|"),
        summary.providers_in_view.join("|")
    );
    let summary_rows = vec![
        Row::new(["scope", scope_val.as_str()]),
        Row::new(["parity", parity_val.as_str()]).style(if summary.parity_percentage_disabled {
            Style::new().fg(PackedRgba::rgb(255, 200, 0)).bold()
        } else if summary.fail_count > 0 {
            Style::new().fg(PackedRgba::RED).bold()
        } else {
            Style::new().fg(PackedRgba::rgb(0, 255, 0))
        }),
        Row::new(["latency", lat_val.as_str()]),
        Row::new(["healing", healing_val.as_str()]),
    ];

    let summary_h: u16 = 6;
    let mut pool1 = GraphemePool::new();
    let mut frame1 = Frame::new(width, summary_h, &mut pool1);
    let key_w = 8u16;
    let val_w = width.saturating_sub(key_w + 4).max(16);
    let summary_title = format!(" FrankenLibC Inspector [{}x{}] ", width, height);
    let summary_table = Table::new(
        summary_rows,
        [Constraint::Fixed(key_w), Constraint::Fixed(val_w)],
    )
    .block(
        Block::new()
            .title(summary_title.as_str())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded),
    )
    .column_spacing(1);
    summary_table.render(Rect::from_size(width, summary_h), &mut frame1);

    // Panel 2: Cases Table (responsive for 40x12, narrow 60x16, and wide 120x36 without overflow)
    let remaining_h = height.saturating_sub(summary_h);
    let detail_h: u16 = if state.show_diff {
        8.min(remaining_h.saturating_sub(3)).max(3)
    } else {
        4.min(remaining_h.saturating_sub(3)).max(3)
    };
    let cases_h = remaining_h.saturating_sub(detail_h).max(3);
    let visible_slots = usize::from(cases_h.saturating_sub(3)).max(1);
    let start_idx = if rows.len() <= visible_slots || state.selected_index < visible_slots {
        0
    } else {
        state.selected_index + 1 - visible_slots
    };

    let mut owned_cells: Vec<[String; 6]> = Vec::new();
    let mut row_styles: Vec<Style> = Vec::new();
    for (offset, row) in rows.iter().skip(start_idx).take(visible_slots).enumerate() {
        let idx = start_idx + offset;
        let sel = if idx == state.selected_index {
            ">"
        } else {
            " "
        };
        let case_col = format!("{sel}{}/{}", row.key.family, row.key.case_id);
        let outcome_col = row.outcome.short_label().to_string();
        let src_col = row.evidence_source.as_str().to_string();
        let lat_col = match row.latency_scope {
            LatencyScope::PairedEligible => {
                format!("P:{}ns", row.paired_latency_ns.p95.unwrap_or(0))
            }
            LatencyScope::StressOnly => {
                format!("S:{}ns", row.stress_only_latency_ns.p95.unwrap_or(0))
            }
            LatencyScope::Missing => "MISSING".to_string(),
        };
        let rep_col = format!("{}/{}ns", row.repair_count, row.repair_cost_ns);
        let prov_col = format!("{}:{}", row.key.mode, row.key.provider);

        let base_style = match row.outcome {
            InspectorOutcome::Fail => Style::new().fg(PackedRgba::RED).bold(),
            InspectorOutcome::Pass => Style::new().fg(PackedRgba::rgb(0, 255, 0)),
            InspectorOutcome::Unknown | InspectorOutcome::ExpectedPolicyDivergence => {
                Style::new().fg(PackedRgba::rgb(255, 200, 0))
            }
            InspectorOutcome::Skip => Style::new().fg(PackedRgba::rgb(160, 160, 160)),
        };
        let style = if idx == state.selected_index {
            base_style.bold()
        } else {
            base_style
        };
        owned_cells.push([case_col, outcome_col, src_col, lat_col, rep_col, prov_col]);
        row_styles.push(style);
    }

    let cases_title = format!(" Cases ({}) ", rows.len());
    let mut pool2 = GraphemePool::new();
    let mut frame2 = Frame::new(width, cases_h, &mut pool2);
    if narrow {
        let header = Row::new(["case", "out", "lat", "rep"]).style(Style::new().bold());
        let table_rows: Vec<Row> = owned_cells
            .iter()
            .zip(row_styles.iter())
            .map(|(c, st)| {
                Row::new([c[0].as_str(), c[1].as_str(), c[3].as_str(), c[4].as_str()]).style(*st)
            })
            .collect();
        let case_w = width.saturating_sub(25).max(12);
        let cases_table = Table::new(
            table_rows,
            [
                Constraint::Fixed(case_w),
                Constraint::Fixed(5),
                Constraint::Fixed(8),
                Constraint::Fixed(7),
            ],
        )
        .header(header)
        .block(
            Block::new()
                .title(cases_title.as_str())
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        )
        .column_spacing(1);
        cases_table.render(Rect::from_size(width, cases_h), &mut frame2);
    } else {
        let header = Row::new([
            "family/case",
            "outcome",
            "source",
            "latency",
            "repairs",
            "mode:provider",
        ])
        .style(Style::new().bold());
        let table_rows: Vec<Row> = owned_cells
            .iter()
            .zip(row_styles.iter())
            .map(|(c, st)| {
                Row::new([
                    c[0].as_str(),
                    c[1].as_str(),
                    c[2].as_str(),
                    c[3].as_str(),
                    c[4].as_str(),
                    c[5].as_str(),
                ])
                .style(*st)
            })
            .collect();
        let case_w = width.saturating_sub(74).max(20);
        let cases_table = Table::new(
            table_rows,
            [
                Constraint::Fixed(case_w),
                Constraint::Fixed(8),
                Constraint::Fixed(20),
                Constraint::Fixed(11),
                Constraint::Fixed(12),
                Constraint::Fixed(16),
            ],
        )
        .header(header)
        .block(
            Block::new()
                .title(cases_title.as_str())
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        )
        .column_spacing(1);
        cases_table.render(Rect::from_size(width, cases_h), &mut frame2);
    }

    // Panel 3: Selected Case Detail / Diff & Evidence References
    let detail_lines: Vec<String> = if state.show_diff {
        state
            .selected_diff_text()
            .lines()
            .take(usize::from(detail_h.saturating_sub(2)).max(1))
            .map(ToString::to_string)
            .collect()
    } else if let Some(sel) = state.selected_row() {
        vec![
            format!(
                "sel={} src={} eligible={}",
                sel.key.compact_id(),
                sel.evidence_source.as_str(),
                sel.eligible_for_parity
            ),
            format!(
                "refs={} notes={} [j/k m f s d r q]",
                if sel.artifact_refs.is_empty() {
                    "none".to_string()
                } else {
                    sel.artifact_refs.join(",")
                },
                if sel.diagnostic_notes.is_empty() {
                    "none".to_string()
                } else {
                    sel.diagnostic_notes.join(",")
                }
            ),
        ]
    } else {
        vec!["[no case selected]".to_string()]
    };
    let mut pool3 = GraphemePool::new();
    let mut frame3 = Frame::new(width, detail_h, &mut pool3);
    let detail_rows: Vec<Row> = detail_lines
        .iter()
        .map(|l| Row::new([l.as_str()]))
        .collect();
    let detail_title = if state.show_diff {
        " Detail & Diff (d to close) "
    } else {
        " Evidence Reference (d for diff) "
    };
    let detail_table = Table::new(detail_rows, [Constraint::Fixed(width.saturating_sub(4))]).block(
        Block::new()
            .title(detail_title)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded),
    );
    detail_table.render(Rect::from_size(width, detail_h), &mut frame3);

    let render_buf = |buf: &ftui_render::buffer::Buffer| {
        if ansi {
            ftui_harness::buffer_to_ansi(buf)
        } else {
            ftui_harness::buffer_to_text(buf)
        }
    };
    format!(
        "{}\n{}\n{}",
        render_buf(&frame1.buffer),
        render_buf(&frame2.buffer),
        render_buf(&frame3.buffer)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_rows() -> String {
        let rows = vec![
            json!({
                "timestamp": "2026-04-06T00:00:00.000Z",
                "trace_id": "membrane::metrics::bd-282v::smoke",
                "decision_id": 1,
                "schema_version": "1.0",
                "level": "info",
                "event": "membrane_metrics_snapshot",
                "controller_id": "membrane_metrics.v1",
                "mode": "strict",
                "api_family": "pointer_validation",
                "symbol": "membrane::ptr_validator::validate",
                "decision_path": "tsm::metrics::snapshot",
                "decision_action": "observe",
                "outcome": "snapshot",
                "healing_action": Value::Null,
                "errno": 0,
                "latency_ns": 0,
                "metrics": {
                    "validations": 12,
                    "tls_cache_hits": 9,
                    "tls_cache_misses": 3,
                    "tls_cache_hit_rate": 0.75,
                    "bloom_hits": 6,
                    "bloom_misses": 2,
                    "bloom_hit_rate": 0.75,
                    "arena_lookups": 4,
                    "fingerprint_passes": 4,
                    "fingerprint_failures": 1,
                    "canary_passes": 4,
                    "canary_failures": 0,
                    "heals": 2,
                    "double_frees_healed": 1,
                    "foreign_frees_healed": 0,
                    "size_clamps": 1
                },
                "artifact_refs": ["crates/frankenlibc-membrane/src/metrics.rs"]
            }),
            json!({
                "timestamp": "2026-04-06T00:00:01.000Z",
                "trace_id": "tsm::pointer_validation::decision::0001",
                "span_id": "validation::stage::1",
                "parent_span_id": "validation::entry::1",
                "decision_id": 1,
                "schema_version": "1.0",
                "level": "info",
                "event": "validation_stage",
                "controller_id": "tsm_validation_pipeline.v1",
                "decision_path": "null_check",
                "decision_action": "Allow",
                "outcome": "allow",
                "mode": "strict",
                "api_family": "pointer_validation",
                "symbol": "membrane::ptr_validator::validate",
                "stage": "null_check",
                "latency_ns": 500,
                "policy_id": 7,
                "risk_upper_bound_ppm": 1200,
                "evidence_seqno": 1,
                "artifact_refs": ["crates/frankenlibc-membrane/src/ptr_validator.rs"]
            }),
            json!({
                "trace_id": "membrane::heal::0001",
                "decision_id": 2,
                "schema_version": "1.0",
                "bead_id": OBSERVABILITY_BEAD_ID,
                "runtime_mode": "hardened",
                "level": "warn",
                "api_family": "membrane-heal",
                "decision_path": "record",
                "outcome": "repair",
                "healing_action": "ClampSize",
                "escalated": false,
                "details": {"requested": 64, "clamped": 32}
            }),
            json!({
                "timestamp": "2026-04-06T00:00:02.000Z",
                "trace_id": "allocator::metrics::bd-282v::smoke",
                "bead_id": OBSERVABILITY_BEAD_ID,
                "scenario_id": "smoke",
                "decision_id": 0,
                "schema_version": "1.0",
                "level": "info",
                "event": "allocator_metrics_snapshot",
                "controller_id": "malloc_stats.v1",
                "mode": "hardened",
                "api_family": "allocator",
                "symbol": "malloc::stats",
                "decision_path": "allocator::stats::snapshot",
                "decision_action": "observe",
                "outcome": "snapshot",
                "healing_action": Value::Null,
                "errno": 0,
                "latency_ns": 0,
                "allocations_total": 17,
                "frees_total": 11,
                "active_allocations": 6,
                "bytes_allocated": 8192,
                "thread_cache_hits": 14,
                "thread_cache_misses": 6,
                "central_bin_hits": 3,
                "spills_to_central": 1,
                "artifact_refs": ["crates/frankenlibc-abi/src/malloc_abi.rs"]
            }),
            json!({
                "timestamp": "2026-04-06T00:00:03.000Z",
                "trace_id": "runtime_math::decision::0001",
                "bead_id": OBSERVABILITY_BEAD_ID,
                "scenario_id": "smoke",
                "level": "warn",
                "event": "runtime_decision",
                "controller_id": "runtime_math_kernel.v1",
                "decision": "Repair",
                "decision_action": "Repair",
                "decision_path": "runtime_math::repair",
                "healing_action": "ClampSize",
                "decision_id": 3,
                "schema_version": "1.0",
                "mode": "hardened",
                "api_family": "allocator",
                "symbol": "runtime_math::allocator",
                "errno": 0,
                "latency_ns": 250,
                "policy_id": 7,
                "risk_upper_bound_ppm": 420000,
                "evidence_seqno": 1,
                "overload_state": "nominal",
                "degradation_active": false,
                "overload_policy": "pressured-fast",
                "overload_policy_count": 2,
                "pressure_score_milli": 1200,
                "pressure_raw_score_milli": 1200,
                "risk_inputs": {
                    "requested_bytes": 128,
                    "bloom_negative": false,
                    "is_write": true,
                    "contention_hint": 4,
                    "addr_hint": 0,
                    "pressure_epoch": 1,
                    "pressure_transition_count": 1
                },
                "artifact_refs": ["crates/frankenlibc-membrane/src/runtime_math/mod.rs"]
            }),
            json!({
                "timestamp": "2026-04-06T00:00:04.000Z",
                "trace_id": "runtime_math::snapshot::bd-282v::smoke",
                "bead_id": OBSERVABILITY_BEAD_ID,
                "scenario_id": "smoke",
                "decision_id": 0,
                "schema_version": "1.0",
                "level": "info",
                "event": "runtime_snapshot",
                "controller_id": "runtime_math_kernel.v1",
                "mode": "hardened",
                "api_family": "runtime_math",
                "symbol": "runtime_math::kernel",
                "decision_path": "snapshot::state",
                "healing_action": Value::Null,
                "errno": 0,
                "latency_ns": 0,
                "decisions": 5,
                "consistency_faults": 1,
                "pareto_cumulative_regret_milli": 50,
                "pareto_cap_enforcements": 0,
                "pareto_exhausted_families": 0,
                "quarantine_depth": 4096,
                "arena_utilization_ppm": 62451,
                "evidence_seqno": 2,
                "artifact_refs": ["crates/frankenlibc-membrane/src/runtime_math/mod.rs"]
            }),
        ];
        rows.into_iter()
            .map(|row| serde_json::to_string(&row).expect("row must serialize"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn write_test_input(name: &str, contents: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "frankenlibc_observability_dashboard_{}_{}",
            name,
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("input.jsonl");
        std::fs::write(&path, contents).expect("write temp input");
        path
    }

    #[test]
    fn scalar_summary_percentiles_are_deterministic() {
        let summary = summarize_u64s(&[5, 10, 15, 20, 25]);
        assert_eq!(summary.count, 5);
        assert_eq!(summary.min, Some(5));
        assert_eq!(summary.p50, Some(15));
        assert_eq!(summary.p95, Some(25));
        assert_eq!(summary.max, Some(25));
        assert!(summary.mean.is_some_and(|mean| mean > 14.0 && mean < 16.0));
    }

    #[test]
    fn dashboard_aggregates_mixed_streams() {
        let path = write_test_input("aggregate", &format!("{}\nnot-json", test_rows()));
        let report = build_from_paths(&[path]).expect("dashboard should build");

        assert_eq!(report.schema_version, "v1");
        assert_eq!(report.bead, OBSERVABILITY_BEAD_ID);
        assert_eq!(report.summary.total_rows, 7);
        assert_eq!(report.summary.invalid_rows, 1);
        assert_eq!(report.validation.validations_total, 12);
        assert_eq!(report.validation.events_observed, 2);
        assert_eq!(report.validation.by_stage.get("null_check"), Some(&1));
        assert_eq!(report.healing.heals_total, 2);
        assert_eq!(report.healing.by_action.get("ClampSize"), Some(&1));
        assert!(report.allocator.available);
        assert_eq!(report.allocator.allocations_total, Some(17));
        assert_eq!(report.allocator.frees_total, Some(11));
        assert_eq!(report.allocator.active_allocations, Some(6));
        assert_eq!(report.allocator.bytes_allocated, Some(8192));
        assert_eq!(report.allocator.quarantine_depth, Some(4096));
        assert_eq!(report.allocator.arena_utilization_ppm, Some(62451));
        assert_eq!(report.runtime_math.decision_total, 1);
        assert_eq!(report.runtime_math.by_decision.get("Repair"), Some(&1));
        assert_eq!(report.runtime_math.snapshot_decisions, Some(5));
        assert_eq!(report.cache.tls_cache_hits, Some(9));
        assert!(
            report
                .summary
                .available_sections
                .contains(&"allocator".to_string())
        );
        assert!(
            report
                .summary
                .available_sections
                .contains(&"runtime_math".to_string())
        );
        assert!(
            !report.alerts.is_empty(),
            "invalid row should emit an alert"
        );
        assert!(
            report
                .alert_rules
                .iter()
                .any(|rule| rule.alert == "FrankenLibCAllocatorArenaPressure"),
            "alert-rules contract must include allocator pressure"
        );

        let prometheus = report.to_prometheus_text();
        assert!(
            prometheus.contains("frankenlibc_validations_total 12"),
            "prometheus output should include validation gauge"
        );
        assert!(
            prometheus
                .contains("frankenlibc_runtime_decisions_by_decision_total{decision=\"Repair\"} 1"),
            "prometheus output should include runtime decision labels"
        );
        assert!(
            prometheus.contains("frankenlibc_allocator_bytes_allocated 8192"),
            "prometheus output should include allocator byte gauge"
        );

        let statsd = report.to_statsd_text();
        assert!(
            statsd.contains("frankenlibc.healing.action.clampsize:1|c"),
            "statsd output should include healing action counter"
        );
        assert!(
            statsd.contains("frankenlibc.allocator.allocations_total:17|g"),
            "statsd output should include allocator totals"
        );

        let grafana: Value = serde_json::from_str(&report.to_grafana_dashboard_json())
            .expect("grafana template must be valid json");
        assert_eq!(
            grafana["title"].as_str(),
            Some("FrankenLibC Observability Dashboard")
        );
        assert!(
            grafana["panels"]
                .as_array()
                .is_some_and(|panels| panels.len() >= 10),
            "grafana template should contain panel definitions"
        );

        let alert_rules = report.to_alert_rules_yaml();
        assert!(
            alert_rules.contains("FrankenLibCAllocatorArenaPressure"),
            "alert rules yaml should include allocator pressure rule"
        );
    }

    #[test]
    fn capture_bundle_seeds_real_exporters() {
        let out_dir = std::env::temp_dir().join(format!(
            "frankenlibc_observability_capture_unit_{}",
            std::process::id()
        ));
        let bundle = capture_bundle(&out_dir, OBSERVABILITY_BEAD_ID, "seeded", "hardened", true)
            .expect("capture bundle should succeed");

        assert_eq!(bundle.input_paths.len(), 3);
        assert_eq!(bundle.report.bead, OBSERVABILITY_BEAD_ID);
        assert_eq!(bundle.report.summary.invalid_rows, 0);
        assert_eq!(bundle.report.allocator.allocations_total, Some(2));
        assert_eq!(bundle.report.allocator.frees_total, Some(1));
        assert_eq!(bundle.report.allocator.active_allocations, Some(1));
        assert_eq!(bundle.report.allocator.bytes_allocated, Some(256));
        assert!(
            bundle.report.validation.validations_total >= 7,
            "seeded membrane snapshot should report deterministic validations"
        );
        assert!(
            bundle.report.runtime_math.snapshot_decisions.unwrap_or(0)
                >= CAPTURE_RUNTIME_DECISIONS as u64,
            "seeded runtime export should include the snapshot decision count"
        );
        assert!(bundle.output.exists());
        assert!(bundle.prometheus_output.exists());
        assert!(bundle.statsd_output.exists());
        assert!(bundle.grafana_output.exists());
        assert!(bundle.alerts_output.exists());
    }

    #[test]
    fn inspector_joins_deduplicates_and_separates_same_named_families() {
        let rows = [
            json!({
                "run_id": "run_001",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "string",
                "case_id": "edge_null",
                "symbol": "strlen",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "expected_output": "0",
                "actual_output": "0",
                "expected_errno": 0,
                "actual_errno": 0,
                "artifact_refs": ["tests/conformance/fixtures/string.json"],
                "trace_id": "trace::string::edge_null"
            }),
            // Exact duplicate of the first row — must NOT double count!
            json!({
                "run_id": "run_001",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "string",
                "case_id": "edge_null",
                "symbol": "strlen",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "expected_output": "0",
                "actual_output": "0",
                "expected_errno": 0,
                "actual_errno": 0,
                "artifact_refs": ["tests/conformance/fixtures/string.json"],
                "trace_id": "trace::string::edge_null"
            }),
            // Complementary latency + repair record for the same case key
            json!({
                "run_id": "run_001",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "string",
                "case_id": "edge_null",
                "event": "runtime_decision",
                "outcome": "repair",
                "healing_action": "ClampSize",
                "repair_count": 2,
                "repair_cost_ns": 900,
                "latency_ns": 450,
                "trace_id": "trace::string::edge_null::heal"
            }),
            // Same case_id in a DIFFERENT family ("stdio") — must stay separate!
            json!({
                "run_id": "run_001",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "stdio",
                "case_id": "edge_null",
                "symbol": "fputs",
                "evidence_source": "actual_c_execution",
                "outcome": "fail",
                "expected_output": "EOF",
                "actual_output": "0",
                "expected_errno": 9,
                "actual_errno": 9,
                "latency_ns": 1200,
                "artifact_refs": ["tests/integration/fixture_stdio.c"]
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).expect("serialize row"))
        .collect::<Vec<_>>()
        .join("\n");

        let path = write_test_input("inspector_join_dedup", &rows);
        let dataset = load_inspector_dataset(&[path]).expect("load inspector dataset");
        assert_eq!(
            dataset.rows.len(),
            2,
            "same-named cases across families stay separate and duplicate merges"
        );
        assert!(!dataset.mixed_runs);
        assert!(!dataset.mixed_providers);

        let string_row = dataset
            .rows
            .iter()
            .find(|r| r.key.family == "string" && r.key.case_id == "edge_null")
            .expect("string edge_null row");
        assert_eq!(string_row.outcome, InspectorOutcome::Pass);
        assert_eq!(string_row.duplicate_records_merged, 1);
        assert_eq!(string_row.repair_count, 2);
        assert_eq!(string_row.repair_cost_ns, 900);
        assert_eq!(string_row.paired_latency_ns.count, 1);
        assert_eq!(string_row.paired_latency_ns.p50, Some(450));

        let stdio_row = dataset
            .rows
            .iter()
            .find(|r| r.key.family == "stdio" && r.key.case_id == "edge_null")
            .expect("stdio edge_null row");
        assert_eq!(stdio_row.outcome, InspectorOutcome::Fail);
        assert_eq!(
            stdio_row.evidence_source,
            EvidenceSourceKind::ActualCExecution
        );

        let state = InspectorState::new(dataset, 120, 36);
        let summary = state.summary();
        assert_eq!(summary.total_cases, 2);
        assert_eq!(summary.observed_parity_numerator, 1);
        assert_eq!(summary.eligible_parity_denominator, 2);
        assert!(!summary.parity_percentage_disabled);
        assert_eq!(summary.parity_percentage, Some(50.0));
        assert_eq!(summary.total_repairs, 2);
        assert_eq!(summary.total_repair_cost_ns, 900);
    }

    #[test]
    fn inspector_handles_honest_verdict_edge_cases_and_disabled_views() {
        let rows = [
            // 1. Literal SKIP (excluded from denominator, NOT Unknown)
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "math",
                "case_id": "skip_case",
                "evidence_source": "fixture_check",
                "outcome": "skip"
            }),
            // 2. Absent reference (Unknown, NOT Skip, NOT Pass)
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "math",
                "case_id": "missing_ref_case",
                "missing_reference": true,
                "outcome": "pass"
            }),
            // 3. Legacy boolean without provenance -> Unknown
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "math",
                "case_id": "legacy_bool_case",
                "pass": true
            }),
            // 4. RPC with copied text -> Unknown (cannot be treated as Pass)
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "net",
                "case_id": "rpc_copied_case",
                "evidence_source": "rpc_copied_text",
                "copied_rpc_text": true,
                "outcome": "pass"
            }),
            // 5. Expected policy divergence -> separate from Pass/Fail
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "malloc",
                "case_id": "policy_div_case",
                "evidence_source": "expected_policy_divergence",
                "outcome": "expected_policy_divergence"
            }),
            // 6. Stress-only timing -> excluded from paired latency ranking
            json!({
                "run_id": "run_edge",
                "provider": "glibc_2.39",
                "mode": "hardened",
                "family": "malloc",
                "case_id": "stress_case",
                "evidence_source": "fixture_check",
                "outcome": "skip",
                "stress_only": true,
                "latency_ns": 9500
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).expect("serialize row"))
        .collect::<Vec<_>>()
        .join("\n");

        let path = write_test_input("inspector_edge_zero_denom", &rows);
        let dataset = load_inspector_dataset(&[path]).expect("load zero-denom dataset");
        let state = InspectorState::new(dataset, 120, 36);
        let summary = state.summary();

        assert_eq!(summary.pass_count, 0);
        assert_eq!(summary.fail_count, 0);
        assert_eq!(summary.skip_count, 2);
        assert_eq!(summary.expected_policy_divergence_count, 1);
        assert_eq!(summary.unknown_count, 3);
        assert_eq!(summary.eligible_parity_denominator, 0);
        assert!(summary.parity_percentage_disabled);
        assert_eq!(summary.parity_percentage, None);
        assert!(
            summary
                .parity_disable_reasons
                .contains(&"zero_eligible_observations".to_string())
        );
        assert_eq!(summary.paired_latency_eligible_cases, 0);
        assert_eq!(summary.stress_only_latency_cases, 1);
        assert!(summary.latency_ranking_disabled);
        assert!(
            summary
                .latency_disable_reasons
                .contains(&"stress_only_excluded_from_paired_ranking".to_string())
        );

        // Mismatched errno under matching output must override raw "pass" to Fail!
        let errno_rows = [
            json!({
                "run_id": "run_errno",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "stdlib",
                "case_id": "strtol_overflow",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "expected_output": "9223372036854775807",
                "actual_output": "9223372036854775807",
                "expected_errno": 34,
                "actual_errno": 0
            }),
            json!({
                "run_id": "run_errno",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "stdlib",
                "case_id": "strtol_valid",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "expected_output": "42",
                "actual_output": "42",
                "expected_errno": 0,
                "actual_errno": 0
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).expect("serialize"))
        .collect::<Vec<_>>()
        .join("\n");
        let errno_path = write_test_input("inspector_errno_mismatch", &errno_rows);
        let errno_ds = load_inspector_dataset(&[errno_path]).expect("load errno ds");
        let errno_state = InspectorState::new(errno_ds, 120, 36);
        let errno_sum = errno_state.summary();
        assert_eq!(errno_sum.pass_count, 1);
        assert_eq!(errno_sum.fail_count, 1);
        assert_eq!(errno_sum.parity_percentage, Some(50.0));
        let top = errno_state.selected_row().expect("fail sorted first");
        assert_eq!(top.key.case_id, "strtol_overflow");
        assert_eq!(top.outcome, InspectorOutcome::Fail);
        assert!(
            top.diagnostic_notes
                .contains(&"errno_mismatch_under_matching_output".to_string())
        );

        // Mixed run IDs + mixed providers + stale run disable misleading aggregates while preserving rows
        let mixed_rows = [
            json!({
                "run_id": "run_A",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "string",
                "case_id": "c1",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "latency_ns": 100
            }),
            json!({
                "run_id": "run_B",
                "provider": "musl_1.2",
                "mode": "strict",
                "family": "string",
                "case_id": "c2",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "latency_ns": 200,
                "stale": true
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).expect("serialize"))
        .collect::<Vec<_>>()
        .join("\n");
        let mixed_path = write_test_input("inspector_mixed_stale", &mixed_rows);
        let mixed_ds = load_inspector_dataset(&[mixed_path]).expect("load mixed ds");
        assert!(mixed_ds.mixed_runs);
        assert!(mixed_ds.mixed_providers);
        assert!(mixed_ds.stale_runs_present);
        let mixed_state = InspectorState::new(mixed_ds, 120, 36);
        let mixed_sum = mixed_state.summary();
        assert!(mixed_sum.parity_percentage_disabled);
        assert_eq!(mixed_sum.parity_percentage, None);
        assert!(
            mixed_sum
                .parity_disable_reasons
                .contains(&"mixed_run_ids".to_string())
        );
        assert!(
            mixed_sum
                .parity_disable_reasons
                .contains(&"mixed_providers".to_string())
        );
        assert!(
            mixed_sum
                .parity_disable_reasons
                .contains(&"stale_run_present".to_string())
        );
        assert!(mixed_sum.latency_ranking_disabled);
        assert_eq!(
            mixed_state.filtered_rows().len(),
            2,
            "raw rows stay inspectable"
        );
    }

    #[test]
    fn inspector_redacts_secrets_pointers_handles_truncation_and_renders_narrow_wide() {
        let valid_row = json!({
            "run_id": "run_vis",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "uaf_heal",
            "symbol": "free",
            "evidence_source": "actual_c_execution",
            "outcome": "fail",
            "expected_output": "ptr=0x7fffdeadbeef00 token=topsecret99",
            "actual_output": "ptr=0x555512345678 Authorization: Bearer secretjwt123",
            "expected_errno": 0,
            "actual_errno": 22,
            "latency_ns": 880,
            "healing_action": "QuarantineFree",
            "repair_count": 3,
            "repair_cost_ns": 2640,
            "artifact_refs": ["target/conformance/healing_oracle.current.v1.json"],
            "trace_id": "trace::0x7fffdeadbeef00::secret=hunter2"
        });
        let pass_row = json!({
            "run_id": "run_vis",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "memcpy_ok",
            "symbol": "memcpy",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "abc",
            "actual_output": "abc",
            "latency_ns": 120,
            "artifact_refs": ["tests/conformance/fixtures/string.json"]
        });
        let content = format!(
            "{}\n{}\n{{\"run_id\":\"truncated_half_line",
            serde_json::to_string(&valid_row).expect("ser"),
            serde_json::to_string(&pass_row).expect("ser")
        );
        let path = write_test_input("inspector_redact_trunc", &content);
        let dataset = load_inspector_dataset(&[path]).expect("load with truncated tail");
        assert_eq!(dataset.invalid_or_truncated_lines, 1);
        assert_eq!(dataset.truncated_diagnostics.len(), 1);

        let mut state = InspectorState::new(dataset, 60, 16);
        let initial_id = state.selected_row().map(|r| r.key.compact_id());
        state.apply_key_sequence("d");
        let diff_text = state.selected_diff_text();
        assert!(!diff_text.contains("0x7fffdeadbeef00"));
        assert!(!diff_text.contains("0x555512345678"));
        assert!(!diff_text.contains("topsecret99"));
        assert!(!diff_text.contains("secretjwt123"));
        assert!(!diff_text.contains("hunter2"));
        assert!(diff_text.contains("0x[REDACTED_PTR]"));
        assert!(diff_text.contains("[REDACTED]"));

        // Narrow 60x16 and wide 120x36 plain renders contain ZERO ANSI escapes
        let narrow_plain = render_inspector_plain(&state);
        assert!(!narrow_plain.contains('\x1b'));
        assert!(narrow_plain.contains("[60x16]"));
        assert!(narrow_plain.contains("Truncated/Malformed Diagnostics (1)"));

        state.apply_key_sequence("j,s,resize:120x36");
        let after_nav_id = state.selected_row().map(|r| r.key.compact_id());
        assert_ne!(
            initial_id, after_nav_id,
            "navigation + sort must change inspected case"
        );
        let wide_plain = render_inspector_plain(&state);
        assert!(!wide_plain.contains('\x1b'));
        assert!(wide_plain.contains("[120x36]"));

        #[cfg(feature = "frankentui-ui")]
        {
            let wide_ftui_a = render_inspector_ftui(&state, false);
            let wide_ftui_b = render_inspector_ftui(&state, false);
            assert_eq!(
                wide_ftui_a, wide_ftui_b,
                "ftui text snapshot must be deterministic"
            );
            assert!(
                !wide_ftui_a.contains('\x1b'),
                "non-ansi ftui render must omit escapes"
            );
            assert!(wide_ftui_a.contains("FrankenLibC Inspector [120x36]"));

            let ansi_ftui = render_inspector_ftui(&state, true);
            assert!(
                ansi_ftui.contains('\x1b'),
                "ansi ftui render must include styling escapes"
            );

            state.apply(InspectorCommand::Resize {
                width: 60,
                height: 16,
            });
            let narrow_ftui = render_inspector_ftui(&state, false);
            assert!(!narrow_ftui.contains('\x1b'));
            assert!(narrow_ftui.contains("FrankenLibC Inspector [60x16]"));
            assert!(
                narrow_ftui.lines().count() <= 16,
                "60x16 ftui render must not exceed terminal height (got {} lines)",
                narrow_ftui.lines().count()
            );

            state.apply(InspectorCommand::Resize {
                width: 40,
                height: 12,
            });
            let min_ftui = render_inspector_ftui(&state, false);
            assert!(!min_ftui.contains('\x1b'));
            assert!(min_ftui.contains("[40x12]"));
            assert!(
                min_ftui.lines().count() <= 12,
                "40x12 ftui render must not exceed terminal height (got {} lines)",
                min_ftui.lines().count()
            );
        }

        // Verify Authorization: Bearer/Basic scheme redaction never leaks the token
        let auth_redacted = redact_inspector_text(
            "hdr Authorization: Bearer my_secret_jwt_42; Authorization: Basic dXNlcjpwYXNz",
        );
        assert!(!auth_redacted.contains("my_secret_jwt_42"));
        assert!(!auth_redacted.contains("dXNlcjpwYXNz"));
        assert!(auth_redacted.contains("Authorization: Bearer [REDACTED]"));
        assert!(auth_redacted.contains("Authorization: Basic [REDACTED]"));

        // Cross-row output mismatch (expected in row 1, mismatched actual in row 2) must override Pass
        let cross_rows = [
            json!({
                "run_id": "run_x",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "string",
                "case_id": "split_case",
                "evidence_source": "independent_reference",
                "outcome": "pass",
                "expected_output": "expected_a"
            }),
            json!({
                "run_id": "run_x",
                "provider": "glibc_2.39",
                "mode": "strict",
                "family": "string",
                "case_id": "split_case",
                "outcome": "pass",
                "actual_output": "different_b"
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).expect("ser"))
        .collect::<Vec<_>>()
        .join("\n");
        let cross_path = write_test_input("inspector_cross_output_mismatch", &cross_rows);
        let cross_ds = load_inspector_dataset(&[cross_path]).expect("load cross");
        assert_eq!(cross_ds.rows.len(), 1);
        assert_eq!(cross_ds.rows[0].outcome, InspectorOutcome::Fail);
        assert!(
            cross_ds.rows[0]
                .diagnostic_notes
                .contains(&"output_mismatch_overrode_pass".to_string())
        );
    }
}
