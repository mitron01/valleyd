//! Isolated Prometheus metrics registry built on `metrics` + `metrics-exporter-prometheus`
//! (`FR-09.1`).
//!
//! Uses a local [`PrometheusRecorder`] per [`ApiMetrics`] instance (invoked via
//! [`metrics::with_local_recorder`]) rather than mutating a process-wide global recorder, keeping
//! unit and parallel integration tests completely deterministic and interference-free.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use metrics::{counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};
use valleyd_plugin::PluginManager;
use valleyd_world::World;

use crate::error::ApiError;

/// Prometheus metric name for server ticks per second.
pub const METRIC_TPS: &str = "valleyd_tps";
/// Prometheus metric name for server tick duration in seconds (p50/p95/p99 quantiles).
pub const METRIC_TICK_DURATION_SECONDS: &str = "valleyd_tick_duration_seconds";
/// Prometheus metric name for active in-world players.
pub const METRIC_PLAYERS_ONLINE: &str = "valleyd_players_online";
/// Prometheus metric name for active pre-join lobby sessions.
pub const METRIC_LOBBY_SESSIONS: &str = "valleyd_lobby_sessions";
/// Prometheus metric name for cumulative AOI broadcast bytes.
pub const METRIC_AOI_BROADCAST_BYTES_TOTAL: &str = "valleyd_aoi_broadcast_bytes_total";
/// Prometheus metric name for cumulative Lidgren transport retransmits.
pub const METRIC_LIDGREN_RETRANSMITS_TOTAL: &str = "valleyd_lidgren_retransmits_total";
/// Prometheus metric name for cumulative plugin errors (labeled by `plugin_id`).
pub const METRIC_PLUGIN_ERRORS_TOTAL: &str = "valleyd_plugin_errors_total";
/// Prometheus metric name for database save duration in seconds (p50/p95/p99 quantiles).
pub const METRIC_DB_SAVE_DURATION_SECONDS: &str = "valleyd_db_save_duration_seconds";
/// Prometheus metric name for Control API HTTP requests.
pub const METRIC_API_REQUESTS_TOTAL: &str = "valleyd_api_requests_total";
/// Prometheus metric name for active Control API WebSocket connections.
pub const METRIC_API_WS_CONNECTIONS: &str = "valleyd_api_ws_connections";
/// Prometheus metric name for Control API authentication/authorization failures.
pub const METRIC_API_AUTH_FAILURES_TOTAL: &str = "valleyd_api_auth_failures_total";

/// Prometheus content-type header value (`text/plain; version=0.0.4; charset=utf-8`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Default)]
struct SyncWatermarks {
    plugin_errors: BTreeMap<String, u64>,
}

/// Number of `sync_from_world_and_plugins` calls between periodic histogram upkeep passes.
/// Prevents unbounded `AtomicBucket` memory growth when `/metrics` is not scraped frequently.
const UPKEEP_SYNC_STRIDE: u64 = 64;

/// Isolated Prometheus metrics recorder & exporter for `valleyd-api`.
#[derive(Clone)]
pub struct ApiMetrics {
    recorder: Arc<PrometheusRecorder>,
    handle: PrometheusHandle,
    watermarks: Arc<Mutex<SyncWatermarks>>,
    sync_calls: Arc<AtomicU64>,
    upkeep_runs: Arc<AtomicU64>,
}

impl fmt::Debug for ApiMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiMetrics").finish_non_exhaustive()
    }
}

impl ApiMetrics {
    /// Creates a new isolated [`ApiMetrics`] instance with `p50`/`p95`/`p99` quantiles and
    /// pre-registered core metric descriptions.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::MetricsInit`] if `PrometheusBuilder` quantile configuration fails.
    pub fn new() -> Result<Self, ApiError> {
        let recorder = PrometheusBuilder::new()
            .set_quantiles(&[0.5, 0.95, 0.99])
            .map_err(|err| ApiError::MetricsInit(err.to_string()))?
            .build_recorder();
        let handle = recorder.handle();
        let instance = Self {
            recorder: Arc::new(recorder),
            handle,
            watermarks: Arc::new(Mutex::new(SyncWatermarks::default())),
            sync_calls: Arc::new(AtomicU64::new(0)),
            upkeep_runs: Arc::new(AtomicU64::new(0)),
        };
        instance.register_descriptions_and_baselines();
        Ok(instance)
    }

    /// Returns a shared handle to the underlying [`PrometheusRecorder`] for callers that also want
    /// to emit custom `metrics` macros into this recorder via [`metrics::with_local_recorder`].
    #[must_use]
    pub fn recorder(&self) -> Arc<PrometheusRecorder> {
        Arc::clone(&self.recorder)
    }

    /// Updates the current server TPS gauge.
    pub fn set_tps(&self, tps: f64) {
        let clamped = if tps.is_finite() && tps >= 0.0 {
            tps
        } else {
            0.0
        };
        self.with_recorder(|| {
            gauge!(METRIC_TPS).set(clamped);
        });
    }

    /// Records a single game-loop tick duration sample in seconds.
    pub fn record_tick_duration_seconds(&self, seconds: f64) {
        if seconds.is_finite() && seconds >= 0.0 {
            self.with_recorder(|| {
                histogram!(METRIC_TICK_DURATION_SECONDS).record(seconds);
            });
        }
    }

    /// Sets the number of active in-world online players.
    pub fn set_players_online(&self, count: usize) {
        let value = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
        self.with_recorder(|| {
            gauge!(METRIC_PLAYERS_ONLINE).set(value);
        });
    }

    /// Sets the number of pre-join lobby sessions.
    pub fn set_lobby_sessions(&self, count: usize) {
        let value = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
        self.with_recorder(|| {
            gauge!(METRIC_LOBBY_SESSIONS).set(value);
        });
    }

    /// Increments the cumulative AOI broadcast byte counter.
    pub fn add_aoi_broadcast_bytes(&self, bytes: u64) {
        self.with_recorder(|| {
            counter!(METRIC_AOI_BROADCAST_BYTES_TOTAL).increment(bytes);
        });
    }

    /// Increments the cumulative Lidgren retransmission counter.
    pub fn add_lidgren_retransmits(&self, count: u64) {
        self.with_recorder(|| {
            counter!(METRIC_LIDGREN_RETRANSMITS_TOTAL).increment(count);
        });
    }

    /// Increments the cumulative error counter for `plugin_id`.
    pub fn add_plugin_errors(&self, plugin_id: &str, count: u64) {
        let plugin = plugin_id.to_owned();
        self.with_recorder(|| {
            counter!(METRIC_PLUGIN_ERRORS_TOTAL, "plugin_id" => plugin).increment(count);
        });
    }

    /// Records a single database save duration sample in seconds.
    pub fn record_db_save_duration_seconds(&self, seconds: f64) {
        if seconds.is_finite() && seconds >= 0.0 {
            self.with_recorder(|| {
                histogram!(METRIC_DB_SAVE_DURATION_SECONDS).record(seconds);
            });
        }
    }

    /// Records an API HTTP request labeled by normalized HTTP method, matched route template, and
    /// status code (prevents unbounded label cardinality from arbitrary HTTP methods/paths).
    pub fn record_api_request(&self, method: &str, path: &str, status: u16) {
        let normalized_method = match method {
            "GET" => "GET",
            "POST" => "POST",
            "PUT" => "PUT",
            "PATCH" => "PATCH",
            "DELETE" => "DELETE",
            "HEAD" => "HEAD",
            "OPTIONS" => "OPTIONS",
            _ => "OTHER",
        };
        let path = path.to_owned();
        let status = status.to_string();
        self.with_recorder(|| {
            counter!(
                METRIC_API_REQUESTS_TOTAL,
                "method" => normalized_method,
                "path" => path,
                "status" => status
            )
            .increment(1);
        });
    }

    /// Sets the current active WebSocket connection gauge.
    pub fn set_ws_connections(&self, count: usize) {
        let value = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
        self.with_recorder(|| {
            gauge!(METRIC_API_WS_CONNECTIONS).set(value);
        });
    }

    /// Increments the Control API authentication/authorization failure counter.
    pub fn record_auth_failure(&self, reason: &'static str) {
        self.with_recorder(|| {
            counter!(METRIC_API_AUTH_FAILURES_TOTAL, "reason" => reason).increment(1);
        });
    }

    /// Synchronizes world player counts and per-plugin error deltas into Prometheus without
    /// double-counting across repeated calls.
    pub fn sync_from_world_and_plugins(
        &self,
        world: &World,
        plugins: &PluginManager,
        tps: f64,
        tick_duration_seconds: f64,
    ) {
        self.set_tps(tps);
        self.record_tick_duration_seconds(tick_duration_seconds);
        self.set_players_online(world.online_player_count());
        self.set_lobby_sessions(world.lobby_session_count());

        if let Ok(mut marks) = self.watermarks.lock() {
            for manifest in plugins.plugin_manifests() {
                if let Some(telemetry) = plugins.plugin_telemetry(&manifest.id) {
                    let total_errors = telemetry
                        .event_errors
                        .saturating_add(telemetry.command_errors)
                        .saturating_add(telemetry.scheduler_errors)
                        .saturating_add(telemetry.channel_errors)
                        .saturating_add(telemetry.lifecycle_errors)
                        .saturating_add(telemetry.monitor_violations);
                    let prev = marks.plugin_errors.get(&manifest.id).copied().unwrap_or(0);
                    let delta = total_errors.saturating_sub(prev);
                    if delta > 0 {
                        marks
                            .plugin_errors
                            .insert(manifest.id.clone(), total_errors);
                        self.add_plugin_errors(&manifest.id, delta);
                    }
                }
            }
        }

        let calls = self
            .sync_calls
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if calls.is_multiple_of(UPKEEP_SYNC_STRIDE) {
            self.run_upkeep();
        }
    }

    /// Runs exporter upkeep to drain and compact buffered histogram samples even when `/metrics`
    /// is not actively scraped.
    pub fn run_upkeep(&self) {
        self.handle.run_upkeep();
        self.upkeep_runs.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the total number of exporter upkeep passes executed so far.
    #[must_use]
    pub fn upkeep_runs(&self) -> u64 {
        self.upkeep_runs.load(Ordering::Relaxed)
    }

    /// Runs exporter upkeep and renders the current snapshot in Prometheus text exposition format.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        self.run_upkeep();
        self.handle.render()
    }

    fn with_recorder<F: FnOnce()>(&self, f: F) {
        metrics::with_local_recorder(&*self.recorder, f);
    }

    fn register_descriptions_and_baselines(&self) {
        self.with_recorder(|| {
            describe_gauge!(METRIC_TPS, "Current authoritative server ticks per second.");
            describe_histogram!(
                METRIC_TICK_DURATION_SECONDS,
                "Game-loop tick duration in seconds (summary quantiles p50/p95/p99)."
            );
            describe_gauge!(
                METRIC_PLAYERS_ONLINE,
                "Current number of active in-world online players."
            );
            describe_gauge!(
                METRIC_LOBBY_SESSIONS,
                "Current number of pre-join lobby sessions."
            );
            describe_counter!(
                METRIC_AOI_BROADCAST_BYTES_TOTAL,
                "Cumulative bytes broadcast to AOI recipients."
            );
            describe_counter!(
                METRIC_LIDGREN_RETRANSMITS_TOTAL,
                "Cumulative Lidgren ReliableOrdered retransmissions."
            );
            describe_counter!(
                METRIC_PLUGIN_ERRORS_TOTAL,
                "Cumulative isolated plugin errors per plugin_id."
            );
            describe_histogram!(
                METRIC_DB_SAVE_DURATION_SECONDS,
                "Database world snapshot save duration in seconds."
            );
            describe_counter!(
                METRIC_API_REQUESTS_TOTAL,
                "Total Control API HTTP requests served."
            );
            describe_gauge!(
                METRIC_API_WS_CONNECTIONS,
                "Current active Control API WebSocket connections."
            );
            describe_counter!(
                METRIC_API_AUTH_FAILURES_TOTAL,
                "Total Control API authentication and authorization failures."
            );

            // Emit zero baselines so initial `/metrics` scrapes always expose core metric families.
            gauge!(METRIC_TPS).set(0.0);
            gauge!(METRIC_PLAYERS_ONLINE).set(0.0);
            gauge!(METRIC_LOBBY_SESSIONS).set(0.0);
            counter!(METRIC_AOI_BROADCAST_BYTES_TOTAL).absolute(0);
            counter!(METRIC_LIDGREN_RETRANSMITS_TOTAL).absolute(0);
            gauge!(METRIC_API_WS_CONNECTIONS).set(0.0);
        });
    }
}
