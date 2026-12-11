//! Structured `tracing` subscriber initialization (`text` and `json` formats, `FR-10.3`) and
//! non-blocking log-forwarding layer into `valleyd-api` WebSocket [`StreamHub`] (`FR-09.1`).

use std::cell::Cell;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tracing::Subscriber;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};
use valleyd_api::{StreamEvent, StreamHub};

use crate::config::{LogFormat, LoggingSection};

static LOG_SINKS: OnceLock<RwLock<Vec<(u64, StreamHub)>>> = OnceLock::new();
static NEXT_LOG_SINK_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static IN_STREAM_LOG_EMIT: Cell<bool> = const { Cell::new(false) };
}

fn log_sinks() -> &'static RwLock<Vec<(u64, StreamHub)>> {
    LOG_SINKS.get_or_init(|| RwLock::new(Vec::new()))
}

/// RAII guard keeping a Control API [`StreamHub`] subscribed to live `tracing` log events.
///
/// Automatically detaches the sink when dropped so stopped servers and parallel tests never leak
/// log fan-out entries.
#[derive(Debug)]
pub struct LogStreamRegistration {
    id: u64,
}

impl Drop for LogStreamRegistration {
    fn drop(&mut self) {
        if let Ok(mut sinks) = log_sinks().write() {
            sinks.retain(|(id, _)| *id != self.id);
        }
    }
}

/// Registers `hub` to receive live [`StreamEvent::Log`] entries from the process-wide `tracing`
/// subscriber. Drop the returned [`LogStreamRegistration`] to detach.
///
/// Note: `StreamLogLayer` operates on the global `tracing` subscriber (designed for a single
/// `RunningServer` per OS process; multi-instance test suites should isolate each test in its own
/// process, e.g. via `cargo nextest`).
#[must_use]
pub fn register_log_stream_sink(hub: StreamHub) -> LogStreamRegistration {
    let id = NEXT_LOG_SINK_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut sinks) = log_sinks().write() {
        sinks.push((id, hub));
    }
    LogStreamRegistration { id }
}

/// Initializes the process-wide `tracing` subscriber writing to `stderr` (`FR-10.3`) and
/// forwarding filtered events non-blockingly to any registered Control API WebSocket
/// [`StreamHub`] sinks (`FR-09.1`).
///
/// Precedence for filtering directives: `RUST_LOG` environment variable overrides
/// `logging.level` from `server.toml` / `VALLEYD_LOG_LEVEL`. If `RUST_LOG` is set but invalid,
/// returns an explicit error instead of silently falling back. Safe to call multiple times: if a
/// global subscriber is already installed, logs a debug notice and keeps the active subscriber
/// (note that WebSocket `logs` delivery requires `init_logging` to be the installed subscriber).
///
/// # Errors
///
/// Returns an error if `RUST_LOG` (when set) or `logging.level` is not a valid `EnvFilter`
/// directive.
pub fn init_logging(logging: &LoggingSection) -> Result<()> {
    let filter = build_env_filter(std::env::var("RUST_LOG").ok().as_deref(), &logging.level)?;

    let installed = match logging.format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(io::stderr))
            .with(StreamLogLayer)
            .try_init(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(io::stderr),
            )
            .with(StreamLogLayer)
            .try_init(),
    };
    if let Err(err) = installed {
        tracing::debug!(
            error = %err,
            "global tracing subscriber already initialized; keeping existing subscriber"
        );
    }
    Ok(())
}

/// Builds a validated [`EnvFilter`] preferring an explicit non-empty `rust_log` over
/// `config_level`.
///
/// # Errors
///
/// Returns an error if the chosen filter directive is malformed.
pub fn build_env_filter(rust_log: Option<&str>, config_level: &str) -> Result<EnvFilter> {
    if let Some(raw) = rust_log.filter(|s| !s.trim().is_empty()) {
        return EnvFilter::try_new(raw)
            .with_context(|| format!("invalid RUST_LOG filter directive `{raw}`"));
    }
    EnvFilter::try_new(config_level)
        .with_context(|| format!("invalid logging.level filter directive `{config_level}`"))
}

struct StreamLogLayer;

impl<S: Subscriber> Layer<S> for StreamLogLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: LayerContext<'_, S>) {
        // Re-entrancy guard prevents recursive log fan-out if any downstream hook logs.
        let already_in = IN_STREAM_LOG_EMIT.with(|flag| {
            if flag.get() {
                true
            } else {
                flag.set(true);
                false
            }
        });
        if already_in {
            return;
        }
        let _reset = ReentrancyReset;

        let active_hubs: Vec<StreamHub> = match log_sinks().read() {
            Ok(sinks) if !sinks.is_empty() => sinks
                .iter()
                .filter(|(_, hub)| hub.subscriber_count() > 0)
                .map(|(_, hub)| hub.clone())
                .collect(),
            _ => return,
        };
        if active_hubs.is_empty() {
            return;
        }

        let meta = event.metadata();
        let mut visitor = LogMessageVisitor::default();
        event.record(&mut visitor);
        let message = visitor.into_message();
        let level = meta.level().as_str().to_ascii_lowercase();
        let target = meta.target().to_owned();
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

        for hub in active_hubs {
            hub.publish(StreamEvent::Log {
                timestamp_ms,
                level: level.clone(),
                target: target.clone(),
                message: message.clone(),
            });
        }
    }
}

struct ReentrancyReset;

impl Drop for ReentrancyReset {
    fn drop(&mut self) {
        IN_STREAM_LOG_EMIT.with(|flag| flag.set(false));
    }
}

#[derive(Default)]
struct LogMessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl LogMessageVisitor {
    fn into_message(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} ({})", self.fields.join(", ")),
            (None, false) => self.fields.join(", "),
            (None, true) => String::new(),
        }
    }
}

impl Visit for LogMessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }
}
