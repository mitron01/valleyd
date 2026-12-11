//! CLI entry point for `valleyd-proxy`: local Lidgren MITM recorder, `.vcap` inspector, and replayer.

use std::io::{self, Write};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tracing_subscriber::EnvFilter;
use valleyd_proxy::cli::{Cli, Command, default_capture_path};
use valleyd_proxy::inspector::{
    InspectOptions, format_report_json, format_report_text, inspect_file,
};
use valleyd_proxy::recorder::{ProxyRecorder, RecorderConfig};
use valleyd_proxy::replayer::{ReplayConfig, replay_file};

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Command::Record(args) => {
            let output_path = args.out.unwrap_or_else(default_capture_path);
            let recorder = ProxyRecorder::bind(RecorderConfig {
                listen_addr: args.listen,
                upstream_addr: args.upstream,
                output_path,
                max_sessions: args.max_sessions,
                session_idle_timeout: Duration::from_secs(args.session_idle_timeout_secs),
                game_version: Some(sdv_protocol::TARGET_GAME_VERSION.to_owned()),
                notes: args.notes,
            })
            .await?;

            let summary = recorder.run_until(shutdown_signal()).await?;
            let mut stdout = io::stdout().lock();
            writeln!(
                stdout,
                "Recorded {} packets (C2S: {}, S2C: {}, {} bytes, {} sessions) -> {}",
                summary.total_records,
                summary.c2s_records,
                summary.s2c_records,
                summary.total_bytes,
                summary.sessions_created,
                summary.output_path.display()
            )?;
        }
        Command::Inspect(args) => {
            let options = InspectOptions {
                direction: args.direction,
                limit: args.limit,
                full_hex: args.hex,
                allow_truncated: args.allow_truncated,
            };
            let report = inspect_file(&args.input, &options)?;
            let mut stdout = io::stdout().lock();
            if args.json {
                format_report_json(&report, &mut stdout)?;
            } else {
                format_report_text(&report, &mut stdout)?;
            }
        }
        Command::Replay(args) => {
            let summary = replay_file(
                &args.input,
                ReplayConfig {
                    target: args.target,
                    bind_addr: args.bind,
                    direction: args.direction.into(),
                    speed: args.speed,
                    no_delay: args.no_delay,
                    max_delay: args.max_delay_ms.map(Duration::from_millis),
                },
            )
            .await?;

            let mut stdout = io::stdout().lock();
            if args.json {
                serde_json::to_writer_pretty(&mut stdout, &summary)
                    .context("serialize replay summary as JSON")?;
                writeln!(stdout)?;
            } else {
                writeln!(
                    stdout,
                    "Replayed {} packets ({} skipped, {} bytes) -> {}",
                    summary.packets_sent,
                    summary.packets_skipped,
                    summary.bytes_sent,
                    summary.target
                )?;
            }
        }
    }

    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter)
        .try_init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
