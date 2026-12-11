//! Inspection and formatting of `.vcap` traffic capture streams.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use sdv_protocol::capture::{
    CaptureAnnotation, CaptureError, CaptureReader, CaptureRecord, Direction, SessionMetadata,
};
use serde::{Deserialize, Serialize};

use crate::analyzer::{
    AnalyzedDatagram, FrameDetail, analyze_datagram, hex_preview, summarize_frame,
};
use crate::cli::DirectionFilter;

const RECORD_HEX_PREVIEW_BYTES: usize = 24;

/// Configuration options controlling `.vcap` inspection output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectOptions {
    /// Direction filter for detailed record entries.
    pub direction: DirectionFilter,
    /// Optional maximum number of detailed records returned in the report.
    pub limit: Option<usize>,
    /// Include full hex payload dumps instead of short previews.
    pub full_hex: bool,
    /// Tolerate a truncated trailing record (for captures interrupted by `SIGKILL`).
    pub allow_truncated: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            direction: DirectionFilter::All,
            limit: None,
            full_hex: false,
            allow_truncated: false,
        }
    }
}

/// Aggregate session statistics computed across an entire `.vcap` stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    /// Total valid records read from the stream.
    pub total_records: u64,
    /// Total client-to-server (`C2S`) records.
    pub c2s_records: u64,
    /// Total server-to-client (`S2C`) records.
    pub s2c_records: u64,
    /// Total raw UDP bytes across all records.
    pub total_bytes: u64,
    /// Total raw UDP bytes sent `C2S`.
    pub c2s_bytes: u64,
    /// Total raw UDP bytes sent `S2C`.
    pub s2c_bytes: u64,
    /// Elapsed capture span in microseconds (`last_ts - first_ts`).
    pub duration_micros: u64,
    /// Total decoded Lidgren frames across all datagrams.
    pub total_frames: u64,
    /// Number of datagrams that failed Lidgren framing without crashing.
    pub decode_error_datagrams: u64,
    /// Number of frames whose inner payload failed decoding without crashing.
    pub decode_error_frames: u64,
    /// Number of `Unknown(u8)` frames encountered.
    pub unknown_frames: u64,
    /// Number of fragmented frames (`is_fragment == 1`) encountered.
    pub fragment_frames: u64,
    /// Number of `Acknowledge (134)` frames encountered.
    pub ack_frames: u64,
    /// Number of known library control frames encountered.
    pub control_frames: u64,
    /// Number of non-fragmented user channel frames encountered.
    pub user_frames: u64,
    /// Deterministic counts keyed by canonical `NetMessageType` display label.
    pub message_type_counts: BTreeMap<String, u64>,
    /// Whether reading stopped at a tolerated truncated tail record.
    pub truncated: bool,
}

/// Single inspected `.vcap` record combining stored metadata and live Lidgren analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectedRecord {
    /// Zero-based record index in the `.vcap` stream.
    pub index: u64,
    /// Monotonic microsecond timestamp since session start.
    pub timestamp_micros: u64,
    /// Elapsed microseconds since the preceding record (`0` for record `0`).
    pub delta_micros: u64,
    /// Packet direction (`C2S` or `S2C`).
    pub direction: Direction,
    /// Observed source socket address.
    pub source: SocketAddr,
    /// Observed destination socket address.
    pub destination: SocketAddr,
    /// Raw UDP datagram length in bytes.
    pub datagram_len: usize,
    /// Hex preview (or full hex when `full_hex == true`) of the raw UDP datagram.
    pub datagram_hex: String,
    /// Annotations persisted inside the `.vcap` record.
    pub stored_annotations: Vec<CaptureAnnotation>,
    /// Live Lidgren Gen3 analysis of the raw UDP datagram.
    pub analysis: AnalyzedDatagram,
}

/// Complete inspection report produced for a `.vcap` capture stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectReport {
    /// `.vcap` format version parsed from the file header.
    pub format_version: u16,
    /// Session metadata parsed from the file header.
    pub metadata: SessionMetadata,
    /// Aggregate statistics across the entire capture stream.
    pub stats: CaptureStats,
    /// Detailed inspected records matching filter and limit options.
    pub records: Vec<InspectedRecord>,
}

/// Inspects a `.vcap` stream from any [`Read`] source.
///
/// # Errors
///
/// Returns an error if the `.vcap` header or any record is invalid (unless truncated tail is allowed).
pub fn inspect_reader<R: Read>(reader: R, options: &InspectOptions) -> Result<InspectReport> {
    let mut cap = CaptureReader::new(reader).context("failed to read .vcap header")?;
    let format_version = cap.format_version();
    let metadata = cap.header().clone();

    let mut stats = CaptureStats::default();
    let mut records = Vec::new();
    let mut first_ts: Option<u64> = None;
    let mut prev_ts: Option<u64> = None;

    loop {
        let index = stats.total_records;
        match cap.next_record() {
            Ok(Some(record)) => {
                let first = *first_ts.get_or_insert(record.timestamp_micros);
                let delta_micros = prev_ts.map_or(0, |p| record.timestamp_micros.saturating_sub(p));
                prev_ts = Some(record.timestamp_micros);
                stats.duration_micros = record.timestamp_micros.saturating_sub(first);

                let analysis = analyze_datagram(&record.datagram);
                accumulate_stats(&mut stats, &record, &analysis);

                if matches_direction(options.direction, record.direction)
                    && options.limit.is_none_or(|lim| records.len() < lim)
                {
                    records.push(build_inspected_record(
                        index,
                        delta_micros,
                        record,
                        analysis,
                        options.full_hex,
                    ));
                }
            }
            Ok(None) => break,
            Err(CaptureError::TruncatedRecord { .. }) if options.allow_truncated => {
                stats.truncated = true;
                break;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to decode record #{index}"));
            }
        }
    }

    Ok(InspectReport {
        format_version,
        metadata,
        stats,
        records,
    })
}

/// Opens and inspects a `.vcap` capture file at `path`.
///
/// # Errors
///
/// Returns an error if opening or decoding the file fails.
pub fn inspect_file(path: &Path, options: &InspectOptions) -> Result<InspectReport> {
    let file =
        File::open(path).with_context(|| format!("failed to open capture {}", path.display()))?;
    inspect_reader(BufReader::new(file), options)
}

/// Formats an [`InspectReport`] as human-readable text into `out`.
///
/// # Errors
///
/// Returns an error if writing to `out` fails.
pub fn format_report_text(report: &InspectReport, out: &mut impl Write) -> Result<()> {
    write_header_section(report, out)?;
    write_stats_section(&report.stats, out)?;
    write_records_section(&report.records, out)?;
    Ok(())
}

/// Formats an [`InspectReport`] as pretty-printed JSON into `out`.
///
/// # Errors
///
/// Returns an error if JSON serialization or writing to `out` fails.
pub fn format_report_json(report: &InspectReport, out: &mut impl Write) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, report).context("serialize inspect report as JSON")?;
    writeln!(out)?;
    Ok(())
}

fn matches_direction(filter: DirectionFilter, dir: Direction) -> bool {
    match filter {
        DirectionFilter::All => true,
        DirectionFilter::C2s => dir == Direction::C2S,
        DirectionFilter::S2c => dir == Direction::S2C,
    }
}

fn accumulate_stats(stats: &mut CaptureStats, record: &CaptureRecord, analysis: &AnalyzedDatagram) {
    let dgram_bytes = record.datagram.len() as u64;
    stats.total_records = stats.total_records.saturating_add(1);
    stats.total_bytes = stats.total_bytes.saturating_add(dgram_bytes);
    match record.direction {
        Direction::C2S => {
            stats.c2s_records = stats.c2s_records.saturating_add(1);
            stats.c2s_bytes = stats.c2s_bytes.saturating_add(dgram_bytes);
        }
        Direction::S2C => {
            stats.s2c_records = stats.s2c_records.saturating_add(1);
            stats.s2c_bytes = stats.s2c_bytes.saturating_add(dgram_bytes);
        }
    }

    if analysis.datagram_error.is_some() {
        stats.decode_error_datagrams = stats.decode_error_datagrams.saturating_add(1);
        return;
    }

    for frame in &analysis.frames {
        stats.total_frames = stats.total_frames.saturating_add(1);
        *stats
            .message_type_counts
            .entry(frame.message_type.clone())
            .or_insert(0) += 1;
        match &frame.detail {
            FrameDetail::Acknowledge { .. } => {
                stats.ack_frames = stats.ack_frames.saturating_add(1);
            }
            FrameDetail::Fragment { .. } => {
                stats.fragment_frames = stats.fragment_frames.saturating_add(1);
            }
            FrameDetail::UserData { .. } => {
                stats.user_frames = stats.user_frames.saturating_add(1);
            }
            FrameDetail::Unknown { .. } => {
                stats.unknown_frames = stats.unknown_frames.saturating_add(1);
            }
            FrameDetail::DecodeError { .. } => {
                stats.decode_error_frames = stats.decode_error_frames.saturating_add(1);
            }
            _ => {
                stats.control_frames = stats.control_frames.saturating_add(1);
            }
        }
    }
}

fn build_inspected_record(
    index: u64,
    delta_micros: u64,
    record: CaptureRecord,
    analysis: AnalyzedDatagram,
    full_hex: bool,
) -> InspectedRecord {
    let hex_limit = (!full_hex).then_some(RECORD_HEX_PREVIEW_BYTES);
    let datagram_hex = hex_preview(&record.datagram, hex_limit);
    InspectedRecord {
        index,
        timestamp_micros: record.timestamp_micros,
        delta_micros,
        direction: record.direction,
        source: record.source,
        destination: record.destination,
        datagram_len: record.datagram.len(),
        datagram_hex,
        stored_annotations: record.annotations,
        analysis,
    }
}

fn write_header_section(report: &InspectReport, out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "=== VCAP v{} Capture Report ===",
        report.format_version
    )?;
    if let Some(started) = report.metadata.started_at_unix_micros {
        writeln!(out, "Started (unix us): {started}")?;
    }
    if let Some(listen) = report.metadata.listen_addr {
        writeln!(out, "Listen:            {listen}")?;
    }
    if let Some(upstream) = report.metadata.upstream_addr {
        writeln!(out, "Upstream:          {upstream}")?;
    }
    if let Some(ver) = &report.metadata.game_version {
        writeln!(out, "Game version:      {ver}")?;
    }
    if let Some(notes) = &report.metadata.notes {
        writeln!(out, "Notes:             {notes}")?;
    }
    Ok(())
}

fn write_stats_section(stats: &CaptureStats, out: &mut impl Write) -> Result<()> {
    let duration_ms = (stats.duration_micros as f64) / 1000.0;
    writeln!(
        out,
        "Records: {} (C2S: {}, S2C: {}) | Bytes: {} (C2S: {}, S2C: {}) | Span: {duration_ms:.2} ms",
        stats.total_records,
        stats.c2s_records,
        stats.s2c_records,
        stats.total_bytes,
        stats.c2s_bytes,
        stats.s2c_bytes
    )?;
    writeln!(
        out,
        "Frames:  {} (control: {}, ack: {}, fragment: {}, user: {}, unknown: {}, decode_err: {}) | Datagram errors: {}",
        stats.total_frames,
        stats.control_frames,
        stats.ack_frames,
        stats.fragment_frames,
        stats.user_frames,
        stats.unknown_frames,
        stats.decode_error_frames,
        stats.decode_error_datagrams
    )?;
    if stats.truncated {
        writeln!(
            out,
            "Warning: capture tail was truncated and tolerated (--allow-truncated)"
        )?;
    }
    if !stats.message_type_counts.is_empty() {
        writeln!(out, "Message types:")?;
        for (label, count) in &stats.message_type_counts {
            writeln!(out, "  - {label}: {count}")?;
        }
    }
    Ok(())
}

fn write_records_section(records: &[InspectedRecord], out: &mut impl Write) -> Result<()> {
    writeln!(out, "--- Records ({}) ---", records.len())?;
    for rec in records {
        let ts_ms = (rec.timestamp_micros as f64) / 1000.0;
        let delta_ms = (rec.delta_micros as f64) / 1000.0;
        writeln!(
            out,
            "#{:05} {:>9.3}ms (+{:>7.3}ms) {} {} -> {} [{}B] hex={}",
            rec.index,
            ts_ms,
            delta_ms,
            rec.direction,
            rec.source,
            rec.destination,
            rec.datagram_len,
            rec.datagram_hex
        )?;
        if let Some(err) = &rec.analysis.datagram_error {
            writeln!(out, "    ! datagram_error: {err}")?;
        } else {
            for (idx, frame) in rec.analysis.frames.iter().enumerate() {
                writeln!(out, "    [{idx}] {}", summarize_frame(frame))?;
            }
        }
    }
    Ok(())
}
