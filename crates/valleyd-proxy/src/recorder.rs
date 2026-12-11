//! Transparent lossless UDP MITM recorder writing `.vcap` capture files.

use std::collections::HashMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::{BufWriter, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use sdv_protocol::capture::{
    CaptureError, CaptureRecord, CaptureWriter, Direction, SessionMetadata,
};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::analyzer::{AnalyzedDatagram, analyze_datagram, annotations_for_record};

/// Default maximum number of concurrent client UDP sessions tracked by [`ProxyRecorder`].
pub const DEFAULT_MAX_SESSIONS: usize = 64;

/// Default idle timeout before evicting an inactive client UDP session.
pub const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Receive buffer sized to the maximum 16-bit UDP payload (`65_535` bytes) so IPv4 and IPv6
/// datagrams are never truncated or fail with `WSAEMSGSIZE`.
const UDP_RECV_BUF_LEN: usize = 65_535;

/// Bounded S2C relay channel capacity protecting against unbounded memory growth.
const S2C_CHANNEL_CAPACITY: usize = 1024;

/// Configuration for [`ProxyRecorder`].
#[derive(Debug, Clone)]
pub struct RecorderConfig {
    /// Local UDP address bound by the proxy.
    pub listen_addr: SocketAddr,
    /// Upstream UDP host address receiving forwarded client datagrams.
    pub upstream_addr: SocketAddr,
    /// Output `.vcap` file path (parent directories are created automatically).
    pub output_path: PathBuf,
    /// Maximum concurrent client UDP sessions (`>= 1`).
    pub max_sessions: usize,
    /// Idle timeout for evicting inactive client sessions.
    pub session_idle_timeout: Duration,
    /// Optional game version tag stored in `.vcap` metadata.
    pub game_version: Option<String>,
    /// Optional operator notes stored in `.vcap` metadata.
    pub notes: Option<String>,
}

/// Summary returned when [`ProxyRecorder`] completes gracefully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSummary {
    /// Actual bound listening UDP address.
    pub listen_addr: SocketAddr,
    /// Configured upstream UDP address.
    pub upstream_addr: SocketAddr,
    /// Written `.vcap` file path.
    pub output_path: PathBuf,
    /// Total records persisted into `.vcap`.
    pub total_records: u64,
    /// Client-to-server (`C2S`) records persisted.
    pub c2s_records: u64,
    /// Server-to-client (`S2C`) records persisted.
    pub s2c_records: u64,
    /// Total unique client sessions created during the recording.
    pub sessions_created: u64,
    /// Total raw UDP bytes captured across both directions.
    pub total_bytes: u64,
}

#[derive(Debug)]
struct InboundS2c {
    client_addr: SocketAddr,
    datagram: Bytes,
}

enum RelayEvent {
    S2c(InboundS2c),
    C2s(std::io::Result<(usize, SocketAddr)>),
    S2cClosed,
}

#[derive(Debug)]
struct ClientSession {
    upstream_socket: Arc<UdpSocket>,
    last_active: Instant,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Async transparent UDP MITM recorder streaming datagrams into a `.vcap` file.
#[derive(Debug)]
pub struct ProxyRecorder {
    listen_socket: UdpSocket,
    listen_addr: SocketAddr,
    upstream_addr: SocketAddr,
    output_path: PathBuf,
    max_sessions: usize,
    session_idle_timeout: Duration,
    writer: CaptureWriter<BufWriter<File>>,
}

impl ProxyRecorder {
    /// Binds the local listening UDP socket and opens the output `.vcap` file.
    ///
    /// Parent directories of `config.output_path` are created automatically if missing.
    ///
    /// # Errors
    ///
    /// Returns an error if config validation, directory/file creation, or UDP binding fails.
    pub async fn bind(config: RecorderConfig) -> Result<Self> {
        if config.max_sessions == 0 {
            bail!("max_sessions must be at least 1");
        }
        if config.session_idle_timeout.is_zero() {
            bail!("session_idle_timeout must be non-zero");
        }

        if let Some(parent) = config.output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create capture directory {}", parent.display())
            })?;
        }

        let listen_socket = UdpSocket::bind(config.listen_addr)
            .await
            .with_context(|| format!("failed to bind UDP proxy on {}", config.listen_addr))?;
        let listen_addr = listen_socket
            .local_addr()
            .context("failed to query bound proxy address")?;

        let file = File::create(&config.output_path).with_context(|| {
            format!(
                "failed to create .vcap output file {}",
                config.output_path.display()
            )
        })?;
        let started_at_unix_micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_micros()).ok());
        let metadata = SessionMetadata {
            started_at_unix_micros,
            listen_addr: Some(listen_addr),
            upstream_addr: Some(config.upstream_addr),
            game_version: config.game_version,
            notes: config.notes,
        };

        let mut writer = CaptureWriter::new(BufWriter::new(file), metadata)
            .context("failed to initialize .vcap header")?;
        writer.flush().context("failed to flush .vcap header")?;

        tracing::info!(
            listen = %listen_addr,
            upstream = %config.upstream_addr,
            out = %config.output_path.display(),
            "valleyd-proxy recorder started"
        );

        Ok(Self {
            listen_socket,
            listen_addr,
            upstream_addr: config.upstream_addr,
            output_path: config.output_path,
            max_sessions: config.max_sessions,
            session_idle_timeout: config.session_idle_timeout,
            writer,
        })
    }

    /// Returns the actual local UDP address bound by the proxy (useful with port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Runs the transparent UDP MITM relay until `shutdown` resolves, then flushes and closes `.vcap`.
    ///
    /// Every datagram is persisted into `.vcap` before forwarding to preserve causal `C2S` → `S2C`
    /// ordering and eliminate shutdown races without ever altering raw payload bytes. `C2S` and
    /// `S2C` branches are selected fairly to avoid starvation under heavy server traffic.
    ///
    /// # Errors
    ///
    /// Returns an error on fatal socket or `.vcap` disk I/O failures.
    pub async fn run_until<F>(mut self, shutdown: F) -> Result<RecordSummary>
    where
        F: Future<Output = ()>,
    {
        let (s2c_tx, mut s2c_rx) = mpsc::channel::<InboundS2c>(S2C_CHANNEL_CAPACITY);
        let mut sessions: HashMap<SocketAddr, ClientSession> = HashMap::new();
        let mut recv_buf = vec![0u8; UDP_RECV_BUF_LEN];
        let mut state = RelayState::new(Instant::now());

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                event = next_relay_event(&self.listen_socket, &mut recv_buf, &mut s2c_rx) => {
                    match event {
                        RelayEvent::S2c(s2c) => {
                            self.handle_s2c(s2c, &mut sessions, &mut state).await?;
                        }
                        RelayEvent::C2s(recv_res) => {
                            self.handle_c2s_recv(
                                recv_res,
                                &recv_buf,
                                &s2c_tx,
                                &mut sessions,
                                &mut state,
                            ).await?;
                        }
                        RelayEvent::S2cClosed => break,
                    }
                }
            }
        }

        stop_all_sessions(&mut sessions).await;
        while let Ok(s2c) = s2c_rx.try_recv() {
            self.handle_s2c(s2c, &mut sessions, &mut state).await?;
        }
        self.writer
            .flush()
            .context("failed to flush .vcap on shutdown")?;

        let summary = RecordSummary {
            listen_addr: self.listen_addr,
            upstream_addr: self.upstream_addr,
            output_path: self.output_path,
            total_records: self.writer.record_count(),
            c2s_records: state.c2s_records,
            s2c_records: state.s2c_records,
            sessions_created: state.sessions_created,
            total_bytes: state.total_bytes,
        };
        tracing::info!(
            total_records = summary.total_records,
            c2s = summary.c2s_records,
            s2c = summary.s2c_records,
            sessions = summary.sessions_created,
            bytes = summary.total_bytes,
            "valleyd-proxy recorder stopped cleanly"
        );
        Ok(summary)
    }

    async fn handle_c2s_recv(
        &mut self,
        recv_res: std::io::Result<(usize, SocketAddr)>,
        recv_buf: &[u8],
        s2c_tx: &mpsc::Sender<InboundS2c>,
        sessions: &mut HashMap<SocketAddr, ClientSession>,
        state: &mut RelayState,
    ) -> Result<()> {
        let (len, client_addr) = match recv_res {
            Ok(pair) => pair,
            Err(err) if is_transient_udp_error(&err) => {
                tracing::debug!(error = %err, "transient UDP recv_from error ignored");
                return Ok(());
            }
            Err(err) => return Err(err).context("proxy listen socket recv_from failed"),
        };

        let datagram = Bytes::copy_from_slice(&recv_buf[..len]);
        let Some(upstream_socket) = self
            .get_or_create_session(client_addr, s2c_tx, sessions, state)
            .await?
        else {
            return Ok(());
        };

        self.record_datagram(
            Direction::C2S,
            client_addr,
            self.upstream_addr,
            datagram.clone(),
            state,
        )?;
        send_lossless(&upstream_socket, &datagram, self.upstream_addr, "C2S").await
    }

    async fn handle_s2c(
        &mut self,
        s2c: InboundS2c,
        sessions: &mut HashMap<SocketAddr, ClientSession>,
        state: &mut RelayState,
    ) -> Result<()> {
        if let Some(session) = sessions.get_mut(&s2c.client_addr) {
            session.last_active = Instant::now();
        }
        self.record_datagram(
            Direction::S2C,
            self.upstream_addr,
            s2c.client_addr,
            s2c.datagram.clone(),
            state,
        )?;
        send_lossless(&self.listen_socket, &s2c.datagram, s2c.client_addr, "S2C").await
    }

    async fn get_or_create_session(
        &self,
        client_addr: SocketAddr,
        s2c_tx: &mpsc::Sender<InboundS2c>,
        sessions: &mut HashMap<SocketAddr, ClientSession>,
        state: &mut RelayState,
    ) -> Result<Option<Arc<UdpSocket>>> {
        let now = Instant::now();
        if let Some(session) = sessions.get_mut(&client_addr) {
            session.last_active = now;
            return Ok(Some(Arc::clone(&session.upstream_socket)));
        }

        evict_idle_sessions(sessions, now, self.session_idle_timeout);
        if sessions.len() >= self.max_sessions {
            tracing::warn!(
                client = %client_addr,
                max_sessions = self.max_sessions,
                "dropping packet: max concurrent proxy sessions reached"
            );
            return Ok(None);
        }

        let bind_addr = ephemeral_bind_for(self.upstream_addr);
        let upstream_socket =
            Arc::new(UdpSocket::bind(bind_addr).await.with_context(|| {
                format!("failed to bind upstream session socket on {bind_addr}")
            })?);
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run_upstream_reader(
            Arc::clone(&upstream_socket),
            client_addr,
            self.upstream_addr,
            s2c_tx.clone(),
            stop_rx,
        ));

        let sock_clone = Arc::clone(&upstream_socket);
        sessions.insert(
            client_addr,
            ClientSession {
                upstream_socket,
                last_active: now,
                stop_tx,
                task,
            },
        );
        state.sessions_created = state.sessions_created.saturating_add(1);
        tracing::debug!(client = %client_addr, active_sessions = sessions.len(), "opened proxy session");
        Ok(Some(sock_clone))
    }

    fn record_datagram(
        &mut self,
        direction: Direction,
        source: SocketAddr,
        destination: SocketAddr,
        datagram: Bytes,
        state: &mut RelayState,
    ) -> Result<()> {
        let limits = self.writer.limits();
        if datagram.len() > limits.max_datagram_bytes() {
            tracing::warn!(
                direction = %direction,
                src = %source,
                dst = %destination,
                bytes = datagram.len(),
                max = limits.max_datagram_bytes(),
                "forwarding oversized datagram losslessly without persisting to .vcap"
            );
            return Ok(());
        }

        let timestamp_micros = state.next_timestamp_micros();
        let analysis = analyze_datagram(&datagram);
        let annotations = annotations_for_record(&analysis, datagram.len(), limits);
        log_captured_datagram(direction, source, destination, datagram.len(), &analysis);

        let bytes_len = datagram.len() as u64;
        let record = CaptureRecord {
            timestamp_micros,
            direction,
            source,
            destination,
            datagram,
            annotations,
        };
        match self.writer.write_record(&record) {
            Ok(()) => {
                self.writer
                    .flush()
                    .context("failed to flush .vcap record")?;
                state.total_bytes = state.total_bytes.saturating_add(bytes_len);
                match direction {
                    Direction::C2S => state.c2s_records = state.c2s_records.saturating_add(1),
                    Direction::S2C => state.s2c_records = state.s2c_records.saturating_add(1),
                }
                Ok(())
            }
            Err(CaptureError::Io(io_err)) => {
                Err(CaptureError::Io(io_err)).context("failed to write .vcap record")
            }
            Err(limit_err) => {
                log_capture_limit_skip(direction, source, destination, bytes_len, &limit_err);
                Ok(())
            }
        }
    }
}

fn log_captured_datagram(
    direction: Direction,
    source: SocketAddr,
    destination: SocketAddr,
    bytes: usize,
    analysis: &AnalyzedDatagram,
) {
    if let Some(err) = &analysis.datagram_error {
        tracing::debug!(
            direction = %direction,
            src = %source,
            dst = %destination,
            bytes,
            decode_error = %err,
            "forwarding non-Lidgren or malformed datagram losslessly"
        );
    } else {
        tracing::trace!(
            direction = %direction,
            src = %source,
            dst = %destination,
            bytes,
            frames = analysis.frames.len(),
            "captured UDP datagram"
        );
    }
}

fn log_capture_limit_skip(
    direction: Direction,
    source: SocketAddr,
    destination: SocketAddr,
    bytes: u64,
    limit_err: &CaptureError,
) {
    tracing::warn!(
        direction = %direction,
        src = %source,
        dst = %destination,
        bytes,
        error = %limit_err,
        "skipping .vcap persistence for record exceeding limits while preserving lossless passthrough"
    );
}

async fn next_relay_event(
    listen_socket: &UdpSocket,
    recv_buf: &mut [u8],
    s2c_rx: &mut mpsc::Receiver<InboundS2c>,
) -> RelayEvent {
    tokio::select! {
        s2c = s2c_rx.recv() => match s2c {
            Some(msg) => RelayEvent::S2c(msg),
            None => RelayEvent::S2cClosed,
        },
        recv_res = listen_socket.recv_from(recv_buf) => RelayEvent::C2s(recv_res),
    }
}

struct RelayState {
    epoch: Instant,
    last_ts_micros: u64,
    c2s_records: u64,
    s2c_records: u64,
    sessions_created: u64,
    total_bytes: u64,
}

impl RelayState {
    fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            last_ts_micros: 0,
            c2s_records: 0,
            s2c_records: 0,
            sessions_created: 0,
            total_bytes: 0,
        }
    }

    fn next_timestamp_micros(&mut self) -> u64 {
        let elapsed = u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.last_ts_micros = self.last_ts_micros.max(elapsed);
        self.last_ts_micros
    }
}

async fn run_upstream_reader(
    socket: Arc<UdpSocket>,
    client_addr: SocketAddr,
    upstream_addr: SocketAddr,
    s2c_tx: mpsc::Sender<InboundS2c>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_RECV_BUF_LEN];
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                if !handle_upstream_recv(
                    recv_res,
                    &buf,
                    client_addr,
                    upstream_addr,
                    &s2c_tx,
                    &mut stop_rx,
                ).await {
                    break;
                }
            }
        }
    }
}

async fn handle_upstream_recv(
    recv_res: std::io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    client_addr: SocketAddr,
    upstream_addr: SocketAddr,
    s2c_tx: &mpsc::Sender<InboundS2c>,
    stop_rx: &mut watch::Receiver<bool>,
) -> bool {
    match recv_res {
        Ok((len, src)) if src == upstream_addr => {
            forward_upstream_datagram(client_addr, &buf[..len], s2c_tx, stop_rx).await
        }
        Ok((_, unexpected_src)) => {
            tracing::debug!(
                expected = %upstream_addr,
                actual = %unexpected_src,
                "ignoring packet on upstream socket from unexpected peer"
            );
            true
        }
        Err(err) => log_upstream_recv_error(client_addr, &err),
    }
}

async fn forward_upstream_datagram(
    client_addr: SocketAddr,
    payload: &[u8],
    s2c_tx: &mpsc::Sender<InboundS2c>,
    stop_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *stop_rx.borrow() {
        return false;
    }
    let msg = InboundS2c {
        client_addr,
        datagram: Bytes::copy_from_slice(payload),
    };
    tokio::select! {
        biased;
        changed = stop_rx.changed() => !(changed.is_err() || *stop_rx.borrow()),
        send_res = s2c_tx.send(msg) => send_res.is_ok(),
    }
}

fn log_upstream_recv_error(client_addr: SocketAddr, err: &std::io::Error) -> bool {
    if is_transient_udp_error(err) {
        tracing::debug!(error = %err, "transient upstream recv_from error ignored");
        true
    } else {
        tracing::warn!(client = %client_addr, error = %err, "upstream reader stopped");
        false
    }
}

fn evict_idle_sessions(
    sessions: &mut HashMap<SocketAddr, ClientSession>,
    now: Instant,
    idle_timeout: Duration,
) {
    sessions.retain(|addr, session| {
        if now.saturating_duration_since(session.last_active) >= idle_timeout {
            let _ = session.stop_tx.send(true);
            session.task.abort();
            tracing::debug!(client = %addr, "evicted idle proxy session");
            false
        } else {
            true
        }
    });
}

async fn stop_all_sessions(sessions: &mut HashMap<SocketAddr, ClientSession>) {
    for (_, session) in sessions.drain() {
        let _ = session.stop_tx.send(true);
        let _ = session.task.await;
    }
}

async fn send_lossless(
    socket: &UdpSocket,
    datagram: &[u8],
    dest: SocketAddr,
    label: &str,
) -> Result<()> {
    match socket.send_to(datagram, dest).await {
        Ok(_) => Ok(()),
        Err(err) if is_transient_udp_error(&err) => {
            tracing::debug!(
                direction = label,
                dest = %dest,
                error = %err,
                "transient UDP send_to error ignored"
            );
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("failed to forward {label} UDP to {dest}")),
    }
}

fn ephemeral_bind_for(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error() == Some(10040) {
        return true;
    }

    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    )
}
