//! Zero-extra-dependency HTTP/1.1 and RFC 6455 WebSocket loopback test helpers for `valleyd-api`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use valleyd_api::{
    AdminAccount, ApiConfig, ApiMetrics, ApiState, Argon2Profile, AuthConfig, AuthService, ClockFn,
    ControlClient, ControlReceiver, Role, StaticTokenConfig, StaticTokenSecret, StreamHub,
    control_channel, hash_password_argon2id, serve_with_listener,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Raw HTTP/1.1 response captured over loopback TCP.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn body_text(&self) -> TestResult<String> {
        Ok(String::from_utf8(self.body.clone())?)
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> TestResult<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Sends a single HTTP/1.1 request with `Connection: close` over loopback TCP and parses the full
/// response (supporting both `Content-Length` and chunked transfer encoding).
pub async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> TestResult<HttpResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(payload) = body {
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            raw.push_str("Content-Type: application/json\r\n");
        }
        raw.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    raw.push_str("\r\n");

    stream.write_all(raw.as_bytes()).await?;
    if let Some(payload) = body {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    parse_http_response(&buf)
}

pub fn parse_http_response(raw: &[u8]) -> TestResult<HttpResponse> {
    let header_end = find_subsequence(raw, b"\r\n\r\n").ok_or_else(|| {
        format!(
            "malformed HTTP response (no header terminator): {} bytes",
            raw.len()
        )
    })?;
    let head = std::str::from_utf8(&raw[..header_end])?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse()?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(mut data: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = find_subsequence(data, b"\r\n").ok_or("truncated chunk size line")?;
        let size_str = std::str::from_utf8(&data[..crlf])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunk payload".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Minimal RFC 6455 WebSocket loopback client for integration tests.
pub struct WsTestClient {
    stream: TcpStream,
    buf: Vec<u8>,
    pub response_headers: BTreeMap<String, String>,
}

/// Result of attempting a WebSocket handshake.
pub enum WsConnectOutcome {
    Connected(WsTestClient),
    Rejected(HttpResponse),
}

/// Decoded WebSocket frame from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

impl WsTestClient {
    pub async fn connect(
        addr: SocketAddr,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> TestResult<WsConnectOutcome> {
        let mut stream = TcpStream::connect(addr).await?;
        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err("EOF during WebSocket handshake".into());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head = std::str::from_utf8(&buf[..header_end])?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().ok_or("missing status line")?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or("missing status code")?
            .parse()?;
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let leftover = buf[header_end + 4..].to_vec();

        if status != 101 {
            let body = if let Some(len_str) = headers.get("content-length") {
                let expected: usize = len_str.parse()?;
                let mut body = leftover;
                while body.len() < expected {
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(expected);
                body
            } else {
                leftover
            };
            return Ok(WsConnectOutcome::Rejected(HttpResponse {
                status,
                headers,
                body,
            }));
        }

        Ok(WsConnectOutcome::Connected(Self {
            stream,
            buf: leftover,
            response_headers: headers,
        }))
    }

    pub async fn read_frame(&mut self) -> TestResult<WsFrame> {
        loop {
            if let Some((frame, consumed)) = try_decode_server_frame(&self.buf)? {
                self.buf.drain(..consumed);
                return Ok(frame);
            }
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(WsFrame::Close);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    pub async fn send_ping(&mut self, payload: &[u8]) -> TestResult {
        send_masked_frame(&mut self.stream, 0x9, payload).await
    }

    pub async fn send_text(&mut self, text: &str) -> TestResult {
        send_masked_frame(&mut self.stream, 0x1, text.as_bytes()).await
    }

    pub async fn send_close(&mut self) -> TestResult {
        send_masked_frame(&mut self.stream, 0x8, &[]).await
    }
}

fn try_decode_server_frame(buf: &[u8]) -> TestResult<Option<(WsFrame, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    if masked {
        return Err("server WS frame must not be masked".into());
    }
    let len_code = buf[1] & 0x7f;
    let (payload_len, header_len) = match len_code {
        0..=125 => (usize::from(len_code), 2usize),
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4usize)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let len_u64 = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            (usize::try_from(len_u64)?, 10usize)
        }
        _ => return Err("invalid WS length code".into()),
    };
    if buf.len() < header_len + payload_len {
        return Ok(None);
    }
    let payload = &buf[header_len..header_len + payload_len];
    let frame = match opcode {
        0x1 => WsFrame::Text(String::from_utf8(payload.to_vec())?),
        0x2 => WsFrame::Binary(payload.to_vec()),
        0x8 => WsFrame::Close,
        0x9 => WsFrame::Ping(payload.to_vec()),
        0xA => WsFrame::Pong(payload.to_vec()),
        other => return Err(format!("unexpected WS opcode {other:#x}").into()),
    };
    Ok(Some((frame, header_len + payload_len)))
}

async fn send_masked_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> TestResult {
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() <= 125 {
        frame.push(0x80 | u8::try_from(payload.len())?);
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[idx % 4]);
    }
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Deterministic virtual clock shared between tests and `ApiState`.
#[derive(Clone)]
pub struct VirtualClock(Arc<AtomicU64>);

impl VirtualClock {
    pub fn new(initial_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(initial_ms)))
    }

    pub fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }

    pub fn as_clock_fn(&self) -> ClockFn {
        let inner = Arc::clone(&self.0);
        Arc::new(move || inner.load(Ordering::SeqCst))
    }
}

pub const VIEWER_TOKEN: &str = "static-viewer-token-0123456789abcdef";
pub const MOD_TOKEN: &str = "static-moderator-token-0123456789abc";
pub const ADMIN_TOKEN: &str = "static-admin-token-0123456789abcdef0";
pub const OWNER_TOKEN: &str = "static-owner-token-0123456789abcdef0";
pub const HASHED_TOKEN_SECRET: &str = "hashed-viewer-secret-0123456789abcdef";
pub const HASHED_TOKEN_BEARER: &str = "vt_tok_hashed.hashed-viewer-secret-0123456789abcdef";

/// Builds a rich [`AuthConfig`] with all 4 RBAC roles (accounts + static tokens) using `FastTest`
/// Argon2id parameters so integration tests execute rapidly without skipping real Argon2id crypto.
pub fn standard_auth_config() -> TestResult<AuthConfig> {
    let owner_hash = hash_password_argon2id("owner-secret-pass!", Argon2Profile::FastTest)?;
    let disabled_hash = hash_password_argon2id("disabled-pass!", Argon2Profile::FastTest)?;
    let hashed_token = hash_password_argon2id(HASHED_TOKEN_SECRET, Argon2Profile::FastTest)?;

    Ok(AuthConfig {
        accounts: vec![
            AdminAccount {
                username: "owner_user".to_owned(),
                password_hash: owner_hash,
                role: Role::Owner,
                enabled: true,
            },
            AdminAccount {
                username: "disabled_user".to_owned(),
                password_hash: disabled_hash,
                role: Role::Admin,
                enabled: false,
            },
        ],
        static_tokens: vec![
            StaticTokenConfig {
                id: "tok_viewer".to_owned(),
                subject: "bot_viewer".to_owned(),
                role: Role::Viewer,
                secret: StaticTokenSecret::Plaintext(VIEWER_TOKEN.to_owned()),
            },
            StaticTokenConfig {
                id: "tok_mod".to_owned(),
                subject: "bot_mod".to_owned(),
                role: Role::Moderator,
                secret: StaticTokenSecret::Plaintext(MOD_TOKEN.to_owned()),
            },
            StaticTokenConfig {
                id: "tok_admin".to_owned(),
                subject: "bot_admin".to_owned(),
                role: Role::Admin,
                secret: StaticTokenSecret::Plaintext(ADMIN_TOKEN.to_owned()),
            },
            StaticTokenConfig {
                id: "tok_owner".to_owned(),
                subject: "bot_owner".to_owned(),
                role: Role::Owner,
                secret: StaticTokenSecret::Plaintext(OWNER_TOKEN.to_owned()),
            },
            StaticTokenConfig {
                id: "tok_hashed".to_owned(),
                subject: "bot_hashed".to_owned(),
                role: Role::Viewer,
                secret: StaticTokenSecret::Argon2Hash(hashed_token),
            },
        ],
        argon2_profile: Argon2Profile::FastTest,
        ..AuthConfig::default()
    })
}

/// Running loopback API server handle with graceful shutdown.
pub struct RunningApi {
    pub addr: SocketAddr,
    pub clock: VirtualClock,
    pub control_client: ControlClient,
    pub stream: StreamHub,
    pub metrics: ApiMetrics,
    pub state: ApiState,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<Result<(), valleyd_api::ApiError>>>,
}

impl RunningApi {
    pub async fn spawn(
        config: ApiConfig,
        auth_config: AuthConfig,
    ) -> TestResult<(Self, ControlReceiver)> {
        let clock = VirtualClock::new(1_700_000_000_000);
        let auth = AuthService::new(auth_config)?;
        let (control_client, control_rx) = control_channel(config.control_queue_capacity);
        let stream = StreamHub::new(config.stream_capacity);
        let metrics = ApiMetrics::new()?;
        let state = ApiState::with_clock(
            config,
            auth,
            control_client.clone(),
            stream.clone(),
            metrics.clone(),
            clock.as_clock_fn(),
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let join = tokio::spawn(serve_with_listener(listener, state.clone(), async move {
            let _ = shutdown_rx.await;
        }));
        Ok((
            Self {
                addr,
                clock,
                control_client,
                stream,
                metrics,
                state,
                shutdown_tx: Some(shutdown_tx),
                join: Some(join),
            },
            control_rx,
        ))
    }

    pub async fn shutdown(mut self) -> TestResult {
        self.state.notify_shutdown();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join.take() {
            handle.await??;
        }
        Ok(())
    }
}
