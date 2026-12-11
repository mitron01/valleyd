//! Thin async `tokio::net::UdpSocket` adapter (`LidgrenServer` and `LidgrenClient`) over the
//! Sans-I/O [`LidgrenPeer`] state machine.
//!
//! All protocol rules, framing, reliability, fragmentation, and DoS limits live strictly in the
//! Sans-I/O core; this module translates between OS UDP sockets, monotonic `tokio::time::Instant`
//! deadlines, and [`PeerEvent`] streams.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use crate::datagram::MAX_MTU;
use crate::error::UdpError;
use crate::message_type::ChannelId;
use crate::peer::{LidgrenPeer, OutboundDatagram, PeerConfig, PeerEvent, PeerRole};

/// Maximum incoming datagrams drained per wake-up batch to balance ACK batching and timer fairness.
const MAX_RECV_BATCH: usize = 32;

/// Maximum consecutive socket receive batches producing zero [`PeerEvent`]s before yielding once
/// so enclosing `biased; select!` loops (simulation ticks, shutdown) cannot be starved by a
/// continuous malformed or rate-limited UDP flood.
const MAX_IDLE_IO_ROUNDS: usize = 4;

/// Receive buffer sized above IPv4/UDP [`MAX_MTU`] (`65_508` bytes) so oversized datagrams never
/// trigger `WSAEMSGSIZE` on Windows and always reach `LidgrenPeer` MTU validation cleanly.
const UDP_RECV_BUF_LEN: usize = MAX_MTU + 1;

/// Upper cap for a single `sleep_until` wait to stay safely below `tokio::time::Instant` limits.
const MAX_TIMER_SLEEP: Duration = Duration::from_secs(86_400);

#[derive(Debug)]
struct UdpPeerDriver {
    socket: UdpSocket,
    peer: LidgrenPeer,
    epoch: Instant,
    recv_buf: Vec<u8>,
    pending_datagrams: VecDeque<OutboundDatagram>,
    pending_events: VecDeque<PeerEvent>,
}

impl UdpPeerDriver {
    async fn bind(
        bind_addr: SocketAddr,
        config: PeerConfig,
        expected_role: PeerRole,
    ) -> Result<Self, UdpError> {
        validate_role(&config, expected_role)?;
        let peer = LidgrenPeer::new(config)?;
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_parts(socket, peer))
    }

    fn from_socket(
        socket: UdpSocket,
        config: PeerConfig,
        expected_role: PeerRole,
    ) -> Result<Self, UdpError> {
        validate_role(&config, expected_role)?;
        let peer = LidgrenPeer::new(config)?;
        Ok(Self::from_parts(socket, peer))
    }

    fn from_parts(socket: UdpSocket, peer: LidgrenPeer) -> Self {
        Self {
            socket,
            peer,
            epoch: Instant::now(),
            recv_buf: vec![0u8; UDP_RECV_BUF_LEN],
            pending_datagrams: VecDeque::new(),
            pending_events: VecDeque::new(),
        }
    }

    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }

    fn local_addr(&self) -> Result<SocketAddr, UdpError> {
        Ok(self.socket.local_addr()?)
    }

    fn peer(&self) -> &LidgrenPeer {
        &self.peer
    }

    fn try_next_event(&mut self) -> Option<PeerEvent> {
        self.pending_events.pop_front()
    }

    async fn flush(&mut self) -> Result<(), UdpError> {
        let now = self.now();
        let output = self.peer.poll(now);
        self.pending_events.extend(output.events);
        self.pending_datagrams.extend(output.datagrams);

        while let Some(datagram) = self.pending_datagrams.front() {
            let mut send_res = Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "UDP send_to interrupted repeatedly",
            ));
            for _ in 0..8 {
                let attempt = match self.socket.try_send_to(&datagram.payload, datagram.addr) {
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        self.socket.send_to(&datagram.payload, datagram.addr).await
                    }
                    other => other,
                };
                match attempt {
                    Err(err) if err.kind() == ErrorKind::Interrupted => {
                        send_res = Err(err);
                    }
                    other => {
                        send_res = other;
                        break;
                    }
                }
            }
            match send_res {
                Ok(_) => {
                    let _ = self.pending_datagrams.pop_front();
                }
                Err(err) if is_transient_send_error(err.kind()) => {
                    tracing::debug!(
                        target = "lidgren::udp",
                        addr = %datagram.addr,
                        error = %err,
                        "transient UDP send_to error ignored"
                    );
                    let _ = self.pending_datagrams.pop_front();
                }
                Err(err) => {
                    let _ = self.pending_datagrams.pop_front();
                    return Err(UdpError::Io(err));
                }
            }
        }
        Ok(())
    }

    async fn next_event(&mut self) -> Result<PeerEvent, UdpError> {
        let mut idle_io_rounds = 0usize;
        loop {
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }

            self.flush().await?;
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }

            let deadline = self.peer.next_deadline();
            if deadline == Some(Duration::ZERO) {
                continue;
            }

            let received_udp = self.wait_for_io_or_deadline(deadline).await?;
            if received_udp {
                idle_io_rounds = idle_io_rounds.saturating_add(1);
                if idle_io_rounds >= MAX_IDLE_IO_ROUNDS {
                    idle_io_rounds = 0;
                    yield_once().await;
                }
            } else {
                idle_io_rounds = 0;
            }
        }
    }

    async fn wait_for_io_or_deadline(
        &mut self,
        deadline: Option<Duration>,
    ) -> Result<bool, UdpError> {
        let now = self.now();
        let sleep_target = deadline.and_then(|dur| {
            let remaining = dur.saturating_sub(now).min(MAX_TIMER_SLEEP);
            Instant::now().checked_add(remaining)
        });
        let recv_result = match sleep_target {
            Some(target) => {
                tokio::select! {
                    biased;
                    () = sleep_until(target) => None,
                    res = self.socket.recv_from(&mut self.recv_buf) => Some(res),
                }
            }
            None => Some(self.socket.recv_from(&mut self.recv_buf).await),
        };

        let Some(first) = recv_result else {
            return Ok(false);
        };
        match first {
            Ok((len, src)) => {
                let now = self.now();
                let payload = Bytes::copy_from_slice(&self.recv_buf[..len]);
                self.peer.handle_datagram(now, src, payload);
                self.drain_ready_datagrams(now)?;
                Ok(true)
            }
            Err(err) if is_transient_recv_error(&err) => {
                tracing::debug!(
                    target = "lidgren::udp",
                    error = %err,
                    "transient UDP recv_from error ignored"
                );
                // Count transient ICMP/recv errors as idle I/O rounds so an ICMP storm cannot
                // reset `idle_io_rounds` and starve outer `biased; select!` tick timers.
                Ok(true)
            }
            Err(err) => Err(UdpError::Io(err)),
        }
    }

    fn drain_ready_datagrams(&mut self, now: Duration) -> Result<(), UdpError> {
        for _ in 1..MAX_RECV_BATCH {
            match self.socket.try_recv_from(&mut self.recv_buf) {
                Ok((len, src)) => {
                    let payload = Bytes::copy_from_slice(&self.recv_buf[..len]);
                    self.peer.handle_datagram(now, src, payload);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if is_transient_recv_error(&err) => {
                    tracing::debug!(
                        target = "lidgren::udp",
                        error = %err,
                        "transient UDP try_recv_from error ignored"
                    );
                }
                Err(err) => return Err(UdpError::Io(err)),
            }
        }
        Ok(())
    }

    async fn shutdown(&mut self, reason: String) -> Result<(), UdpError> {
        let _ = self.peer.disconnect_all(reason)?;
        self.flush().await
    }
}

fn validate_role(config: &PeerConfig, expected: PeerRole) -> Result<(), UdpError> {
    if config.role() != expected {
        return Err(UdpError::RoleMismatch {
            expected,
            actual: config.role(),
        });
    }
    Ok(())
}

fn is_transient_recv_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error() == Some(10040) {
        // WSAEMSGSIZE: incoming datagram exceeded buffer size; drop without crashing the loop.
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

fn is_transient_send_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    )
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

/// Thin async `tokio::net::UdpSocket` server adapter over [`LidgrenPeer`].
///
/// [`next_event`](Self::next_event) is cancel-safe and suitable for direct use inside `tokio::select!`.
///
/// ```no_run
/// use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
/// use lidgren::{LidgrenServer, PeerConfig};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
/// let mut server = LidgrenServer::bind(addr, PeerConfig::server("demo", 1)?).await?;
/// let _event = server.next_event().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct LidgrenServer {
    driver: UdpPeerDriver,
}

impl LidgrenServer {
    /// Binds a UDP socket on `bind_addr` and constructs a [`LidgrenServer`] enforcing [`PeerRole::Server`].
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::RoleMismatch`], [`UdpError::Config`], or [`UdpError::Io`].
    pub async fn bind(bind_addr: SocketAddr, config: PeerConfig) -> Result<Self, UdpError> {
        let driver = UdpPeerDriver::bind(bind_addr, config, PeerRole::Server).await?;
        Ok(Self { driver })
    }

    /// Wraps an already-bound **unconnected** [`UdpSocket`] into a [`LidgrenServer`] enforcing
    /// [`PeerRole::Server`].
    ///
    /// Passing a socket with [`UdpSocket::connect`] already applied is unsupported because the
    /// adapter transmits via `send_to`.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::RoleMismatch`] or [`UdpError::Config`].
    pub fn from_socket(socket: UdpSocket, config: PeerConfig) -> Result<Self, UdpError> {
        let driver = UdpPeerDriver::from_socket(socket, config, PeerRole::Server)?;
        Ok(Self { driver })
    }

    /// Returns the local UDP socket address bound by this server.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] if querying the OS socket fails.
    pub fn local_addr(&self) -> Result<SocketAddr, UdpError> {
        self.driver.local_addr()
    }

    /// Provides read-only access to the underlying Sans-I/O [`LidgrenPeer`] (`stats`, `connection_info`, etc.).
    #[must_use]
    pub fn peer(&self) -> &LidgrenPeer {
        self.driver.peer()
    }

    /// Configures an automatic opaque `DiscoveryResponse (137)` payload for incoming `Discovery` probes.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] if `payload` exceeds the anti-amplification size limit.
    pub fn set_discovery_response(&mut self, payload: Option<Bytes>) -> Result<(), UdpError> {
        self.driver.peer.set_discovery_response(payload)?;
        Ok(())
    }

    /// Sends an explicit `DiscoveryResponse (137)` to `addr`, returning `false` if suppressed by the
    /// global anti-amplification budget.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_discovery_response(
        &mut self,
        addr: SocketAddr,
        payload: Bytes,
    ) -> Result<bool, UdpError> {
        let now = self.driver.now();
        let allowed = self
            .driver
            .peer
            .send_discovery_response(now, addr, payload)?;
        if allowed {
            self.driver.flush().await?;
        }
        Ok(allowed)
    }

    /// Enqueues a byte-aligned `ReliableOrdered` message (auto-fragmented by MTU) without flushing
    /// immediately.
    ///
    /// Call [`Self::flush`] once after enqueuing a batch of messages to pack frames into
    /// multi-frame UDP datagrams and avoid `O(N)` per-recipient `poll` overhead during broadcasts.
    /// Always call [`Self::flush`] before [`Self::disconnect`] if queued messages (such as an
    /// application-level kick notice) must be transmitted before tearing down the connection.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] if the peer is unknown or payload limits are exceeded.
    pub fn queue_reliable_ordered(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
    ) -> Result<(), UdpError> {
        self.driver
            .peer
            .send_reliable_ordered(addr, channel, payload)?;
        Ok(())
    }

    /// Sends a byte-aligned `ReliableOrdered` message (auto-fragmented by MTU) and flushes immediately.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_reliable_ordered(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
    ) -> Result<(), UdpError> {
        self.queue_reliable_ordered(addr, channel, payload)?;
        self.driver.flush().await
    }

    /// Sends a `ReliableOrdered` message with an explicit bit length and flushes immediately.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_reliable_ordered_with_bit_len(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
        bit_len: u32,
    ) -> Result<(), UdpError> {
        self.driver
            .peer
            .send_reliable_ordered_with_bit_len(addr, channel, payload, bit_len)?;
        self.driver.flush().await
    }

    /// Gracefully disconnects `addr` with `reason` and flushes the `Disconnect (135)` datagram.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn disconnect(
        &mut self,
        addr: SocketAddr,
        reason: impl Into<String>,
    ) -> Result<(), UdpError> {
        self.driver.peer.disconnect(addr, reason)?;
        self.driver.flush().await
    }

    /// Polls the Sans-I/O peer at the current timestamp and transmits all pending UDP datagrams.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket send failures.
    pub async fn flush(&mut self) -> Result<(), UdpError> {
        self.driver.flush().await
    }

    /// Drives UDP I/O and virtual-time timers until the next [`PeerEvent`] is produced (cancel-safe).
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket failures.
    pub async fn next_event(&mut self) -> Result<PeerEvent, UdpError> {
        self.driver.next_event().await
    }

    /// Pops an already-buffered [`PeerEvent`] without awaiting socket I/O.
    pub fn try_next_event(&mut self) -> Option<PeerEvent> {
        self.driver.try_next_event()
    }

    /// Gracefully disconnects every currently connected client with `reason` and flushes outbound frames.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket failures.
    pub async fn shutdown(&mut self, reason: impl Into<String>) -> Result<(), UdpError> {
        self.driver.shutdown(reason.into()).await
    }
}

/// Thin async `tokio::net::UdpSocket` client adapter over [`LidgrenPeer`].
///
/// [`next_event`](Self::next_event) is cancel-safe and suitable for direct use inside `tokio::select!`.
#[derive(Debug)]
pub struct LidgrenClient {
    driver: UdpPeerDriver,
}

impl LidgrenClient {
    /// Binds a UDP socket on `bind_addr` and constructs a [`LidgrenClient`] enforcing [`PeerRole::Client`].
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::RoleMismatch`], [`UdpError::Config`], or [`UdpError::Io`].
    pub async fn bind(bind_addr: SocketAddr, config: PeerConfig) -> Result<Self, UdpError> {
        let driver = UdpPeerDriver::bind(bind_addr, config, PeerRole::Client).await?;
        Ok(Self { driver })
    }

    /// Wraps an already-bound **unconnected** [`UdpSocket`] into a [`LidgrenClient`] enforcing
    /// [`PeerRole::Client`].
    ///
    /// Passing a socket with [`UdpSocket::connect`] already applied is unsupported because the
    /// adapter transmits via `send_to`.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::RoleMismatch`] or [`UdpError::Config`].
    pub fn from_socket(socket: UdpSocket, config: PeerConfig) -> Result<Self, UdpError> {
        let driver = UdpPeerDriver::from_socket(socket, config, PeerRole::Client)?;
        Ok(Self { driver })
    }

    /// Returns the local UDP socket address bound by this client.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] if querying the OS socket fails.
    pub fn local_addr(&self) -> Result<SocketAddr, UdpError> {
        self.driver.local_addr()
    }

    /// Provides read-only access to the underlying Sans-I/O [`LidgrenPeer`].
    #[must_use]
    pub fn peer(&self) -> &LidgrenPeer {
        self.driver.peer()
    }

    /// Sends a `Discovery (136)` probe with optional opaque `payload` to `server_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_discovery(
        &mut self,
        server_addr: SocketAddr,
        payload: Bytes,
    ) -> Result<(), UdpError> {
        self.driver.peer.send_discovery(server_addr, payload)?;
        self.driver.flush().await
    }

    /// Initiates a 3-way handshake with `server_addr` carrying opaque `hail` and flushes immediately.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn connect(&mut self, server_addr: SocketAddr, hail: Bytes) -> Result<(), UdpError> {
        let now = self.driver.now();
        self.driver.peer.connect(now, server_addr, hail)?;
        self.driver.flush().await
    }

    /// Enqueues a byte-aligned `ReliableOrdered` message (auto-fragmented by MTU) without flushing
    /// immediately. Call [`Self::flush`] once after enqueuing a batch of messages.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] if the peer is unknown or payload limits are exceeded.
    pub fn queue_reliable_ordered(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
    ) -> Result<(), UdpError> {
        self.driver
            .peer
            .send_reliable_ordered(addr, channel, payload)?;
        Ok(())
    }

    /// Sends a byte-aligned `ReliableOrdered` message (auto-fragmented by MTU) and flushes immediately.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_reliable_ordered(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
    ) -> Result<(), UdpError> {
        self.queue_reliable_ordered(addr, channel, payload)?;
        self.driver.flush().await
    }

    /// Sends a `ReliableOrdered` message with an explicit bit length and flushes immediately.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn send_reliable_ordered_with_bit_len(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
        bit_len: u32,
    ) -> Result<(), UdpError> {
        self.driver
            .peer
            .send_reliable_ordered_with_bit_len(addr, channel, payload, bit_len)?;
        self.driver.flush().await
    }

    /// Gracefully disconnects from `addr` with `reason` and flushes the `Disconnect (135)` datagram.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Peer`] or [`UdpError::Io`].
    pub async fn disconnect(
        &mut self,
        addr: SocketAddr,
        reason: impl Into<String>,
    ) -> Result<(), UdpError> {
        self.driver.peer.disconnect(addr, reason)?;
        self.driver.flush().await
    }

    /// Polls the Sans-I/O peer at the current timestamp and transmits all pending UDP datagrams.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket send failures.
    pub async fn flush(&mut self) -> Result<(), UdpError> {
        self.driver.flush().await
    }

    /// Drives UDP I/O and virtual-time timers until the next [`PeerEvent`] is produced (cancel-safe).
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket failures.
    pub async fn next_event(&mut self) -> Result<PeerEvent, UdpError> {
        self.driver.next_event().await
    }

    /// Pops an already-buffered [`PeerEvent`] without awaiting socket I/O.
    pub fn try_next_event(&mut self) -> Option<PeerEvent> {
        self.driver.try_next_event()
    }

    /// Gracefully disconnects all active connections with `reason` and flushes outbound frames.
    ///
    /// # Errors
    ///
    /// Returns [`UdpError::Io`] on non-transient socket failures.
    pub async fn shutdown(&mut self, reason: impl Into<String>) -> Result<(), UdpError> {
        self.driver.shutdown(reason.into()).await
    }
}
