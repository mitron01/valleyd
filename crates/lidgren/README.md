# lidgren

> **Status: Pre-Alpha (`0.1.0-alpha.1`)** — Tested end-to-end against the Lidgren Gen3 specification with unit tests, `proptest` fuzzing, a lossy network simulator, and UDP loopback tests. Cross-interop testing against the reference C# `Lidgren.Network` library is still in progress.

Clean-room (**MIT**), game-agnostic **Lidgren.Network Gen3** UDP transport implementation in pure Rust (`#![forbid(unsafe_code)]`), structured around a deterministic **Sans-I/O** state machine with an optional `tokio::net::UdpSocket` adapter.

## Features

- **5-byte bit-packed framing & multi-frame datagrams** (`DEFAULT_MTU = 1200`, bit-exact `payload_bit_len`, lossless `NetMessageType::Unknown(u8)`).
- **`ReliableOrdered` channels `0..=31`** (`seq mod 1024`, 64-slot sliding window, O(1) inline `[u64; 16]` ACK bitmap, ACK batching `134`, backpressure queue, exponential retransmit backoff).
- **4x LEB128 fragmentation & DoS-bounded reassembly** (`Fragmenter` / `FragmentReassembler`) running strictly after ordered delivery, with 4 pre-allocation memory and chunk limits (`max_groups`, `max_message_bytes`, `max_total_buffered_bytes`, `max_chunks_per_group`).
- **3-way handshake, heartbeats/RTT, disconnect & configurable `ExpandMTU`** (`ExpandMtuMode`: `Disabled`, `Legacy140_141`, `Modern142_143`, `Custom`).
- **Transport-level flood & anti-amplification guards** (`IpRateLimiter` with bounded IP tracking, global `DiscoveryResponse` budget, and pending-handshake memory cap).
- **Pure Sans-I/O core** operating strictly on virtual `Duration` timestamps — zero sockets and zero wall-clock calls inside the protocol core.

*Not yet implemented in `0.1.0-alpha.1`: `Unreliable`/`UnreliableSequenced` user delivery in `LidgrenPeer`, encryption, and NAT punchthrough.*

## Cargo Features

| Feature | Default | Description |
| :--- | :---: | :--- |
| `tokio-udp` | Yes | Enables the thin async `tokio::net::UdpSocket` driver (`LidgrenServer`, `LidgrenClient`, `UdpError`). |

Use pure Sans-I/O with **zero Tokio/tracing dependencies** (only `bytes` and `thiserror`):

```toml
[dependencies]
lidgren = { version = "0.1.0-alpha.1", default-features = false }
```

Use with the included Tokio UDP adapter:

```toml
[dependencies]
lidgren = "0.1.0-alpha.1"
```

## Quick Example (Sans-I/O)

```rust
use std::net::SocketAddr;
use std::time::Duration;
use bytes::Bytes;
use lidgren::{LidgrenPeer, PeerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_cfg = PeerConfig::server("MyGame", 1)?;
    let client_cfg = PeerConfig::client("MyGame", 2)?;

    let mut server = LidgrenPeer::new(server_cfg)?;
    let mut client = LidgrenPeer::new(client_cfg)?;

    let server_addr: SocketAddr = "127.0.0.1:24642".parse()?;
    let client_addr: SocketAddr = "127.0.0.1:40000".parse()?;

    let now = Duration::from_secs(0);
    let out = client.connect(now, server_addr, Bytes::new())?;
    for datagram in out.datagrams {
        let _server_out = server.handle_datagram(now, client_addr, datagram.payload);
    }
    Ok(())
}
```

## License

Licensed under the [MIT License](https://github.com/mitron01/valleyd/blob/main/LICENSE).
