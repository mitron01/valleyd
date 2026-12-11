# lidgren

Pure Rust implementation of the **Lidgren.Network Gen3** UDP transport (`#![forbid(unsafe_code)]`, MIT). Built as a Sans-I/O state machine on virtual `Duration` timestamps with an optional `tokio::net::UdpSocket` driver.

Status: `0.1.0-alpha.2` (pre-alpha).

## Interop status

Tested on UDP loopback in both directions against unmodified C# `Lidgren.Network.Core2 1.0.0` (`NetClient <-> LidgrenServer` and `LidgrenClient <-> NetServer`):

- `Discovery` (`136`) and `DiscoveryResponse` (`137`)
- 3-way handshake (`131`/`132`/`133`) with opaque `hail` payload
- `ReliableOrdered` channels (tested on ch 0 and ch 5) and `Acknowledge` batches (`134`)
- 24 KiB fragmented transfer (`4x LEB128` fragment header) in both directions, including default Rust outbound MTU (`1200`) against default C# MTU (`1408`)
- `Ping` (`129`) / `Pong` (`130`) heartbeats and RTT estimation
- `ExpandMTURequest` (`140`) / `ExpandMTUSuccess` (`141`) negotiation
- Graceful `Disconnect` (`135`)

Reproducible harness: [`tools/lidgren-interop/`](https://github.com/mitron01/valleyd/tree/main/tools/lidgren-interop).

## Implemented subset

- 5-byte frame framing and multi-frame UDP datagrams (`DEFAULT_MTU = 1200`, `DEFAULT_MAX_RECEIVE_MTU = 1408`, bit-exact `payload_bit_len`, lossless `NetMessageType::Unknown(u8)`)
- All 32 `ReliableOrdered` channels (`0..=31`, `seq mod 1024`, 64-slot sliding window, ACK batching, bounded send queue, exponential retransmit backoff)
- `Fragmenter` / `FragmentReassembler` after ordered delivery, with pre-allocation caps on active groups, per-message size, total buffered bytes, and chunk count
- Handshake, heartbeats, disconnect, and configurable `ExpandMTU` (`ExpandMtuMode`)
- Bounded per-IP token buckets (`IpRateLimiter`), global `DiscoveryResponse` budget, and pending-handshake memory cap

Not implemented yet: `Unreliable` / `UnreliableSequenced` user delivery in `LidgrenPeer`, encryption, and NAT punchthrough.

## Cargo features

- `tokio-udp` (enabled by default): enables `LidgrenServer`, `LidgrenClient`, and `UdpError` over `tokio::net::UdpSocket` + `tracing`.

For pure Sans-I/O with only `bytes` and `thiserror`:

```toml
[dependencies]
lidgren = { version = "0.1.0-alpha.2", default-features = false }
```

With the Tokio UDP adapter:

```toml
[dependencies]
lidgren = "0.1.0-alpha.2"
```

## Example (Sans-I/O)

```rust
use std::net::SocketAddr;
use std::time::Duration;
use bytes::Bytes;
use lidgren::{LidgrenPeer, PeerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut server = LidgrenPeer::new(PeerConfig::server("MyGame", 1)?)?;
    let mut client = LidgrenPeer::new(PeerConfig::client("MyGame", 2)?)?;

    let server_addr: SocketAddr = "127.0.0.1:24642".parse()?;
    let client_addr: SocketAddr = "127.0.0.1:40000".parse()?;
    let now = Duration::ZERO;

    let out = client.connect(now, server_addr, Bytes::new())?;
    for datagram in out.datagrams {
        let _ = server.handle_datagram(now, client_addr, datagram.payload);
    }
    Ok(())
}
```

## License

MIT. See [LICENSE](https://github.com/mitron01/valleyd/blob/main/LICENSE).
