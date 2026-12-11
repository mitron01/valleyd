//! Lidgren Gen3 `NetMessageType` wire discriminants and user channel identifiers.

/// Number of user delivery channels per sequenced/ordered channel family (`0..=31`).
pub const CHANNEL_COUNT: u8 = 32;

/// Maximum valid zero-based user channel identifier (`31`).
pub const MAX_CHANNEL_ID: u8 = CHANNEL_COUNT - 1;

/// Validated zero-based Lidgren user channel identifier (`0..=31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(u8);

impl ChannelId {
    /// Channel `0` (mapped to `ReliableOrdered1` = `67` for reliable-ordered delivery).
    pub const ZERO: Self = Self(0);

    /// Creates a `ChannelId` if `channel <= MAX_CHANNEL_ID` (`31`).
    #[must_use]
    pub const fn new(channel: u8) -> Option<Self> {
        if channel <= MAX_CHANNEL_ID {
            Some(Self(channel))
        } else {
            None
        }
    }

    /// Returns the raw zero-based channel index (`0..=31`).
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Wire message type discriminant stored in `byte[0]` of every Lidgren Gen3 frame header.
///
/// Unrecognized values—including revision-dependent `ExpandMTU` IDs (`140`/`141` vs `142`/`143`)—are
/// preserved losslessly in [`NetMessageType::Unknown`] so transparent proxies and upper-layer
/// negotiation logic can inspect or forward them without dropping frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetMessageType {
    /// Unconnected raw message (`0`).
    Unconnected,
    /// Unreliable user delivery (`1`).
    UserUnreliable,
    /// Unreliable sequenced user delivery on channel `0..=31` (`2..=33`).
    UserSequenced(ChannelId),
    /// Reliable unordered user delivery (`34`).
    UserReliableUnordered,
    /// Reliable sequenced user delivery on channel `0..=31` (`35..=66`).
    UserReliableSequenced(ChannelId),
    /// Reliable ordered user delivery on channel `0..=31` (`67..=98`).
    UserReliableOrdered(ChannelId),
    /// Library heartbeat ping (`129`).
    Ping,
    /// Library heartbeat pong (`130`).
    Pong,
    /// Handshake connection request (`131`).
    Connect,
    /// Handshake connection acceptance response (`132`).
    ConnectResponse,
    /// Handshake completion confirmation (`133`).
    ConnectionEstablished,
    /// Batched reliable delivery acknowledgements (`134`).
    Acknowledge,
    /// Graceful connection termination (`135`).
    Disconnect,
    /// Peer discovery probe (`136`).
    Discovery,
    /// Peer discovery reply (`137`).
    DiscoveryResponse,
    /// Any unrecognized or revision-specific wire type, preserved losslessly.
    Unknown(u8),
}

impl NetMessageType {
    /// Convenience constant for `ReliableOrdered` channel `0` (wire byte `67`).
    pub const RELIABLE_ORDERED_CHANNEL_0: Self = Self::UserReliableOrdered(ChannelId::ZERO);

    /// Decodes a wire discriminant byte into its canonical [`NetMessageType`].
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        match raw {
            0 => Self::Unconnected,
            1 => Self::UserUnreliable,
            2..=33 => Self::UserSequenced(ChannelId(raw - 2)),
            34 => Self::UserReliableUnordered,
            35..=66 => Self::UserReliableSequenced(ChannelId(raw - 35)),
            67..=98 => Self::UserReliableOrdered(ChannelId(raw - 67)),
            129 => Self::Ping,
            130 => Self::Pong,
            131 => Self::Connect,
            132 => Self::ConnectResponse,
            133 => Self::ConnectionEstablished,
            134 => Self::Acknowledge,
            135 => Self::Disconnect,
            136 => Self::Discovery,
            137 => Self::DiscoveryResponse,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this [`NetMessageType`] back to its wire discriminant byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Unconnected => 0,
            Self::UserUnreliable => 1,
            Self::UserSequenced(channel) => 2 + channel.0,
            Self::UserReliableUnordered => 34,
            Self::UserReliableSequenced(channel) => 35 + channel.0,
            Self::UserReliableOrdered(channel) => 67 + channel.0,
            Self::Ping => 129,
            Self::Pong => 130,
            Self::Connect => 131,
            Self::ConnectResponse => 132,
            Self::ConnectionEstablished => 133,
            Self::Acknowledge => 134,
            Self::Disconnect => 135,
            Self::Discovery => 136,
            Self::DiscoveryResponse => 137,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns `true` if this message belongs to a user delivery channel (`1..=98`).
    #[must_use]
    pub const fn is_user_channel(self) -> bool {
        matches!(
            self,
            Self::UserUnreliable
                | Self::UserSequenced(_)
                | Self::UserReliableUnordered
                | Self::UserReliableSequenced(_)
                | Self::UserReliableOrdered(_)
        )
    }

    /// Returns `true` if this message belongs to a reliable user channel (`34..=98`)
    /// that participates in ACK batches.
    #[must_use]
    pub const fn is_reliable_channel(self) -> bool {
        matches!(
            self,
            Self::UserReliableUnordered
                | Self::UserReliableSequenced(_)
                | Self::UserReliableOrdered(_)
        )
    }

    /// Returns `true` if this message is a known Lidgren library control type (`129..=137`).
    #[must_use]
    pub const fn is_library_message(self) -> bool {
        matches!(
            self,
            Self::Ping
                | Self::Pong
                | Self::Connect
                | Self::ConnectResponse
                | Self::ConnectionEstablished
                | Self::Acknowledge
                | Self::Disconnect
                | Self::Discovery
                | Self::DiscoveryResponse
        )
    }
}

impl From<u8> for NetMessageType {
    fn from(value: u8) -> Self {
        Self::from_wire(value)
    }
}

impl From<NetMessageType> for u8 {
    fn from(value: NetMessageType) -> Self {
        value.to_wire()
    }
}
