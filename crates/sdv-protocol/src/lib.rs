//! Clean-room Stardew Valley 1.6.15 application protocol codecs.
//!
//! Handles `.NET` binary primitives (`binary`), `OutgoingMessage` envelopes (`envelope`),
//! payload compression (`compression`), `ChatMessage` alphabet detection (`chat`), core packets
//! (`packets`), SMAPI (`254`/`255`) (`smapi`), versioned `ProtocolSchema v1` (`schema`),
//! `Netcode` full XML and `BitArray` deltas (`netcode`), discovery & join handshake (`handshake`),
//! deterministic `MockClient` (`mock_client`), and versioned `.vcap` traffic captures (`capture`).

pub mod binary;
pub mod capture;
pub mod chat;
pub mod compression;
pub mod envelope;
pub mod handshake;
pub mod mock_client;
pub mod netcode;
pub mod packets;
pub mod schema;
pub mod smapi;

pub use binary::{
    BinaryError, BinaryLimits, BinaryReader, BinaryWriter, BitArray, BitArrayLengthEncoding,
    DEFAULT_MAX_BIT_ARRAY_BYTES, DEFAULT_MAX_BYTES_SLICE, DEFAULT_MAX_SKIPPABLE_BYTES,
    DEFAULT_MAX_STRING_BYTES, LengthKind, MAX_7BIT_ENCODED_INT_LEN, SetBitsIter,
    encoded_7bit_u32_len,
};
pub use capture::{
    CaptureAnnotation, CaptureError, CaptureLimits, CaptureReader, CaptureRecord, CaptureWriter,
    DEFAULT_MAX_ANNOTATIONS_PER_RECORD, DEFAULT_MAX_DATAGRAM_BYTES, DEFAULT_MAX_METADATA_BYTES,
    DEFAULT_MAX_RECORD_BYTES, DEFAULT_MAX_TEXT_BYTES, Direction, SessionMetadata,
    VCAP_FORMAT_VERSION, VCAP_HEADER_FIXED_LEN, VCAP_MAGIC, VCAP_RECORD_ENVELOPE_LEN, crc32_ieee,
};
pub use chat::{
    ChatMessage, ChatMessageCodec, LanguageCode, PUBLIC_RECIPIENT_ID, ProvisionalV16ChatCodec,
    contains_cyrillic, detect_chat_language, enforce_cyrillic_language,
};
pub use compression::{
    CodecCompressor, CompressedPayload, CompressionDetection, CompressionError, CompressionLevel,
    CompressionLimits, Compressor, CustomMagicSignature, CustomPrefixSpec,
    CustomPrefixedCompressor, DEFAULT_COMPRESSION_THRESHOLD, DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_PROBE_MAX_DECOMPRESSED_BYTES, DetectedCompressionFormat,
    GzipCompressor, LengthPrefix, MAX_CUSTOM_MAGIC_BYTES, NoopCompressor, RawDeflateCompressor,
    StandardCompressionCodec, ZlibCompressor, detect_compression, detect_compression_prefix,
    detect_compression_with_custom,
};
pub use envelope::{
    DEFAULT_MAX_ENVELOPE_PAYLOAD_BYTES, DEFAULT_MAX_MESSAGES_PER_FRAME, EnvelopeCodec,
    EnvelopeError, EnvelopeLimits, KNOWN_MESSAGE_TYPES, MessageIdMap, MessageType,
    OUTGOING_MESSAGE_HEADER_LEN, OutgoingMessage, ProvisionalV16EnvelopeCodec,
};
pub use handshake::{
    AvailableFarmhands, AvailableFarmhandsCodec, DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES,
    DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES, DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES,
    DEFAULT_MAX_FARMHAND_SLOTS, DEFAULT_MAX_HANDSHAKE_STRING_BYTES, DiscoveryLimits,
    DiscoveryPayload, DiscoveryPayloadCodec, HandshakeCodecs, HandshakeError, HandshakeLimits,
    LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS, LocationIntroduction, LocationIntroductionCodec,
    PlayerIntroduction, PlayerIntroductionCodec, ProvisionalV16AvailableFarmhandsCodec,
    ProvisionalV16DiscoveryCodec, ProvisionalV16LocationIntroductionCodec,
    ProvisionalV16PlayerIntroductionCodec, ProvisionalV16ServerIntroductionCodec, RequiredMod,
    Season, ServerHandshakeAction, ServerHandshakeConfig, ServerHandshakeMachine,
    ServerHandshakeState, ServerIntroduction, ServerIntroductionCodec, SmapiHandshakePolicy,
};
pub use mock_client::{MockClient, MockClientConfig, MockClientMode, MockClientState};
pub use netcode::{
    DEFAULT_MAX_CHANGES_PER_DELTA, DEFAULT_MAX_NETCODE_NESTING_DEPTH,
    DEFAULT_MAX_NETCODE_STRING_BYTES, DEFAULT_MAX_OPAQUE_FIELD_BYTES,
    DEFAULT_MAX_XML_ATTRIBUTES_PER_ELEMENT, DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_XML_DEPTH,
    DEFAULT_MAX_XML_ELEMENTS, DEFAULT_MAX_XML_TEXT_BYTES, NetFieldChange, NetFieldFraming,
    NetFieldKind, NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, NetRootCodec,
    NetRootDocument, NetRootWireFraming, NetcodeError, NetcodeLimits,
    ProvisionalV16NetFieldsDeltaCodec, ProvisionalV16NetRootCodec, XmlAttribute, XmlElement,
    XmlLimits, XmlNode, validate_xml_name,
};
pub use packets::{
    DEFAULT_MAX_CHAT_BYTES, DEFAULT_MAX_MESSAGE_ARGS, DEFAULT_MAX_PACKET_STRING_BYTES,
    DEFAULT_MAX_RAW_LOCATION_PAYLOAD_BYTES, DEFAULT_MAX_SMAPI_CONTEXT_BYTES,
    DEFAULT_MAX_SMAPI_MESSAGE_BYTES, DEFAULT_MAX_SMAPI_MODS, DEFAULT_MAX_SMAPI_TARGETS,
    DaySyncCodecs, FacingDirection, ForceKick, ForceKickCodec, LocationDeltaPacket,
    LocationDeltaPacketCodec, LocationMessage, LocationMessageCodec, LocationMessagePayload,
    NewDaySync, NewDaySyncCodec, PacketError, PacketLimits, ProvisionalV16ForceKickCodec,
    ProvisionalV16LocationDeltaCodec, ProvisionalV16LocationMessageCodec,
    ProvisionalV16NewDaySyncCodec, ProvisionalV16ReadySyncCodec,
    ProvisionalV16ServerToClientsCodec, ProvisionalV16StartNewDaySyncCodec,
    ProvisionalV16WarpFarmerCodec, READY_CHECK_NEW_DAY, READY_CHECK_PASS_OUT, READY_CHECK_SAVE,
    READY_CHECK_SLEEP, ReadySync, ReadySyncCodec, ReadySyncKind, ServerToClientsMessage,
    ServerToClientsMessageCodec, StartNewDaySync, StartNewDaySyncCodec, WarpFarmer,
    WarpFarmerCodec,
};
pub use schema::{
    CompressionImplementationInfo, CompressionMethodInfo, ConstantEntry, ConstantSource,
    DEFAULT_MAX_SCHEMA_BYTES, DEFAULT_MAX_SCHEMA_CONSTANTS, DEFAULT_MAX_SCHEMA_FIELDS_PER_TYPE,
    DEFAULT_MAX_SCHEMA_TYPES, DeclaredNetFieldInfo, DiagnosticsInfo, EnumEntry, ExtractionMethod,
    FieldResolution, LidgrenInfo, MultiplayerInfo, NetCompressionInfo, NetFieldEntry,
    NetFieldsTypeSchema, ProtocolSchema, ProtocolSchemaDocument, SUPPORTED_SCHEMA_VERSION,
    SYNTHETIC_OFFLINE_EXTRACTOR_VERSION, SchemaError, SchemaLimits, SourceInfo,
    synthetic_offline_document_1_6_15,
};
pub use smapi::{
    ProvisionalV16SmapiContextCodec, ProvisionalV16SmapiMessageCodec, SmapiContextParseStatus,
    SmapiModContext, SmapiModContextCodec, SmapiModInfo, SmapiModMessage, SmapiModMessageCodec,
};

/// Default UDP port used by Stardew Valley LAN multiplayer.
pub const DEFAULT_PORT: u16 = 24642;

/// Lidgren `AppIdentifier` expected by Stardew Valley clients.
pub const APP_IDENTIFIER: &str = "StardewValley";

/// Target Stardew Valley client version.
pub const TARGET_GAME_VERSION: &str = "1.6.15";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_match_target_client() {
        assert_eq!(DEFAULT_PORT, 24642);
        assert_eq!(APP_IDENTIFIER, "StardewValley");
        assert_eq!(TARGET_GAME_VERSION, "1.6.15");
    }
}
