//! Unit and property-based tests for the versioned `.vcap` capture format (`M1.6`).

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::capture::{
    CaptureAnnotation, CaptureError, CaptureLimits, CaptureReader, CaptureRecord, CaptureWriter,
    Direction, SessionMetadata, VCAP_FORMAT_VERSION, VCAP_HEADER_FIXED_LEN, VCAP_MAGIC, crc32_ieee,
};

fn v4_addr(octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet)), port)
}

fn v6_addr(last: u16, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, last)), port)
}

fn sample_metadata() -> SessionMetadata {
    SessionMetadata {
        started_at_unix_micros: Some(1_733_312_345_678_901),
        listen_addr: Some(v4_addr(1, 24643)),
        upstream_addr: Some(v4_addr(1, 24642)),
        game_version: Some("1.6.15".to_owned()),
        notes: Some("Тестовый дамп лобби и чата".to_owned()),
    }
}

fn sample_records() -> Vec<CaptureRecord> {
    vec![
        CaptureRecord {
            timestamp_micros: 0,
            direction: Direction::C2S,
            source: v4_addr(1, 50_001),
            destination: v4_addr(1, 24_643),
            datagram: Bytes::from_static(&[136, 0, 0, 0, 0]),
            annotations: vec![CaptureAnnotation {
                kind: "lidgren.control".to_owned(),
                summary: "Discovery (0B)".to_owned(),
                wire_type: Some(136),
                sequence: Some(0),
                payload_len: Some(0),
            }],
        },
        CaptureRecord {
            timestamp_micros: 1_250,
            direction: Direction::S2C,
            source: v6_addr(1, 24_642),
            destination: v6_addr(1, 50_001),
            datagram: Bytes::new(),
            annotations: Vec::new(),
        },
        CaptureRecord {
            timestamp_micros: 1_250,
            direction: Direction::C2S,
            source: v4_addr(2, 51_234),
            destination: v4_addr(3, 24_642),
            datagram: Bytes::from(vec![0xAB; 1_400]),
            annotations: vec![
                CaptureAnnotation {
                    kind: "lidgren.unknown".to_owned(),
                    summary: "Unknown(142) provisional ExpandMTU".to_owned(),
                    wire_type: Some(142),
                    sequence: None,
                    payload_len: Some(1_395),
                },
                CaptureAnnotation {
                    kind: "note".to_owned(),
                    summary: "кириллица UTF-8 проверка".to_owned(),
                    wire_type: None,
                    sequence: Some(42),
                    payload_len: None,
                },
            ],
        },
    ]
}

fn encode_capture(
    header: SessionMetadata,
    records: &[CaptureRecord],
) -> Result<Vec<u8>, CaptureError> {
    let mut writer = CaptureWriter::new(Vec::new(), header)?;
    for record in records {
        writer.write_record(record)?;
    }
    writer.flush()?;
    Ok(writer.into_inner())
}

#[test]
fn crc32_ieee_matches_standard_check_vector() {
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
}

#[test]
fn empty_capture_roundtrips_metadata_and_clean_eof() -> Result<(), CaptureError> {
    let meta = SessionMetadata::default();
    let bytes = encode_capture(meta.clone(), &[])?;

    assert_eq!(&bytes[0..4], &VCAP_MAGIC);
    let mut reader = CaptureReader::new(Cursor::new(bytes))?;
    assert_eq!(reader.format_version(), VCAP_FORMAT_VERSION);
    assert_eq!(reader.header(), &meta);
    assert_eq!(reader.records_read(), 0);
    assert_eq!(reader.next_record()?, None);
    assert_eq!(reader.next_record()?, None);
    Ok(())
}

#[test]
fn rich_records_roundtrip_via_iterator_and_metadata() -> Result<(), CaptureError> {
    let meta = sample_metadata();
    let records = sample_records();
    let bytes = encode_capture(meta.clone(), &records)?;

    let reader = CaptureReader::new(Cursor::new(bytes))?;
    assert_eq!(reader.format_version(), VCAP_FORMAT_VERSION);
    assert_eq!(reader.header(), &meta);

    let decoded: Vec<CaptureRecord> = reader.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(decoded, records);
    Ok(())
}

#[test]
fn rejects_invalid_magic_and_unsupported_versions_and_flags() -> Result<(), CaptureError> {
    let valid = encode_capture(sample_metadata(), &sample_records())?;

    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"PCAP");
    assert!(matches!(
        CaptureReader::new(Cursor::new(bad_magic)),
        Err(CaptureError::InvalidMagic { found }) if found == *b"PCAP"
    ));

    for unsupported_version in [0u16, 2u16, 999u16] {
        let mut bad_ver = valid.clone();
        bad_ver[4..6].copy_from_slice(&unsupported_version.to_le_bytes());
        assert!(matches!(
            CaptureReader::new(Cursor::new(bad_ver)),
            Err(CaptureError::UnsupportedVersion {
                found,
                supported: VCAP_FORMAT_VERSION,
            }) if found == unsupported_version
        ));
    }

    let mut bad_flags = valid;
    bad_flags[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
    assert!(matches!(
        CaptureReader::new(Cursor::new(bad_flags)),
        Err(CaptureError::UnsupportedFlags { flags: 1 })
    ));

    Ok(())
}

#[test]
fn detects_truncation_at_every_header_and_record_offset() -> Result<(), CaptureError> {
    let records = sample_records();
    let full = encode_capture(sample_metadata(), &records)?;

    let meta_len = u32::from_le_bytes([full[8], full[9], full[10], full[11]]) as usize;
    let header_end = VCAP_HEADER_FIXED_LEN + meta_len;

    for cut in 0..header_end {
        let res = CaptureReader::new(Cursor::new(&full[..cut]));
        assert!(
            matches!(res, Err(CaptureError::TruncatedHeader { .. })),
            "expected TruncatedHeader at cut={cut}, got {res:?}"
        );
    }

    let mut record_boundaries = Vec::new();
    let mut pos = header_end;
    while pos < full.len() {
        let len =
            u32::from_le_bytes([full[pos], full[pos + 1], full[pos + 2], full[pos + 3]]) as usize;
        pos += 8 + len;
        record_boundaries.push(pos);
    }
    assert_eq!(record_boundaries.len(), records.len());
    assert_eq!(record_boundaries.last().copied(), Some(full.len()));

    for cut in (header_end + 1)..full.len() {
        let mut reader = CaptureReader::new(Cursor::new(&full[..cut]))?;
        let mut saw_truncation = false;
        let mut decoded_count = 0usize;
        loop {
            match reader.next_record() {
                Ok(Some(_)) => decoded_count += 1,
                Ok(None) => break,
                Err(CaptureError::TruncatedRecord { .. }) => {
                    saw_truncation = true;
                    break;
                }
                Err(other) => {
                    return Err(CaptureError::MalformedRecord {
                        detail: match other {
                            CaptureError::ChecksumMismatch { .. } => "unexpected checksum error",
                            _ => "unexpected non-truncation error",
                        },
                    });
                }
            }
        }
        if let Some(boundary_idx) = record_boundaries.iter().position(|&b| b == cut) {
            assert!(
                !saw_truncation,
                "exact boundary cut={cut} must be clean EOF"
            );
            assert_eq!(decoded_count, boundary_idx + 1);
        } else {
            assert!(
                saw_truncation,
                "mid-record cut={cut} decoded {decoded_count}/{} records without TruncatedRecord",
                records.len()
            );
        }
    }

    Ok(())
}

#[test]
fn detects_single_bit_corruption_in_header_and_record_payloads() -> Result<(), CaptureError> {
    let full = encode_capture(sample_metadata(), &sample_records())?;
    let meta_len = u32::from_le_bytes([full[8], full[9], full[10], full[11]]) as usize;
    let header_end = VCAP_HEADER_FIXED_LEN + meta_len;

    // Flip a bit in metadata body.
    let mut corrupt_meta = full.clone();
    corrupt_meta[VCAP_HEADER_FIXED_LEN] ^= 0x01;
    assert!(matches!(
        CaptureReader::new(Cursor::new(corrupt_meta)),
        Err(CaptureError::ChecksumMismatch {
            section: "header",
            ..
        })
    ));

    // Flip a bit in the first record body.
    let mut corrupt_rec = full;
    corrupt_rec[header_end + 8] ^= 0x80;
    let mut reader = CaptureReader::new(Cursor::new(corrupt_rec))?;
    assert!(matches!(
        reader.next_record(),
        Err(CaptureError::ChecksumMismatch {
            section: "record",
            ..
        })
    ));

    Ok(())
}

#[test]
fn enforces_pre_allocation_oom_limits_on_read_and_write() -> Result<(), CaptureError> {
    // 1. Reader rejects crafted u32::MAX metadata length without allocating.
    let mut huge_meta = Vec::new();
    huge_meta.extend_from_slice(&VCAP_MAGIC);
    huge_meta.extend_from_slice(&VCAP_FORMAT_VERSION.to_le_bytes());
    huge_meta.extend_from_slice(&0u16.to_le_bytes());
    huge_meta.extend_from_slice(&u32::MAX.to_le_bytes());
    huge_meta.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        CaptureReader::new(Cursor::new(huge_meta)),
        Err(CaptureError::MetadataTooLarge { .. })
    ));

    // 2. Reader rejects crafted u32::MAX record length without allocating.
    let mut huge_record = encode_capture(SessionMetadata::default(), &[])?;
    huge_record.extend_from_slice(&u32::MAX.to_le_bytes());
    huge_record.extend_from_slice(&0u32.to_le_bytes());
    let mut reader = CaptureReader::new(Cursor::new(huge_record))?;
    assert!(matches!(
        reader.next_record(),
        Err(CaptureError::RecordTooLarge { .. })
    ));

    // 3. Writer enforces datagram limit and annotation limit.
    let strict_limits = CaptureLimits::default()
        .with_max_datagram_bytes(16)
        .with_max_annotations_per_record(1)
        .with_max_text_bytes(12);
    let mut writer =
        CaptureWriter::with_limits(Vec::new(), SessionMetadata::default(), strict_limits)?;

    let oversized_dgram = CaptureRecord {
        timestamp_micros: 10,
        direction: Direction::C2S,
        source: v4_addr(1, 1000),
        destination: v4_addr(1, 2000),
        datagram: Bytes::from(vec![0u8; 17]),
        annotations: Vec::new(),
    };
    assert!(matches!(
        writer.write_record(&oversized_dgram),
        Err(CaptureError::DatagramTooLarge { len: 17, max: 16 })
    ));

    let too_many_annotations = CaptureRecord {
        timestamp_micros: 20,
        direction: Direction::S2C,
        source: v4_addr(1, 2000),
        destination: v4_addr(1, 1000),
        datagram: Bytes::from_static(&[1, 2]),
        annotations: vec![
            CaptureAnnotation {
                kind: "a".to_owned(),
                summary: "b".to_owned(),
                wire_type: None,
                sequence: None,
                payload_len: None,
            },
            CaptureAnnotation {
                kind: "c".to_owned(),
                summary: "d".to_owned(),
                wire_type: None,
                sequence: None,
                payload_len: None,
            },
        ],
    };
    assert!(matches!(
        writer.write_record(&too_many_annotations),
        Err(CaptureError::TooManyAnnotations { count: 2, max: 1 })
    ));

    Ok(())
}

#[test]
fn enforces_monotonic_timestamps_on_write_and_read() -> Result<(), CaptureError> {
    let mut writer = CaptureWriter::new(Vec::new(), SessionMetadata::default())?;
    let first = CaptureRecord {
        timestamp_micros: 500,
        direction: Direction::C2S,
        source: v4_addr(1, 1000),
        destination: v4_addr(1, 2000),
        datagram: Bytes::from_static(&[1]),
        annotations: Vec::new(),
    };
    let backward = CaptureRecord {
        timestamp_micros: 499,
        ..first.clone()
    };
    writer.write_record(&first)?;
    assert!(matches!(
        writer.write_record(&backward),
        Err(CaptureError::NonMonotonicTimestamp {
            record_index: 1,
            previous: 500,
            current: 499,
        })
    ));

    // Craft a valid-CRC stream whose second record moves timestamp backward.
    let mut second_ok = first.clone();
    second_ok.timestamp_micros = 600;
    writer.write_record(&second_ok)?;
    let mut raw = writer.into_inner();
    let meta_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let first_rec_start = VCAP_HEADER_FIXED_LEN + meta_len;
    let first_rec_len = u32::from_le_bytes([
        raw[first_rec_start],
        raw[first_rec_start + 1],
        raw[first_rec_start + 2],
        raw[first_rec_start + 3],
    ]) as usize;
    let second_rec_start = first_rec_start + 8 + first_rec_len;
    let second_rec_len = u32::from_le_bytes([
        raw[second_rec_start],
        raw[second_rec_start + 1],
        raw[second_rec_start + 2],
        raw[second_rec_start + 3],
    ]) as usize;
    let body_start = second_rec_start + 8;
    // Overwrite timestamp_micros to 400 and recompute CRC32 so checksum passes.
    raw[body_start..body_start + 8].copy_from_slice(&400u64.to_le_bytes());
    let new_crc = crc32_ieee(&raw[body_start..body_start + second_rec_len]);
    raw[second_rec_start + 4..second_rec_start + 8].copy_from_slice(&new_crc.to_le_bytes());

    let mut reader = CaptureReader::new(Cursor::new(raw))?;
    assert_eq!(reader.next_record()?, Some(first));
    assert!(matches!(
        reader.next_record(),
        Err(CaptureError::NonMonotonicTimestamp {
            record_index: 1,
            previous: 500,
            current: 400,
        })
    ));

    Ok(())
}

#[test]
fn rejects_trailing_bytes_and_invalid_utf8_even_with_valid_crc() -> Result<(), CaptureError> {
    let mut raw = encode_capture(SessionMetadata::default(), &[])?;

    // Append a malformed record with valid CRC32 but invalid direction byte `9`.
    let mut bad_body = Vec::new();
    bad_body.extend_from_slice(&10u64.to_le_bytes());
    bad_body.push(9u8); // invalid direction
    bad_body.extend_from_slice(&[4, 127, 0, 0, 1, 0x39, 0x05]);
    bad_body.extend_from_slice(&[4, 127, 0, 0, 1, 0x3A, 0x05]);
    bad_body.extend_from_slice(&0u32.to_le_bytes());
    bad_body.extend_from_slice(&0u16.to_le_bytes());
    let crc = crc32_ieee(&bad_body);
    raw.extend_from_slice(&(bad_body.len() as u32).to_le_bytes());
    raw.extend_from_slice(&crc.to_le_bytes());
    raw.extend_from_slice(&bad_body);

    let mut reader = CaptureReader::new(Cursor::new(raw))?;
    assert!(matches!(
        reader.next_record(),
        Err(CaptureError::InvalidDirection { raw: 9 })
    ));

    // Append a valid record with 1 extra trailing byte and recomputed CRC32.
    let mut raw2 = encode_capture(SessionMetadata::default(), &[])?;
    bad_body[8] = 0; // valid C2S direction
    bad_body.push(0xFF); // extra trailing byte
    let crc2 = crc32_ieee(&bad_body);
    raw2.extend_from_slice(&(bad_body.len() as u32).to_le_bytes());
    raw2.extend_from_slice(&crc2.to_le_bytes());
    raw2.extend_from_slice(&bad_body);

    let mut reader2 = CaptureReader::new(Cursor::new(raw2))?;
    assert!(matches!(
        reader2.next_record(),
        Err(CaptureError::TrailingBytes {
            section: "record",
            trailing: 1,
        })
    ));

    // Invalid UTF-8 inside metadata game_version with valid CRC32.
    let mut bad_meta_body = Vec::new();
    bad_meta_body.push(0b0000_1000); // has game_version
    bad_meta_body.extend_from_slice(&2u16.to_le_bytes());
    bad_meta_body.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8
    let mut raw_meta = Vec::new();
    raw_meta.extend_from_slice(&VCAP_MAGIC);
    raw_meta.extend_from_slice(&VCAP_FORMAT_VERSION.to_le_bytes());
    raw_meta.extend_from_slice(&0u16.to_le_bytes());
    raw_meta.extend_from_slice(&(bad_meta_body.len() as u32).to_le_bytes());
    raw_meta.extend_from_slice(&crc32_ieee(&bad_meta_body).to_le_bytes());
    raw_meta.extend_from_slice(&bad_meta_body);

    assert!(matches!(
        CaptureReader::new(Cursor::new(raw_meta)),
        Err(CaptureError::InvalidUtf8 {
            field: "game_version",
        })
    ));

    Ok(())
}

#[test]
fn rejects_invalid_capture_limits_and_roundtrips_json_types()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        CaptureLimits::default()
            .with_max_metadata_bytes(0)
            .validate(),
        Err(CaptureError::InvalidLimit {
            field: "max_metadata_bytes",
        })
    ));
    assert!(matches!(
        CaptureLimits::default().with_max_record_bytes(0).validate(),
        Err(CaptureError::InvalidLimit {
            field: "max_record_bytes",
        })
    ));
    assert!(matches!(
        CaptureLimits::default().with_max_text_bytes(0).validate(),
        Err(CaptureError::InvalidLimit {
            field: "max_text_bytes",
        })
    ));
    assert!(matches!(
        CaptureLimits::default()
            .with_max_annotations_per_record(usize::from(u16::MAX) + 1)
            .validate(),
        Err(CaptureError::InvalidLimit {
            field: "max_annotations_per_record",
        })
    ));

    let meta = sample_metadata();
    let json = serde_json::to_string(&meta)?;
    let parsed: SessionMetadata = serde_json::from_str(&json)?;
    assert_eq!(parsed, meta);

    let dir_json = serde_json::to_string(&Direction::C2S)?;
    assert_eq!(dir_json, "\"c2s\"");
    assert_eq!(
        serde_json::from_str::<Direction>("\"s2c\"")?,
        Direction::S2C
    );
    Ok(())
}

fn arb_socket_addr() -> impl Strategy<Value = SocketAddr> {
    prop_oneof![
        (any::<[u8; 4]>(), any::<u16>())
            .prop_map(|(ip, port)| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)),
        (any::<[u8; 16]>(), any::<u16>())
            .prop_map(|(ip, port)| SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)),
    ]
}

fn arb_short_string() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..32).prop_map(|chars| chars.into_iter().collect())
}

fn arb_metadata() -> impl Strategy<Value = SessionMetadata> {
    (
        proptest::option::of(any::<u64>()),
        proptest::option::of(arb_socket_addr()),
        proptest::option::of(arb_socket_addr()),
        proptest::option::of(arb_short_string()),
        proptest::option::of(arb_short_string()),
    )
        .prop_map(
            |(started_at_unix_micros, listen_addr, upstream_addr, game_version, notes)| {
                SessionMetadata {
                    started_at_unix_micros,
                    listen_addr,
                    upstream_addr,
                    game_version,
                    notes,
                }
            },
        )
}

fn arb_direction() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::C2S), Just(Direction::S2C)]
}

fn arb_annotation() -> impl Strategy<Value = CaptureAnnotation> {
    (
        arb_short_string(),
        arb_short_string(),
        proptest::option::of(any::<u8>()),
        proptest::option::of(any::<u16>()),
        proptest::option::of(any::<u32>()),
    )
        .prop_map(
            |(kind, summary, wire_type, sequence, payload_len)| CaptureAnnotation {
                kind,
                summary,
                wire_type,
                sequence,
                payload_len,
            },
        )
}

fn arb_monotonic_records() -> impl Strategy<Value = Vec<CaptureRecord>> {
    proptest::collection::vec(
        (
            0u64..100_000,
            arb_direction(),
            arb_socket_addr(),
            arb_socket_addr(),
            proptest::collection::vec(any::<u8>(), 0..512),
            proptest::collection::vec(arb_annotation(), 0..6),
        ),
        0..16,
    )
    .prop_map(|items| {
        let mut ts = 0u64;
        items
            .into_iter()
            .map(
                |(delta, direction, source, destination, datagram, annotations)| {
                    ts = ts.saturating_add(delta);
                    CaptureRecord {
                        timestamp_micros: ts,
                        direction,
                        source,
                        destination,
                        datagram: Bytes::from(datagram),
                        annotations,
                    }
                },
            )
            .collect()
    })
}

proptest! {
    #[test]
    fn proptest_vcap_stream_roundtrip(
        meta in arb_metadata(),
        records in arb_monotonic_records(),
    ) {
        let mut writer = CaptureWriter::new(Vec::new(), meta.clone())
            .map_err(|err| TestCaseError::fail(format!("writer init failed: {err}")))?;
        for record in &records {
            writer.write_record(record)
                .map_err(|err| TestCaseError::fail(format!("write_record failed: {err}")))?;
        }
        writer.flush()
            .map_err(|err| TestCaseError::fail(format!("flush failed: {err}")))?;
        prop_assert_eq!(writer.record_count(), records.len() as u64);

        let raw = writer.into_inner();
        let reader = CaptureReader::new(Cursor::new(raw))
            .map_err(|err| TestCaseError::fail(format!("reader init failed: {err}")))?;
        prop_assert_eq!(reader.format_version(), VCAP_FORMAT_VERSION);
        prop_assert_eq!(reader.header(), &meta);

        let decoded: Vec<CaptureRecord> = reader
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| TestCaseError::fail(format!("read failed: {err}")))?;
        prop_assert_eq!(decoded, records);
    }

    #[test]
    fn proptest_vcap_reader_never_panics_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        if let Ok(mut reader) = CaptureReader::new(Cursor::new(raw)) {
            while let Ok(Some(_)) = reader.next_record() {}
        }
    }
}
