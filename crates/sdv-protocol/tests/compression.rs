//! Integration and property-based tests for `Compressor`, compression strategies,
//! magic-byte auto-detection, and zip-bomb defenses (`M2.2`).

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::compression::{
    CodecCompressor, CompressedPayload, CompressionError, CompressionLevel, CompressionLimits,
    Compressor, CustomMagicSignature, CustomPrefixSpec, CustomPrefixedCompressor,
    DEFAULT_COMPRESSION_THRESHOLD, DetectedCompressionFormat, GzipCompressor, LengthPrefix,
    NoopCompressor, RawDeflateCompressor, StandardCompressionCodec, ZlibCompressor,
    detect_compression, detect_compression_prefix, detect_compression_with_custom,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn all_strategies_roundtrip_empty_text_and_binary() -> TestResult {
    let custom_u32_zlib = CustomPrefixSpec::new(
        "sdv_custom_zlib",
        b"SDVZ".to_vec(),
        LengthPrefix::U32Le,
        StandardCompressionCodec::Zlib,
    )?;
    let custom_u32be_raw = CustomPrefixSpec::new(
        "sdv_custom_raw_be",
        b"SDVR".to_vec(),
        LengthPrefix::U32Be,
        StandardCompressionCodec::RawDeflate,
    )?;
    let custom_i32_gzip = CustomPrefixSpec::new(
        "sdv_custom_gzip_i32",
        Vec::new(),
        LengthPrefix::I32Le,
        StandardCompressionCodec::Gzip,
    )?;
    let custom_magic_only = CustomPrefixSpec::new(
        "sdv_magic_only",
        vec![0x53, 0x44, 0x56, 0x01],
        LengthPrefix::None,
        StandardCompressionCodec::Zlib,
    )?;

    let compressors: Vec<CodecCompressor> = vec![
        CodecCompressor::none(CompressionLimits::default()),
        CodecCompressor::zlib(CompressionLevel::Default, CompressionLimits::default()),
        CodecCompressor::gzip(CompressionLevel::Fast, CompressionLimits::default()),
        CodecCompressor::raw_deflate(CompressionLevel::Best, CompressionLimits::default()),
        CodecCompressor::custom(
            custom_u32_zlib,
            CompressionLevel::custom(6)?,
            CompressionLimits::default(),
        ),
        CodecCompressor::custom(
            custom_u32be_raw,
            CompressionLevel::Default,
            CompressionLimits::default(),
        ),
        CodecCompressor::custom(
            custom_i32_gzip,
            CompressionLevel::Default,
            CompressionLimits::default(),
        ),
        CodecCompressor::custom(
            custom_magic_only,
            CompressionLevel::Default,
            CompressionLimits::default(),
        ),
    ];

    let sample_xml = "<Farmer><name>Фермер Иван</name><farm>Долина</farm></Farmer>".repeat(40);
    let payloads: &[&[u8]] = &[
        b"",
        b"short",
        sample_xml.as_bytes(),
        &[0x00, 0xFF, 0x78, 0x9C, 0x1F, 0x8B, 0x08, 0xAA, 0x55],
    ];

    for compressor in &compressors {
        assert!(!compressor.format_name().is_empty());
        for &payload in payloads {
            let compressed = compressor.compress(payload)?;
            let decompressed = compressor.decompress(&compressed)?;
            assert_eq!(decompressed.as_ref(), payload);
        }
    }
    Ok(())
}

#[test]
fn compress_above_enforces_1024_byte_threshold_and_input_limits() -> TestResult {
    assert_eq!(DEFAULT_COMPRESSION_THRESHOLD, 1024);
    let compressor = ZlibCompressor::new();

    let below = vec![b'A'; 1023];
    let at_threshold = vec![b'A'; 1024];
    let above = vec![b'A'; 1025];

    let r_below = compressor.compress_above_default(&below)?;
    assert!(!r_below.is_compressed());
    assert_eq!(r_below, CompressedPayload::Uncompressed(Bytes::from(below)));

    let r_at = compressor.compress_above_default(&at_threshold)?;
    assert!(!r_at.is_compressed());
    assert_eq!(
        r_at,
        CompressedPayload::Uncompressed(Bytes::from(at_threshold))
    );

    let r_above = compressor.compress_above_default(&above)?;
    assert!(r_above.is_compressed());
    assert!(r_above.as_bytes().len() < above.len());
    assert_eq!(compressor.decompress(r_above.as_bytes())?.as_ref(), &above);

    // Input limit enforced even below threshold.
    let small_input_limit = ZlibCompressor::with_config(
        CompressionLevel::Default,
        CompressionLimits::default().with_max_input_bytes(16),
    );
    assert_eq!(
        small_input_limit.compress_above_default(&[0u8; 17]),
        Err(CompressionError::InputTooLarge { len: 17, max: 16 })
    );

    // NoopCompressor and CodecCompressor::None must NEVER claim Compressed even above threshold.
    let noop = NoopCompressor::new();
    let noop_res = noop.compress_above_default(&above)?;
    assert!(!noop_res.is_compressed());
    assert_eq!(noop_res.as_bytes(), above.as_slice());

    let codec_none = CodecCompressor::none(CompressionLimits::default());
    let none_res = codec_none.compress_above_default(&above)?;
    assert!(!none_res.is_compressed());
    assert_eq!(none_res.as_bytes(), above.as_slice());

    // Direct or deserialized invalid CompressionLevel / CustomPrefixSpec must be rejected.
    let bad_level_codec =
        ZlibCompressor::with_config(CompressionLevel::Custom(99), CompressionLimits::default());
    assert_eq!(
        bad_level_codec.compress(b"abc"),
        Err(CompressionError::InvalidCompressionLevel(99))
    );
    assert!(serde_json::from_str::<CompressionLevel>(r#"{"Custom":99}"#).is_err());
    assert!(
        serde_json::from_str::<CustomPrefixSpec>(
            r#"{"name":"","magic":[],"length_prefix":"None","inner":"Zlib"}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn detector_distinguishes_standard_and_length_prefixed_formats() -> TestResult {
    let payload = "Привет, Stardew Valley 1.6.15! ".repeat(80);
    let limits = CompressionLimits::default();

    let zlib_bytes = ZlibCompressor::new().compress(payload.as_bytes())?;
    let det_zlib = detect_compression(&zlib_bytes, limits);
    assert_eq!(det_zlib.format, DetectedCompressionFormat::Zlib);
    assert_eq!(det_zlib.header_offset, 0);
    assert!(det_zlib.verified_by_probe);
    assert!(!det_zlib.exceeded_probe_limit);
    assert!(det_zlib.is_compressed());

    let gzip_bytes = GzipCompressor::new().compress(payload.as_bytes())?;
    let det_gzip = detect_compression(&gzip_bytes, limits);
    assert_eq!(det_gzip.format, DetectedCompressionFormat::Gzip);
    assert_eq!(det_gzip.header_offset, 0);
    assert!(det_gzip.verified_by_probe);

    let raw_bytes = RawDeflateCompressor::new().compress(payload.as_bytes())?;
    let det_raw = detect_compression(&raw_bytes, limits);
    assert_eq!(det_raw.format, DetectedCompressionFormat::RawDeflate);
    assert_eq!(det_raw.header_offset, 0);
    assert!(det_raw.verified_by_probe);

    // 4-byte LE length-prefixed Zlib and Gzip (common .NET NetCompression wire pattern).
    let len_prefixed_zlib = CustomPrefixedCompressor::new(
        CustomPrefixSpec::new(
            "len_zlib",
            Vec::new(),
            LengthPrefix::U32Le,
            StandardCompressionCodec::Zlib,
        )?,
        CompressionLevel::Default,
        limits,
    )
    .compress(payload.as_bytes())?;
    let det_lp_zlib = detect_compression(&len_prefixed_zlib, limits);
    assert_eq!(
        det_lp_zlib.format,
        DetectedCompressionFormat::LengthPrefixedZlib {
            declared_len: u32::try_from(payload.len())?,
        }
    );
    assert_eq!(det_lp_zlib.header_offset, 4);
    assert!(det_lp_zlib.verified_by_probe);

    let len_prefixed_gzip = CustomPrefixedCompressor::new(
        CustomPrefixSpec::new(
            "len_gzip",
            Vec::new(),
            LengthPrefix::U32Le,
            StandardCompressionCodec::Gzip,
        )?,
        CompressionLevel::Default,
        limits,
    )
    .compress(payload.as_bytes())?;
    let det_lp_gzip = detect_compression(&len_prefixed_gzip, limits);
    assert_eq!(
        det_lp_gzip.format,
        DetectedCompressionFormat::LengthPrefixedGzip {
            declared_len: u32::try_from(payload.len())?,
        }
    );
    assert_eq!(det_lp_gzip.header_offset, 4);
    assert!(det_lp_gzip.verified_by_probe);
    Ok(())
}

#[test]
fn detector_handles_custom_prefix_truncated_chunks_and_avoids_false_positives() -> TestResult {
    let payload = "Привет, Stardew Valley 1.6.15! ".repeat(80);
    let limits = CompressionLimits::default();
    let gzip_bytes = GzipCompressor::new().compress(payload.as_bytes())?;

    // Registered custom magic takes priority over everything.
    let custom_spec = CustomPrefixSpec::new(
        "sdv_net_v1",
        b"SDV1".to_vec(),
        LengthPrefix::U32Le,
        StandardCompressionCodec::Zlib,
    )?;
    let custom_sig = CustomMagicSignature::from_spec(&custom_spec)
        .ok_or("expected custom signature for non-empty magic")?;
    let custom_bytes =
        CustomPrefixedCompressor::new(custom_spec, CompressionLevel::Default, limits)
            .compress(payload.as_bytes())?;
    let det_custom =
        detect_compression_with_custom(&custom_bytes, std::slice::from_ref(&custom_sig), limits);
    assert_eq!(
        det_custom.format,
        DetectedCompressionFormat::Custom {
            name: "sdv_net_v1".to_owned(),
        }
    );
    assert_eq!(det_custom.header_offset, 0);

    // Prefix-only detection works on truncated first chunks (without decompressing).
    let truncated_gzip = &gzip_bytes[..10];
    let pref_gzip = detect_compression_prefix(truncated_gzip, &[])
        .ok_or("expected gzip prefix detection on 10-byte chunk")?;
    assert_eq!(pref_gzip.format, DetectedCompressionFormat::Gzip);
    assert!(!pref_gzip.verified_by_probe);

    let pref_custom = detect_compression_prefix(&custom_bytes[..4], &[custom_sig])
        .ok_or("expected custom prefix detection")?;
    assert_eq!(
        pref_custom.format,
        DetectedCompressionFormat::Custom {
            name: "sdv_net_v1".to_owned(),
        }
    );

    // Plain text, empty input, and deceptive headers followed by garbage must NOT false-positive.
    assert_eq!(
        detect_compression(b"", limits).format,
        DetectedCompressionFormat::Uncompressed
    );
    assert_eq!(
        detect_compression(payload.as_bytes(), limits).format,
        DetectedCompressionFormat::Uncompressed
    );
    assert_eq!(
        detect_compression(&[0x78, 0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01], limits).format,
        DetectedCompressionFormat::Uncompressed
    );
    assert_eq!(
        detect_compression(
            &[0x1F, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0],
            limits
        )
        .format,
        DetectedCompressionFormat::Uncompressed
    );
    Ok(())
}

#[test]
fn zip_bomb_is_stopped_by_decompressed_limit_and_expansion_ratio() -> TestResult {
    // 4 MiB of zeros compresses into a few KiB (~1000x ratio) — classic zip-bomb.
    let bomb_plain = vec![0u8; 4 * 1024 * 1024];
    let encoder_limits = CompressionLimits::default()
        .with_max_input_bytes(8 * 1024 * 1024)
        .with_max_decompressed_bytes(8 * 1024 * 1024);

    let zlib_bomb = ZlibCompressor::with_config(CompressionLevel::Best, encoder_limits)
        .compress(&bomb_plain)?;
    let gzip_bomb = GzipCompressor::with_config(CompressionLevel::Best, encoder_limits)
        .compress(&bomb_plain)?;
    let raw_bomb = RawDeflateCompressor::with_config(CompressionLevel::Best, encoder_limits)
        .compress(&bomb_plain)?;
    let custom_spec = CustomPrefixSpec::new(
        "bomb_custom",
        b"BM".to_vec(),
        LengthPrefix::U32Le,
        StandardCompressionCodec::Zlib,
    )?;
    let custom_bomb =
        CustomPrefixedCompressor::new(custom_spec.clone(), CompressionLevel::Best, encoder_limits)
            .compress(&bomb_plain)?;

    assert!(zlib_bomb.len() < 16 * 1024);
    assert!(gzip_bomb.len() < 16 * 1024);
    assert!(raw_bomb.len() < 16 * 1024);

    // Strict 64 KiB decompressed cap must reject every strategy without OOM.
    let tight_limits = CompressionLimits::default().with_max_decompressed_bytes(64 * 1024);
    assert_eq!(
        ZlibCompressor::with_config(CompressionLevel::Default, tight_limits).decompress(&zlib_bomb),
        Err(CompressionError::DecompressedLimitExceeded { max: 64 * 1024 })
    );
    assert_eq!(
        GzipCompressor::with_config(CompressionLevel::Default, tight_limits).decompress(&gzip_bomb),
        Err(CompressionError::DecompressedLimitExceeded { max: 64 * 1024 })
    );
    assert_eq!(
        RawDeflateCompressor::with_config(CompressionLevel::Default, tight_limits)
            .decompress(&raw_bomb),
        Err(CompressionError::DecompressedLimitExceeded { max: 64 * 1024 })
    );
    // Custom prefix catches oversized declared_len BEFORE even starting decompression.
    assert_eq!(
        CustomPrefixedCompressor::new(custom_spec.clone(), CompressionLevel::Default, tight_limits)
            .decompress(&custom_bomb),
        Err(CompressionError::DeclaredLengthExceeded {
            declared: 4 * 1024 * 1024,
            max: 64 * 1024,
        })
    );

    // Expansion ratio guard also stops high-ratio bombs even within max_decompressed_bytes.
    let ratio_limits = CompressionLimits::default()
        .with_max_decompressed_bytes(8 * 1024 * 1024)
        .with_max_expansion_ratio(Some(20));
    assert!(matches!(
        ZlibCompressor::with_config(CompressionLevel::Default, ratio_limits).decompress(&zlib_bomb),
        Err(CompressionError::ExpansionRatioExceeded { max_ratio: 20, .. })
    ));

    // Detector also survives zip-bombs safely within tight probe limits and marks exceeded_probe_limit.
    let det_bomb = detect_compression(&zlib_bomb, tight_limits);
    assert_eq!(det_bomb.format, DetectedCompressionFormat::Zlib);
    assert!(det_bomb.verified_by_probe);
    assert!(det_bomb.exceeded_probe_limit);

    // Forged huge declared length in a tiny 10-byte custom buffer fails before allocation.
    let mut forged = Vec::from(&b"BM"[..]);
    forged.extend_from_slice(&u32::MAX.to_le_bytes());
    forged.extend_from_slice(&[0x78, 0x9C, 0x03, 0x00]);
    assert_eq!(
        CustomPrefixedCompressor::new(custom_spec, CompressionLevel::Default, tight_limits)
            .decompress(&forged),
        Err(CompressionError::DeclaredLengthExceeded {
            declared: u32::MAX as usize,
            max: 64 * 1024,
        })
    );
    Ok(())
}

#[test]
fn malformed_streams_trailing_bytes_and_custom_spec_validation() -> TestResult {
    let zlib = ZlibCompressor::new();
    let gzip = GzipCompressor::new();
    let raw = RawDeflateCompressor::new();

    // Empty slices are invalid compressed streams.
    assert!(matches!(
        zlib.decompress(b""),
        Err(CompressionError::InvalidStream(_))
    ));
    assert!(matches!(
        gzip.decompress(b""),
        Err(CompressionError::InvalidStream(_))
    ));
    assert!(matches!(
        raw.decompress(b""),
        Err(CompressionError::InvalidStream(_))
    ));

    // Trailing garbage bytes after a valid stream are rejected.
    let mut with_tail = zlib.compress(b"hello world")?.to_vec();
    with_tail.extend_from_slice(&[0xDE, 0xAD]);
    assert_eq!(
        zlib.decompress(&with_tail),
        Err(CompressionError::TrailingBytes(2))
    );

    let mut gzip_tail = gzip.compress(b"hello world")?.to_vec();
    gzip_tail.push(0xFF);
    assert_eq!(
        gzip.decompress(&gzip_tail),
        Err(CompressionError::TrailingBytes(1))
    );

    // Corrupted checksum/data rejected cleanly.
    let mut corrupted = zlib.compress(b"important game state")?.to_vec();
    if let Some(last) = corrupted.last_mut() {
        *last ^= 0xFF;
    }
    assert!(matches!(
        zlib.decompress(&corrupted),
        Err(CompressionError::InvalidStream(_))
    ));

    // CustomPrefixSpec validation and mismatched declared length check.
    assert!(matches!(
        CustomPrefixSpec::new(
            "",
            b"M".to_vec(),
            LengthPrefix::None,
            StandardCompressionCodec::Zlib
        ),
        Err(CompressionError::InvalidCustomSpec(_))
    ));
    assert!(matches!(
        CustomPrefixSpec::new(
            "empty_hdr",
            Vec::new(),
            LengthPrefix::None,
            StandardCompressionCodec::Zlib
        ),
        Err(CompressionError::InvalidCustomSpec(_))
    ));
    assert!(matches!(
        CompressionLevel::custom(10),
        Err(CompressionError::InvalidCompressionLevel(10))
    ));

    let spec_i32 = CustomPrefixSpec::new(
        "neg_check",
        b"N".to_vec(),
        LengthPrefix::I32Le,
        StandardCompressionCodec::Zlib,
    )?;
    let custom = CustomPrefixedCompressor::new(
        spec_i32,
        CompressionLevel::Default,
        CompressionLimits::default(),
    );
    let mut bad_neg = vec![b'N'];
    bad_neg.extend_from_slice(&(-5i32).to_le_bytes());
    assert_eq!(
        custom.decompress(&bad_neg),
        Err(CompressionError::NegativeDeclaredLength(-5))
    );

    // Wrong magic prefix rejected.
    assert_eq!(
        custom.decompress(b"X12345678"),
        Err(CompressionError::InvalidMagicPrefix)
    );

    // Tampered declared length != actual decompressed length rejected.
    let mut wrong_len = custom.compress(b"abcd")?.to_vec();
    wrong_len[1..5].copy_from_slice(&5i32.to_le_bytes());
    assert_eq!(
        custom.decompress(&wrong_len),
        Err(CompressionError::DeclaredLengthMismatch {
            declared: 5,
            actual: 4,
        })
    );

    // Noop compressor honors max_decompressed_bytes too.
    let noop =
        NoopCompressor::with_limits(CompressionLimits::default().with_max_decompressed_bytes(3));
    assert_eq!(
        noop.decompress(b"1234"),
        Err(CompressionError::DecompressedLimitExceeded { max: 3 })
    );
    Ok(())
}

proptest! {
    #[test]
    fn prop_all_standard_and_custom_codecs_roundtrip_and_detect(
        data in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let limits = CompressionLimits::default();

        let zlib = ZlibCompressor::new();
        let z_enc = zlib.compress(&data);
        prop_assert!(z_enc.is_ok());
        if let Ok(z_bytes) = z_enc {
            prop_assert_eq!(zlib.decompress(&z_bytes), Ok(Bytes::from(data.clone())));
            let det = detect_compression(&z_bytes, limits);
            prop_assert_eq!(det.format, DetectedCompressionFormat::Zlib);
            prop_assert!(det.verified_by_probe);
        }

        let gzip = GzipCompressor::new();
        let g_enc = gzip.compress(&data);
        prop_assert!(g_enc.is_ok());
        if let Ok(g_bytes) = g_enc {
            prop_assert_eq!(gzip.decompress(&g_bytes), Ok(Bytes::from(data.clone())));
            let det = detect_compression(&g_bytes, limits);
            prop_assert_eq!(det.format, DetectedCompressionFormat::Gzip);
            prop_assert!(det.verified_by_probe);
        }

        let raw = RawDeflateCompressor::new();
        let r_enc = raw.compress(&data);
        prop_assert!(r_enc.is_ok());
        if let Ok(r_bytes) = r_enc {
            prop_assert_eq!(raw.decompress(&r_bytes), Ok(Bytes::from(data.clone())));
            let det = detect_compression(&r_bytes, limits);
            prop_assert_eq!(det.format, DetectedCompressionFormat::RawDeflate);
            prop_assert!(det.verified_by_probe);
        }

        let spec = CustomPrefixSpec::new(
            "prop_custom",
            b"PM".to_vec(),
            LengthPrefix::U32Le,
            StandardCompressionCodec::Zlib,
        );
        prop_assert!(spec.is_ok());
        if let Ok(spec) = spec {
            let custom = CustomPrefixedCompressor::new(spec, CompressionLevel::Default, limits);
            let c_enc = custom.compress(&data);
            prop_assert!(c_enc.is_ok());
            if let Ok(c_bytes) = c_enc {
                prop_assert_eq!(custom.decompress(&c_bytes), Ok(Bytes::from(data)));
            }
        }
    }

    #[test]
    fn prop_decompress_and_detect_never_panic_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let tight = CompressionLimits::default().with_max_decompressed_bytes(16 * 1024);
        let _ = ZlibCompressor::with_config(CompressionLevel::Default, tight).decompress(&raw);
        let _ = GzipCompressor::with_config(CompressionLevel::Default, tight).decompress(&raw);
        let _ = RawDeflateCompressor::with_config(CompressionLevel::Default, tight).decompress(&raw);
        let _ = detect_compression(&raw, tight);
        let _ = detect_compression_prefix(&raw, &[]);
    }
}
