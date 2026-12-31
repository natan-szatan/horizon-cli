//! Security and functional tests: HENC file encryption, keystore, HLOG format
//! (integrity, tamper detection, rotation, password mode, exports), redaction,
//! rule-based analysis and consent-gated AI diagnostic export.

use horizon_core::config::HorizonPaths;
use horizon_core::time::now_unix;
use horizon_crypto::aead::Key32;
use horizon_crypto::file::{read_header as henc_read_header, EncryptedFile};
use horizon_crypto::kdf::Argon2Params;
use horizon_crypto::keystore::{KeyStore, StoreCrypto};
use horizon_crypto::sign::Keypair;
use horizon_diagnostics::{analyze_records, audit_ai_export, build_ai_context, AiContextRequest, Redactor};
use horizon_logging::*;
use horizon_registry::Registry;
use std::fs;

fn test_paths(root: &std::path::Path) -> HorizonPaths {
    HorizonPaths {
        data_dir: root.join("data"),
        config_dir: root.join("config"),
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    }
}

fn store_crypto(ks: &mut KeyStore, purpose: &str) -> StoreCrypto {
    let (id, key) = ks.create_key(purpose).unwrap();
    StoreCrypto { key_id: id, key }
}

#[test]
fn henc_random_access_truncate_and_tamper_detection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("world.henc");
    let crypto = StoreCrypto {
        key_id: "store:test:v1".into(),
        key: Key32::generate(),
    };
    let cs = horizon_crypto::file::DEFAULT_CHUNK_SIZE as usize;
    let mut ef = EncryptedFile::create(&path, &crypto).unwrap();
    assert_eq!(ef.plaintext_len(), 0);
    // Write across three chunks with a hole in the middle.
    let a = vec![0xAAu8; 100];
    let b = vec![0xBBu8; 200];
    ef.write_all_at(10, &a).unwrap();
    ef.write_all_at((cs as u64) * 2 + 5, &b).unwrap();
    ef.sync_all().unwrap();
    assert_eq!(ef.plaintext_len(), (cs as u64) * 2 + 5 + 200);
    let mut buf = vec![0u8; 100];
    assert_eq!(ef.read_at(10, &mut buf).unwrap(), 100);
    assert_eq!(buf, a);
    let mut hole = vec![0xFFu8; 32];
    assert_eq!(ef.read_at(200, &mut hole).unwrap(), 32);
    assert_eq!(hole, vec![0u8; 32], "hole must read as zeros");
    let mut back = vec![0u8; 200];
    assert_eq!(ef.read_at(cs as u64 * 2 + 5, &mut back).unwrap(), 200);
    assert_eq!(back, b);
    // Read crossing chunk boundary.
    let mut cross = vec![0u8; 64];
    let off = cs as u64 - 32;
    assert_eq!(ef.read_at(off, &mut cross).unwrap(), 64);
    assert_eq!(&cross[..32], &vec![0u8; 32][..]);
    // Truncate and re-extend.
    ef.set_len(50).unwrap();
    assert_eq!(ef.plaintext_len(), 50);
    ef.set_len(80).unwrap();
    let mut z = vec![0xFFu8; 80];
    assert_eq!(ef.read_at(0, &mut z).unwrap(), 80);
    assert_eq!(&z[..10], &vec![0u8; 10][..], "bytes before first write stay zero");
    assert_eq!(&z[10..50], &a[..40], "prefix preserved after truncate");
    assert_eq!(&z[50..], &vec![0u8; 30][..], "extended area must be zeros");
    drop(ef);

    let reopened = EncryptedFile::open(&path, &crypto).unwrap();
    assert_eq!(reopened.plaintext_len(), 80);
    // Wrong key / wrong key id must fail.
    let wrong = StoreCrypto { key_id: crypto.key_id.clone(), key: Key32::generate() };
    assert!(EncryptedFile::open(&path, &wrong).is_err());
    // Tamper with a ciphertext byte -> chunk authentication fails.
    let mut raw = fs::read(&path).unwrap();
    let hdr = henc_read_header(&path).unwrap();
    let chunk_off = hdr.header_len + 5;
    raw[chunk_off] ^= 0x01;
    fs::write(&path, &raw).unwrap();
    let tampered = EncryptedFile::open(&path, &crypto).unwrap();
    let mut rb = vec![0u8; 16];
    assert!(tampered.read_at(0, &mut rb).is_err(), "tampered chunk must not decrypt");
    // Tamper with header plaintext length -> header tag mismatch.
    let mut raw2 = fs::read(&path).unwrap();
    let c2 = fs::read(&path).unwrap();
    let _ = c2;
    // restore ciphertext byte then tamper length field
    raw2[chunk_off] ^= 0x01;
    raw2[14] ^= 0x02;
    fs::write(&path, &raw2).unwrap();
    assert!(EncryptedFile::open(&path, &crypto).is_err(), "tampered header must be rejected");
    // A chunk from another file must not verify (nonce prefix binding).
    let path2 = dir.path().join("other.henc");
    let mut ef2 = EncryptedFile::create(&path2, &crypto).unwrap();
    ef2.write_all_at(0, &vec![0x11u8; 40000]).unwrap();
    ef2.sync_all().unwrap();
    let h1 = henc_read_header(&path).unwrap();
    let h2 = henc_read_header(&path2).unwrap();
    assert_ne!(h1.prefix, h2.prefix);
}

#[test]
fn henc_reload_header_tracks_external_truncate() {
    // Regression: FUSE open(O_TRUNC) on an encrypted file sends OPEN before
    // SETATTR(size=0). The already-open handle kept the pre-truncate length, so
    // a shorter/same-length write did not rewrite the on-disk header (already 0)
    // and the file silently became empty. reload_header() fixes the handle.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stats.henc");
    let crypto = StoreCrypto {
        key_id: "store:test:v1".into(),
        key: Key32::generate(),
    };
    let mut ef = EncryptedFile::create(&path, &crypto).unwrap();
    ef.write_all_at(0, &vec![b'A'; 399]).unwrap();
    ef.sync_all().unwrap();
    drop(ef);

    let mut handle_a = EncryptedFile::open(&path, &crypto).unwrap();
    assert_eq!(handle_a.plaintext_len(), 399);
    let mut handle_b = EncryptedFile::open(&path, &crypto).unwrap();
    handle_b.set_len(0).unwrap();
    handle_b.sync_all().unwrap();
    drop(handle_b);
    // Handle A still has the stale length until refreshed.
    handle_a.reload_header().unwrap();
    assert_eq!(handle_a.plaintext_len(), 0);
    handle_a.write_all_at(0, &vec![b'B'; 361]).unwrap();
    handle_a.sync_all().unwrap();
    drop(handle_a);

    let check = EncryptedFile::open(&path, &crypto).unwrap();
    assert_eq!(check.plaintext_len(), 361);
    assert_eq!(check.read_all().unwrap(), vec![b'B'; 361]);
    drop(check);

    // reload_header verifies the header tag: tampering must be rejected.
    let mut bad = EncryptedFile::open(&path, &crypto).unwrap();
    let mut raw = fs::read(&path).unwrap();
    raw[14] ^= 0x01;
    fs::write(&path, &raw).unwrap();
    assert!(bad.reload_header().is_err(), "tampered header must fail reload");
}

#[test]
fn keystore_wraps_keys_and_supports_rotation_and_detects_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let mut ks = KeyStore::open(&paths).unwrap();
    let (id1, key1) = ks.create_key("store:abc").unwrap();
    assert_eq!(ks.get_key(&id1).unwrap().as_bytes(), key1.as_bytes());
    let (id2, key2) = ks.rotate("store:abc").unwrap();
    assert_ne!(id1, id2);
    let (active_id, active_key) = ks.active_key("store:abc").unwrap().unwrap();
    assert_eq!(active_id, id2);
    assert_eq!(active_key.as_bytes(), key2.as_bytes());
    assert_eq!(ks.get_key(&id1).unwrap().as_bytes(), key1.as_bytes(), "old key remains usable for rotation");
    // Keystore files are 0600 and do not contain raw key bytes.
    let ks_path = paths.keystore_file();
    let meta = fs::metadata(&ks_path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o077, 0);
    let raw_text = fs::read_to_string(&ks_path).unwrap();
    assert!(!raw_text.contains(&hex::encode(key1.as_bytes())));
    // Tampering with wrapped key material must be detected.
    let tampered = raw_text.replace(&id1, &id1); // no-op keeps JSON valid
    let doc: serde_json::Value = serde_json::from_str(&tampered).unwrap();
    let mut doc2 = doc.clone();
    let wrapped = doc2["keys"][0]["wrapped_b64"].as_str().unwrap().to_string();
    let mut bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &wrapped).unwrap();
    bytes[0] ^= 0xFF;
    doc2["keys"][0]["wrapped_b64"] = serde_json::Value::String(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes));
    fs::write(&ks_path, serde_json::to_vec_pretty(&doc2).unwrap()).unwrap();
    let ks2 = KeyStore::open(&paths).unwrap();
    assert!(ks2.get_key(&id1).is_err(), "tampered wrapped key must fail to unwrap");
    // Wrong master key must fail (env override).
    let other_master = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, Key32::generate().as_bytes());
    std::env::set_var("HORIZON_MASTER_KEY_B64", &other_master);
    let ks3 = KeyStore::open(&paths).unwrap();
    assert!(ks3.get_key(&id2).is_err());
    std::env::remove_var("HORIZON_MASTER_KEY_B64");
}

fn sample_records() -> Vec<LogRecord> {
    vec![
        LogRecord::new(LogLevel::Info, RecordSource::Launcher, "HORIZON starting instance survival"),
        LogRecord::new(
            LogLevel::Warn,
            RecordSource::GameStdout,
            "Authorization: Bearer SECRET-TOKEN-abcdef1234567890",
        ),
        LogRecord::new(
            LogLevel::Error,
            RecordSource::GameStderr,
            "access_token=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop email player@example.com home /home/natan/.minecraft",
        ),
        LogRecord::new(LogLevel::Error, RecordSource::Game, "java.lang.OutOfMemoryError: Java heap space"),
        LogRecord::new(LogLevel::Info, RecordSource::Game, "Mod 'sodium' requires version 0.6.0 of 'fabric-api' which is missing"),
        LogRecord::new(LogLevel::Warn, RecordSource::Launcher, "observed log file write: logs/latest.log"),
    ]
}

#[test]
fn hlog_roundtrip_encryption_rotation_and_tamper_detection() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path().join("env").as_path());
    let mut ks = KeyStore::open(&paths).unwrap();
    let crypto = store_crypto(&mut ks, "store:logs1");
    let key = HlogKey::Store(crypto.clone());
    let hlog_dir = dir.path().join("hlog");
    let cfg = HlogConfig {
        max_part_bytes: 1, // force rotation after every flushed block
        max_parts: 8,
        zstd_level: 3,
    };
    let mut writer = HlogWriter::create(&hlog_dir, "sess-0001", "instance-a", key.clone(), cfg.clone()).unwrap();
    let records = sample_records();
    for (i, r) in records.iter().enumerate() {
        let mut rec = r.clone();
        if i == 2 {
            rec.message.push_str(" SECRET-TOKEN-abcdef1234567890");
        }
        writer.log(rec).unwrap();
        writer.flush_block().unwrap();
    }
    let parts = writer.finish().unwrap();
    assert!(parts.len() >= 2, "small max_part_bytes must rotate parts, got {}", parts.len());
    // Raw HLOG bytes must never contain plaintext messages or tokens.
    for p in &parts {
        let raw = fs::read(p).unwrap();
        assert!(raw.starts_with(b"HLOG1"));
        let hay = String::from_utf8_lossy(&raw);
        assert!(!hay.contains("HORIZON starting instance"));
        assert!(!hay.contains("SECRET-TOKEN-abcdef1234567890"));
        assert!(!hay.contains("player@example.com"));
    }
    // Header readable without key.
    let header = read_header(&parts[0]).unwrap();
    assert_eq!(header.session_id, "sess-0001");
    assert_eq!(header.instance_id, "instance-a");
    assert_eq!(header.key_kind, "store");
    // Decode all parts.
    let decoded = decode_session(&hlog_dir, "sess-0001", &key).unwrap();
    let total: usize = decoded.iter().map(|d| d.records.len()).sum();
    assert_eq!(total, records.len());
    assert!(decoded.iter().all(|d| d.is_clean()));
    let all: Vec<LogRecord> = decoded.iter().flat_map(|d| d.records.clone()).collect();
    assert_eq!(all[0].message, "HORIZON starting instance survival");
    // Wrong key must fail.
    let wrong = StoreCrypto { key_id: crypto.key_id.clone(), key: Key32::generate() };
    assert!(decode_file(&parts[0], &HlogKey::Store(wrong)).is_err());
    // list_sessions summarises all parts without a key.
    let sessions = list_sessions(&hlog_dir).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].parts.len(), parts.len());
    assert!(sessions[0].warnings.is_empty());
    // Rotate explicitly and decode the combined session.
    let mut writer2 = HlogWriter::create(&hlog_dir, "sess-0002", "instance-a", key.clone(), HlogConfig::default()).unwrap();
    for i in 0..5u32 {
        writer2.log(LogRecord::new(LogLevel::Info, RecordSource::Event, format!("event-{i}"))).unwrap();
    }
    writer2.rotate_now().unwrap();
    for i in 5..8u32 {
        writer2.log(LogRecord::new(LogLevel::Info, RecordSource::Event, format!("event-{i}"))).unwrap();
    }
    writer2.finish().unwrap();
    let dec2 = decode_session(&hlog_dir, "sess-0002", &key).unwrap();
    assert_eq!(dec2.len(), 2);
    let names: Vec<String> = dec2.iter().flat_map(|d| d.records.iter().map(|r| r.message.clone())).collect();
    assert_eq!(names.len(), 8);
    assert_eq!(names[0], "event-0");
    assert_eq!(names[7], "event-7");

    // Text / JSON / JSONL exports.
    let text = export_text(&all);
    assert!(text.contains("HORIZON starting instance survival"));
    let jsonl = export_jsonl(&all).unwrap();
    assert_eq!(jsonl.lines().count(), all.len());
    let json = export_json(&decoded[0].header, &all, &[]).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["record_count"], all.len());
}

#[test]
fn hlog_detects_corrupted_block_and_resynchronises() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path().join("env").as_path());
    let mut ks = KeyStore::open(&paths).unwrap();
    let crypto = store_crypto(&mut ks, "store:logs2");
    let key = HlogKey::Store(crypto);
    let hlog_dir = dir.path().join("hlog");
    // Large default block target -> each flushed block is ~64KiB.
    let mut writer = HlogWriter::create(&hlog_dir, "tamper-0001", "inst", key.clone(), HlogConfig::default()).unwrap();
    let filler = "x".repeat(1000);
    for block in 0..4u32 {
        for i in 0..20u32 {
            writer
                .log(LogRecord::new(LogLevel::Info, RecordSource::Game, format!("block-{block} line-{i} {filler}")))
                .unwrap();
        }
        writer.flush_block().unwrap();
    }
    let parts = writer.finish().unwrap();
    assert_eq!(parts.len(), 1);
    let path = &parts[0];
    let raw = fs::read(path).unwrap();
    // HLOG header length = magic(8) + header_len(4) + wrapped key(72) + header JSON.
    let header_json_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut offsets = Vec::new();
    let mut pos = 8 + 4 + 72 + header_json_len;
    while pos + 20 <= raw.len() {
        assert_eq!(&raw[pos..pos + 2], b"HB");
        let ct_len = u32::from_le_bytes(raw[pos + 16..pos + 20].try_into().unwrap()) as usize;
        offsets.push((pos, 20 + ct_len));
        pos += 20 + ct_len;
    }
    assert_eq!(offsets.len(), 4, "expected 4 blocks");

    // Case 1: corrupt ciphertext bytes of block 1 -> only that block is reported.
    let mut damaged = raw.clone();
    let (b1, _) = offsets[1];
    damaged[b1 + 25] ^= 0xFF;
    damaged[b1 + 30] ^= 0xAA;
    fs::write(path, &damaged).unwrap();
    let res = decode_file(path, &key).unwrap();
    assert_eq!(res.blocks_corrupt, 1);
    assert_eq!(res.blocks_ok, 3);
    assert_eq!(res.issues.len(), 1);
    assert_eq!(res.issues[0].kind, "corrupted_block");
    assert_eq!(res.issues[0].block_index, Some(1));
    let msgs: Vec<String> = res.records.iter().map(|r| r.message.clone()).collect();
    assert!(msgs.iter().any(|m| m.starts_with("block-0 line-0")));
    assert!(!msgs.iter().any(|m| m.contains("block-1 line-")));
    assert!(msgs.iter().any(|m| m.starts_with("block-2 line-0")));
    assert!(msgs.iter().any(|m| m.starts_with("block-3 line-19")));

    // Case 2: corrupt the block header (magic) of block 1 -> resync recovers block 2 & 3.
    let mut damaged_hdr = raw.clone();
    damaged_hdr[b1] = b'X';
    fs::write(path, &damaged_hdr).unwrap();
    let res2 = decode_file(path, &key).unwrap();
    assert!(res2.blocks_corrupt >= 1);
    assert!(res2.issues.iter().any(|i| i.kind == "corrupted_block_header"));
    let msgs2: Vec<String> = res2.records.iter().map(|r| r.message.clone()).collect();
    assert!(msgs2.iter().any(|m| m.starts_with("block-0 line-0")));
    assert!(msgs2.iter().any(|m| m.starts_with("block-2 line-0")));
    assert!(msgs2.iter().any(|m| m.starts_with("block-3 line-19")));
}

#[test]
fn hlog_password_mode_and_wrong_password() {
    let dir = tempfile::tempdir().unwrap();
    let hlog_dir = dir.path().join("hlog");
    let key = HlogKey::Password {
        password: "correct horse battery staple".into(),
        params: Argon2Params::fast_for_tests(),
    };
    let mut writer = HlogWriter::create(&hlog_dir, "pw-0001", "inst", key.clone(), HlogConfig::default()).unwrap();
    writer.info(RecordSource::Launcher, "password protected record").unwrap();
    let parts = writer.finish().unwrap();
    let header = read_header(&parts[0]).unwrap();
    assert_eq!(header.key_kind, "password");
    assert!(header.kdf.as_ref().unwrap().algo == "argon2id");
    // Header JSON must not contain the password.
    let raw = String::from_utf8_lossy(&fs::read(&parts[0]).unwrap()).to_string();
    assert!(!raw.contains("correct horse"));
    let ok = decode_file(&parts[0], &key).unwrap();
    assert_eq!(ok.records[0].message, "password protected record");
    let wrong = HlogKey::Password {
        password: "wrong password".into(),
        params: Argon2Params::fast_for_tests(),
    };
    assert!(decode_file(&parts[0], &wrong).is_err());
}

#[test]
fn redaction_analysis_and_ai_export_with_consent_and_audit() {
    let red = Redactor::new().with_secret("SUPER-SECRET-VALUE-42");
    let cases = [
        ("Authorization: Bearer abcdef123456", "Authorization: Bearer <redacted>"),
        ("XBL3.0 x=123456789;abcdef", "XBL3.0 x=<redacted>"),
        ("access_token=abc123&x=1", "access_token=<redacted>&x=1"),
        ("password: hunter2", "password: <redacted>"),
        ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl", "jwt <redacted-jwt>"),
        ("user email player@example.com", "user email <email>"),
        ("path /home/natan/.minecraft", "path /home/<user>/.minecraft"),
        ("contains SUPER-SECRET-VALUE-42 here", "contains <redacted> here"),
    ];
    for (input, expected) in cases {
        let out = red.redact(input);
        assert_eq!(out, expected, "input: {input}");
    }
    // AI mode additionally hides UUIDs and public IPs, keeps loopback.
    let ai_red = Redactor::ai();
    let out = ai_red.redact("uuid 123e4567-e89b-12d3-a456-426614174000 ip 203.0.113.7 local 127.0.0.1");
    assert!(out.contains("<uuid>"));
    assert!(out.contains("<ip>"));
    assert!(out.contains("127.0.0.1"));

    // Rule-based analysis.
    let report = analyze_records(&sample_records());
    let ids: Vec<&str> = report.issues.iter().map(|i| i.id.as_str()).collect();
    assert!(ids.contains(&"out_of_memory"), "issues: {ids:?}");
    assert!(ids.contains(&"missing_mod_dependency"), "issues: {ids:?}");
    assert!(!report.recommended_actions.is_empty());
    assert!(report.stats.error >= 2);

    // AI context requires explicit consent and is audited.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let registry = Registry::open(paths.registry_db()).unwrap();
    let records = sample_records();
    let header = HlogHeader {
        version: 1,
        session_id: "sess-ai".into(),
        instance_id: "inst".into(),
        part: 1,
        created_at: now_unix(),
        key_kind: "store".into(),
        key_id: Some("k".into()),
        kdf: None,
        nonce_prefix: "00".repeat(16),
        max_part_bytes: 1024,
        zstd_level: 3,
        writer: "test".into(),
    };
    let request = AiContextRequest::default();
    let denied = build_ai_context(&records, &header, &request, false, &[]);
    assert!(denied.is_err(), "AI export without consent must fail");
    let ctx = build_ai_context(&records, &header, &request, true, &["SECRET-TOKEN-abcdef1234567890".to_string()]).unwrap();
    let dumped = serde_json::to_string(&ctx).unwrap();
    assert!(!dumped.contains("SECRET-TOKEN-abcdef1234567890"));
    assert!(!dumped.contains("player@example.com"));
    assert!(!dumped.contains("/home/natan"));
    assert!(!dumped.contains("eyJhbGciOiJSUzI1NiJ9"));
    assert!(ctx.consent);
    assert_eq!(ctx.scope, "single_session");
    assert!(ctx.export_sha256.len() == 64);
    audit_ai_export(&registry, &ctx, Some("/tmp/out.json"), Some("test-agent")).unwrap();
    let audit = registry.list_audit(10).unwrap();
    assert!(audit.iter().any(|a| a.action == "ai_export" && a.actor == "ai-diagnostics"));
}

#[test]
fn ed25519_signatures_reject_tampering_and_wrong_key() {
    let kp = Keypair::generate();
    let msg = b"horizon signed payload";
    let sig = kp.sign(msg);
    kp.public().verify(msg, &sig).unwrap();
    assert!(kp.public().verify(b"tampered", &sig).is_err());
    let other = Keypair::generate();
    assert!(other.public().verify(msg, &sig).is_err());
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(kp.public().verify(msg, &bad_sig).is_err());
}
