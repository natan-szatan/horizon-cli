use horizon_crypto::aead::Key32;
use horizon_crypto::keystore::StoreCrypto;
use horizon_crypto::file::{EncryptedFile, read_header};
#[test]
fn henc_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a.henc");
    let crypto = StoreCrypto { key_id: "store:abc:v1".into(), key: Key32::generate() };
    let mut ef = EncryptedFile::create(&p, &crypto).unwrap();
    ef.write_all_at(0, b"hello world").unwrap();
    ef.sync_all().unwrap();
    let raw = std::fs::read(&p).unwrap();
    println!("len raw={} header_hdr={:?}", raw.len(), read_header(&p));
    let ef2 = EncryptedFile::open(&p, &crypto).unwrap();
    assert_eq!(ef2.read_all().unwrap(), b"hello world");
}
