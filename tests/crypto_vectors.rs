//! Byte-for-byte verification of `nbdt::crypto` against the Python reference vectors.

use nbdt::crypto::{
    aes128_encrypt_block, bytes_to_hex, derive_key, generate_password, hex_to_bytes, sha1, sha256,
    JavaRandom, NbCrypto, FW_DATA,
};
use serde_json::Value;

fn load_vectors() -> Value {
    let raw = std::fs::read_to_string("tests/vectors.json").expect("read tests/vectors.json");
    serde_json::from_str(&raw).expect("parse tests/vectors.json")
}

fn hx(s: &str) -> Vec<u8> {
    if s.is_empty() {
        Vec::new()
    } else {
        hex_to_bytes(s).expect("valid hex")
    }
}

fn hx16(s: &str) -> [u8; 16] {
    let v = hx(s);
    v.try_into().expect("16 bytes")
}

#[test]
fn crypto_matches_python_reference_vectors() {
    let v = load_vectors();

    // SHA-1 & SHA-256
    assert_eq!(bytes_to_hex(&sha1(b"abc")), v["sha1_abc"].as_str().unwrap());
    assert_eq!(bytes_to_hex(&sha256(b"abc")), v["sha256_abc"].as_str().unwrap());

    // AES-128 FIPS-197 + 8 random blocks
    let fips = &v["aes_fips197"];
    assert_eq!(
        bytes_to_hex(&aes128_encrypt_block(
            &hx16(fips["key"].as_str().unwrap()),
            &hx16(fips["block"].as_str().unwrap())
        )),
        fips["ct"].as_str().unwrap()
    );
    for (i, c) in v["aes_random"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            bytes_to_hex(&aes128_encrypt_block(
                &hx16(c["key"].as_str().unwrap()),
                &hx16(c["block"].as_str().unwrap())
            )),
            c["ct"].as_str().unwrap(),
            "aes_random[{i}] mismatch"
        );
    }

    // Key derivation
    for (i, c) in v["derive_key"].as_array().unwrap().iter().enumerate() {
        let k1 = hx(c["key1"].as_str().unwrap());
        let k2 = c["key2"].as_str().map(hx);
        assert_eq!(
            bytes_to_hex(&derive_key(&k1, k2.as_deref())),
            c["out"].as_str().unwrap(),
            "derive_key[{i}] mismatch"
        );
    }

    // JavaRandom 48-bit LCG
    assert_eq!(
        bytes_to_hex(&JavaRandom::new(12345).next_bytes(4)),
        v["javarandom_12345_4"].as_str().unwrap()
    );
    assert_eq!(
        bytes_to_hex(&JavaRandom::new(0).next_bytes(16)),
        v["javarandom_0_16"].as_str().unwrap()
    );
    assert_eq!(
        bytes_to_hex(&JavaRandom::new(-987654321).next_bytes(16)),
        v["javarandom_neg_16"].as_str().unwrap()
    );

    // Non-SN encrypt (gen3 zeros, gen2 FW_DATA, gen2 multi-block)
    let mut g3 = NbCrypto::default();
    g3.set_key(Some(b"TESTDEVICE0001"), None);
    assert_eq!(
        bytes_to_hex(&g3.encrypt(&hx(v["non_sn_gen3"]["pt"].as_str().unwrap()))),
        v["non_sn_gen3"]["ct"].as_str().unwrap()
    );

    let mut g2 = NbCrypto::new(FW_DATA);
    g2.set_key(Some(b"TESTDEVICE0001"), None);
    assert_eq!(
        bytes_to_hex(&g2.encrypt(&hx(v["non_sn_gen2"]["pt"].as_str().unwrap()))),
        v["non_sn_gen2"]["ct"].as_str().unwrap()
    );

    let mut g2l = NbCrypto::new(FW_DATA);
    g2l.set_key(Some(b"ABCDEFGHIJ123456"), None);
    assert_eq!(
        bytes_to_hex(&g2l.encrypt(&hx(v["non_sn_gen2_long"]["pt"].as_str().unwrap()))),
        v["non_sn_gen2_long"]["ct"].as_str().unwrap()
    );

    // SN-mode encrypt + decrypt roundtrip
    let auth = hx(v["sn_mode"]["auth"].as_str().unwrap());
    let mut enc = NbCrypto::default();
    enc.set_key(Some(b"TESTDEVICE0001"), Some(&auth));
    enc.set_auth_param(&auth);
    enc.start_sn();
    let ct = enc.encrypt(&hx(v["sn_mode"]["pt"].as_str().unwrap()));
    assert_eq!(bytes_to_hex(&ct), v["sn_mode"]["ct"].as_str().unwrap());

    let mut dec = NbCrypto::default();
    dec.set_key(Some(b"TESTDEVICE0001"), Some(&auth));
    dec.set_auth_param(&auth);
    let (pt, rc) = dec.decrypt(&ct);
    assert_eq!(bytes_to_hex(&pt), v["sn_mode_roundtrip"]["pt"].as_str().unwrap());
    assert_eq!(rc, v["sn_mode_roundtrip"]["rc"].as_u64().unwrap() as u8);

    // Tampered tag must strictly fail MAC validation (rc == 1)
    let mut tampered = ct.clone();
    let tag_idx = tampered.len() - 4;
    tampered[tag_idx] ^= 0x01;
    let (_, bad_rc) = dec.decrypt(&tampered);
    assert_eq!(bad_rc, 1);

    // Deterministic password generation at fixed timestamps
    for t in [1700000000000i64, 0, 1] {
        let key = format!("genpw_{t}");
        let entry = &v[&key];
        assert_eq!(
            bytes_to_hex(&generate_password(&hx(entry["auth"].as_str().unwrap()), t)),
            entry["pw"].as_str().unwrap(),
            "{key} mismatch"
        );
    }
}
