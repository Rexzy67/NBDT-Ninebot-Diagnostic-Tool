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

#[test]
fn handshake_diff_matches_python_reference() {
    use nbdt::protocol::{build_auth, build_pre_comm, build_set_pwd, ProtocolGen};

    let v = load_vectors();
    let d = &v["handshake_diff"];
    let bt_name = d["bt_name"].as_str().unwrap().as_bytes();
    let auth = hx(d["auth"].as_str().unwrap());
    let time_ms = d["time_ms"].as_i64().unwrap();
    let pwd = generate_password(&auth, time_ms);
    assert_eq!(bytes_to_hex(&pwd), d["pwd"].as_str().unwrap());

    // PRE_COMM (non-SN, ctr=0)
    let mut c = NbCrypto::new(FW_DATA);
    c.reset_sn();
    c.set_key(Some(bt_name), Some(&FW_DATA));
    let pre_pt = build_pre_comm(0x04, ProtocolGen::Gen2);
    assert_eq!(bytes_to_hex(&pre_pt), d["pre_pt"].as_str().unwrap());
    let pre_ct = c.encrypt(&pre_pt);
    assert_eq!(bytes_to_hex(&pre_ct), d["pre_ct"].as_str().unwrap());
    assert_eq!(c.counter(), 0);

    // SET_PWD (SN mode, multi-block 23B -> 29B, ctr=2 then ctr=3)
    c.set_auth_param(&auth);
    c.start_sn();
    assert_eq!(c.counter(), 1);
    c.set_key(Some(bt_name), Some(&auth));
    let sp_pt = build_set_pwd(0x04, &pwd, ProtocolGen::Gen2);
    assert_eq!(sp_pt.len(), 23);
    assert_eq!(bytes_to_hex(&sp_pt), d["sp_pt"].as_str().unwrap());
    let sp_ct2 = c.encrypt(&sp_pt);
    assert_eq!(c.counter(), 2);
    assert_eq!(sp_ct2.len(), 29);
    assert_eq!(bytes_to_hex(&sp_ct2), d["sp_ct2"].as_str().unwrap());
    let sp_ct3 = c.encrypt(&sp_pt);
    assert_eq!(c.counter(), 3);
    assert_eq!(bytes_to_hex(&sp_ct3), d["sp_ct3"].as_str().unwrap());

    // Decrypt Python-generated SET_PWD responses (index=0 ctr=2, index=1 ctr=3)
    let (r0_pt, r0_rc) = c.decrypt(&hx(d["sp_resp0_ct"].as_str().unwrap()));
    assert_eq!(r0_rc, 0);
    assert_eq!(bytes_to_hex(&r0_pt), d["sp_resp0_pt"].as_str().unwrap());
    let r1_ct = hx(d["sp_resp1_ct"].as_str().unwrap());
    let (r1_pt, r1_rc) = c.decrypt(&r1_ct);
    assert_eq!(r1_rc, 0);
    assert_eq!(bytes_to_hex(&r1_pt), d["sp_resp1_pt"].as_str().unwrap());

    // Tampered payload, tag, counter, and wrong key must ALL fail MAC validation (rc == 1)
    let mut bad_body = r1_ct.clone();
    bad_body[4] ^= 0x01;
    assert_eq!(c.decrypt(&bad_body).1, 1);
    let mut bad_tag = r1_ct.clone();
    let tag_pos = bad_tag.len() - 3;
    bad_tag[tag_pos] ^= 0x80;
    assert_eq!(c.decrypt(&bad_tag).1, 1);
    let mut bad_ctr = r1_ct.clone();
    let ctr_pos = bad_ctr.len() - 1;
    bad_ctr[ctr_pos] ^= 0x01;
    assert_eq!(c.decrypt(&bad_ctr).1, 1);
    let mut wrong_key = c.clone();
    wrong_key.set_key(Some(&pwd), Some(&auth));
    assert_eq!(wrong_key.decrypt(&r1_ct).1, 1);

    // AUTH (SN mode, multi-block 21B -> 27B, ctr=4)
    c.set_key(Some(&pwd), Some(&auth));
    let auth_pt = build_auth(0x04, bt_name, ProtocolGen::Gen2);
    assert_eq!(auth_pt.len(), 21);
    assert_eq!(bytes_to_hex(&auth_pt), d["auth_pt"].as_str().unwrap());
    let auth_ct4 = c.encrypt(&auth_pt);
    assert_eq!(c.counter(), 4);
    assert_eq!(auth_ct4.len(), 27);
    assert_eq!(bytes_to_hex(&auth_ct4), d["auth_ct4"].as_str().unwrap());

    // High counter > 255 (e.g. 0x0136 -> 0x0137 matching btsnoop_hci.log)
    let mut hi = NbCrypto::new(FW_DATA);
    hi.set_auth_param(&auth);
    hi.set_key(Some(&pwd), Some(&auth));
    hi.set_counter(d["hi_ctr_before"].as_u64().unwrap() as u32);
    let hi_ct = hi.encrypt(&auth_pt);
    assert_eq!(hi.counter(), 0x0137);
    assert_eq!(bytes_to_hex(&hi_ct), d["hi_ct"].as_str().unwrap());
}
