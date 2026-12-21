"""
generate_vectors.py — emit deterministic reference vectors from the Python
crypto reference so `cargo test` verifies the Rust port byte-for-byte.

Run from the repo root:

    python tests/generate_vectors.py

Writes tests/vectors.json.
"""
import json
import os
import random
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_VENDOR = os.path.join(_ROOT, "backend", "vendor")
sys.path.insert(0, _VENDOR)

from Crypto.Cipher import AES  # noqa: E402
import nb_crypto as nc  # noqa: E402


def hx(b) -> str:
    return bytes(b).hex()


def main() -> None:
    vectors: dict = {}

    vectors["sha1_abc"] = hx(nc.hashlib.sha1(b"abc").digest())
    vectors["sha256_abc"] = hx(nc.hashlib.sha256(b"abc").digest())

    fips_key = bytes(range(16))
    fips_pt = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                     0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
    fips_ct = AES.new(fips_key, AES.MODE_ECB).encrypt(fips_pt)
    vectors["aes_fips197"] = {"key": hx(fips_key), "block": hx(fips_pt), "ct": hx(fips_ct)}

    rng = random.Random(0xDEADBEEF)
    aes_cases = []
    for _ in range(8):
        k = bytes(rng.getrandbits(8) for _ in range(16))
        blk = bytes(rng.getrandbits(8) for _ in range(16))
        ct = AES.new(k, AES.MODE_ECB).encrypt(blk)
        aes_cases.append({"key": hx(k), "block": hx(blk), "ct": hx(ct)})
    vectors["aes_random"] = aes_cases

    vectors["derive_key"] = [
        {"key1": hx(b"TESTDEVICE0001"), "key2": None,
         "out": hx(nc.derive_key(b"TESTDEVICE0001", None))},
        {"key1": hx(b"abc"), "key2": hx(bytes(range(16))),
         "out": hx(nc.derive_key(b"abc", bytes(range(16))))},
        {"key1": hx(b""), "key2": hx(b"\x00" * 16),
         "out": hx(nc.derive_key(b"", b"\x00" * 16))},
    ]

    r = nc.JavaRandom(12345)
    vectors["javarandom_12345_4"] = hx(r.next_bytes(4))
    r2 = nc.JavaRandom(0)
    vectors["javarandom_0_16"] = hx(r2.next_bytes(16))
    r3 = nc.JavaRandom(-987654321)
    vectors["javarandom_neg_16"] = hx(r3.next_bytes(16))

    pt = bytes([0x5A, 0xB5, 0x00, 0x3E, 0x04, 0x5B, 0x00])
    g3 = nc.NbCrypto()
    g3.set_key(b"TESTDEVICE0001", None)
    vectors["non_sn_gen3"] = {"pt": hx(pt), "ct": hx(g3.encrypt(pt))}

    g2 = nc.NbCrypto(ecb_input=nc.FW_DATA[:16])
    g2.set_key(b"TESTDEVICE0001", None)
    vectors["non_sn_gen2"] = {"pt": hx(pt), "ct": hx(g2.encrypt(pt))}

    pt_long = bytes([0x5A, 0xB5, 0x20]) + bytes(range(0x20))
    g2l = nc.NbCrypto(ecb_input=nc.FW_DATA[:16])
    g2l.set_key(b"ABCDEFGHIJ123456", None)
    vectors["non_sn_gen2_long"] = {"pt": hx(pt_long), "ct": hx(g2l.encrypt(pt_long))}

    auth = bytes(range(16))
    sn_pt = bytes([0x5A, 0xB5, 0x02, 0x3E, 0x04, 0x5C, 0x00, 0xAA, 0xBB])
    s1 = nc.NbCrypto()
    s1.set_key(b"TESTDEVICE0001", auth)
    s1.set_auth_param(auth)
    s1.start_sn()
    sn_ct = s1.encrypt(sn_pt)
    vectors["sn_mode"] = {"pt": hx(sn_pt), "ct": hx(sn_ct), "auth": hx(auth)}

    s2 = nc.NbCrypto()
    s2.set_key(b"TESTDEVICE0001", auth)
    s2.set_auth_param(auth)
    dec, rc = s2.decrypt(sn_ct)
    vectors["sn_mode_roundtrip"] = {"pt": hx(dec), "rc": rc}

    for t in (1700000000000, 0, 1):
        pw = nc.generate_password(auth, time_ms=t)
        vectors[f"genpw_{t}"] = {"auth": hx(auth), "time_ms": t, "pw": hx(pw)}

    # --- Full handshake differential vectors (PRE_COMM -> SET_PWD -> AUTH + high ctr) ---
    import nb_protocol as np_  # noqa: E402

    bt = b"1CGBF2620C0838"
    hs_auth = bytes.fromhex("094ced0384b7789c013623714d79038d")
    hs_pwd = nc.generate_password(hs_auth, time_ms=1700000000000)

    hc = nc.NbCrypto(ecb_input=nc.FW_DATA[:16])
    hc.reset_sn()
    hc.set_key(bt, nc.FW_DATA)
    pre_pt = np_.build_pre_comm(gen=np_.ProtocolGen.GEN2)
    pre_ct = hc.encrypt(pre_pt)

    hc.set_auth_param(hs_auth)
    hc.start_sn()
    hc.set_key(bt, hs_auth)
    sp_pt = np_.build_set_pwd(hs_pwd, gen=np_.ProtocolGen.GEN2)
    sp_ct2 = hc.encrypt(sp_pt)
    sp_ct3 = hc.encrypt(sp_pt)

    srv = nc.NbCrypto(ecb_input=nc.FW_DATA[:16])
    srv.set_auth_param(hs_auth)
    srv.start_sn()
    srv.set_key(bt, hs_auth)
    sp_resp0_pt = bytes([0x5A, 0xA5, 0x00, 0x04, 0x3E, 0x5C, 0x00])
    sp_resp1_pt = bytes([0x5A, 0xA5, 0x00, 0x04, 0x3E, 0x5C, 0x01])
    sp_resp0_ct = srv.encrypt(sp_resp0_pt)
    sp_resp1_ct = srv.encrypt(sp_resp1_pt)

    hc.set_key(hs_pwd, hs_auth)
    auth_pt = np_.build_auth(bt, gen=np_.ProtocolGen.GEN2)
    auth_ct4 = hc.encrypt(auth_pt)

    hi = nc.NbCrypto(ecb_input=nc.FW_DATA[:16])
    hi.set_auth_param(hs_auth)
    hi.set_key(hs_pwd, hs_auth)
    hi.counter = 0x0136
    hi_ct = hi.encrypt(auth_pt)

    vectors["handshake_diff"] = {
        "bt_name": bt.decode("ascii"),
        "auth": hx(hs_auth),
        "time_ms": 1700000000000,
        "pwd": hx(hs_pwd),
        "pre_pt": hx(pre_pt),
        "pre_ct": hx(pre_ct),
        "sp_pt": hx(sp_pt),
        "sp_ct2": hx(sp_ct2),
        "sp_ct3": hx(sp_ct3),
        "sp_resp0_pt": hx(sp_resp0_pt),
        "sp_resp0_ct": hx(sp_resp0_ct),
        "sp_resp1_pt": hx(sp_resp1_pt),
        "sp_resp1_ct": hx(sp_resp1_ct),
        "auth_pt": hx(auth_pt),
        "auth_ct4": hx(auth_ct4),
        "hi_ctr_before": 0x0136,
        "hi_ct": hx(hi_ct),
    }

    out_path = os.path.join(_HERE, "vectors.json")
    with open(out_path, "w") as f:
        json.dump(vectors, f, indent=2)
    print(f"wrote {out_path} ({len(vectors)} vector groups)")


if __name__ == "__main__":
    main()
