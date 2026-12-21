//! Pure Rust implementation of the Ninebot BLE Encryption2 cryptographic primitives.
//!
//! Direct port of `backend/vendor/nb_crypto.py` (SHA-1, SHA-256, AES-128 raw block,
//! `derive_key`, `JavaRandom` 48-bit LCG, `generate_password`, and stateful `NbCrypto`).
//! Verified byte-for-byte against `tests/vectors.json`.

use std::sync::OnceLock;

/// Gen2 non-SN ECB input / initial `key2` constant.
pub const FW_DATA: [u8; 16] = [
    0x97, 0xcf, 0xb8, 0x02, 0x84, 0x41, 0x43, 0xde,
    0x56, 0x00, 0x2b, 0x3b, 0x34, 0x78, 0x0a, 0x5d,
];

// ---------------------------------------------------------------------------
// Hex & byte helpers
// ---------------------------------------------------------------------------

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn bytes_to_hex_space(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * 3 - 1);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn normalize_hex(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn hex_to_bytes(input: &str) -> Option<Vec<u8>> {
    let clean = normalize_hex(input);
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    let raw = clean.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pad16(x: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = x.len().min(16);
    out[..n].copy_from_slice(&x[..n]);
    out
}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

// ---------------------------------------------------------------------------
// SHA-1 (FIPS 180-4)
// ---------------------------------------------------------------------------

pub fn sha1(msg: &[u8]) -> [u8; 20] {
    let bit_len = (msg.len() as u64) * 8;
    let pad_zeros = (56usize.wrapping_sub((msg.len() + 1) % 64) + 64) % 64;
    let total = msg.len() + 1 + pad_zeros + 8;

    let mut buf = vec![0u8; total];
    buf[..msg.len()].copy_from_slice(msg);
    buf[msg.len()] = 0x80;
    buf[total - 8..].copy_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;
    let mut w = [0u32; 80];

    for chunk in buf.chunks_exact(64) {
        for (j, word) in chunk.chunks_exact(4).enumerate() {
            w[j] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for j in 16..80 {
            w[j] = (w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (j, &wj) in w.iter().enumerate() {
            let (f, k) = match j {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wj);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let bit_len = (msg.len() as u64) * 8;
    let pad_zeros = (56usize.wrapping_sub((msg.len() + 1) % 64) + 64) % 64;
    let total = msg.len() + 1 + pad_zeros + 8;

    let mut buf = vec![0u8; total];
    buf[..msg.len()].copy_from_slice(msg);
    buf[msg.len()] = 0x80;
    buf[total - 8..].copy_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let mut w = [0u32; 64];

    for chunk in buf.chunks_exact(64) {
        for (j, word) in chunk.chunks_exact(4).enumerate() {
            w[j] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for j in 16..64 {
            let s0 = w[j - 15].rotate_right(7) ^ w[j - 15].rotate_right(18) ^ (w[j - 15] >> 3);
            let s1 = w[j - 2].rotate_right(17) ^ w[j - 2].rotate_right(19) ^ (w[j - 2] >> 10);
            w[j] = w[j - 16]
                .wrapping_add(s0)
                .wrapping_add(w[j - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for j in 0..64 {
            let cap_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(cap_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[j])
                .wrapping_add(w[j]);
            let cap_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = cap_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// AES-128 raw single block encrypt (S-box derived directly in GF(2^8))
// ---------------------------------------------------------------------------

fn gmul8(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn sbox() -> &'static [u8; 256] {
    static BOX: OnceLock<[u8; 256]> = OnceLock::new();
    BOX.get_or_init(|| {
        let mut table = [0u8; 256];
        for i in 0..256u16 {
            let val = i as u8;
            let mut inv = 0u8;
            if val != 0 {
                for j in 1..=255u8 {
                    if gmul8(val, j) == 1 {
                        inv = j;
                        break;
                    }
                }
            }
            let mut s = inv;
            let mut r = inv;
            for _ in 0..4 {
                s = s.rotate_left(1);
                r ^= s;
            }
            table[i as usize] = r ^ 0x63;
        }
        table
    })
}

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

fn aes_expand_key(key: &[u8; 16]) -> [u8; 176] {
    let sb = sbox();
    let mut w = [0u8; 176];
    w[..16].copy_from_slice(key);
    let mut i = 16usize;
    while i < 176 {
        let (mut t0, mut t1, mut t2, mut t3) = (w[i - 4], w[i - 3], w[i - 2], w[i - 1]);
        if i % 16 == 0 {
            let (a, b, c, d) = (t0, t1, t2, t3);
            let r = RCON[i / 16 - 1];
            t0 = sb[b as usize] ^ r;
            t1 = sb[c as usize];
            t2 = sb[d as usize];
            t3 = sb[a as usize];
        }
        w[i] = w[i - 16] ^ t0;
        w[i + 1] = w[i - 15] ^ t1;
        w[i + 2] = w[i - 14] ^ t2;
        w[i + 3] = w[i - 13] ^ t3;
        i += 4;
    }
    w
}

pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let sb = sbox();
    let sch = aes_expand_key(key);
    let mut s = *block;

    for i in 0..16 {
        s[i] ^= sch[i];
    }
    for round in 1..=10 {
        for b in &mut s {
            *b = sb[*b as usize];
        }
        let mut t = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
            }
        }
        s = t;
        if round < 10 {
            for c in 0..4 {
                let (a0, a1, a2, a3) = (s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]);
                s[4 * c] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
                s[4 * c + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
                s[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
                s[4 * c + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
            }
        }
        let base = round * 16;
        for i in 0..16 {
            s[i] ^= sch[base + i];
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Key derivation, nonce, CBC-MAC, and CTR helpers
// ---------------------------------------------------------------------------

pub fn derive_key(key1: &[u8], key2: Option<&[u8]>) -> [u8; 16] {
    let mut concat = [0u8; 32];
    concat[..16].copy_from_slice(&pad16(key1));
    if let Some(k2) = key2 {
        concat[16..].copy_from_slice(&pad16(k2));
    }
    let digest = sha1(&concat);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn build_nonce(counter: u32, auth: &[u8; 16]) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[0..4].copy_from_slice(&counter.to_be_bytes());
    out[4..12].copy_from_slice(&auth[..8]);
    out[12] = 0;
    out
}

fn build_a_block(nonce: &[u8; 13], block_i: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0x01;
    out[1..14].copy_from_slice(nonce);
    out[14] = 0x00;
    out[15] = block_i;
    out
}

fn build_b0(nonce: &[u8; 13], payload_len: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0x59;
    out[1..14].copy_from_slice(nonce);
    out[14] = 0x00;
    out[15] = payload_len;
    out
}

fn cbc_mac(aes_key: &[u8; 16], plaintext: &[u8], nonce: &[u8; 13]) -> [u8; 4] {
    let payload_len = plaintext.len().saturating_sub(3) as u8;
    let mut x = aes128_encrypt_block(aes_key, &build_b0(nonce, payload_len));

    let mut aad = [0u8; 16];
    let n = plaintext.len().min(3);
    aad[..n].copy_from_slice(&plaintext[..n]);
    x = aes128_encrypt_block(aes_key, &xor16(&x, &aad));

    if plaintext.len() > 3 {
        for chunk in plaintext[3..].chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            x = aes128_encrypt_block(aes_key, &xor16(&x, &block));
        }
    }

    [x[0], x[1], x[2], x[3]]
}

fn ctr_xor(aes_key: &[u8; 16], data: &[u8], nonce: &[u8; 13], start_ctr: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_i = start_ctr;
    for chunk in data.chunks(16) {
        let ks = aes128_encrypt_block(aes_key, &build_a_block(nonce, block_i));
        for (j, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[j]);
        }
        block_i = block_i.wrapping_add(1);
    }
    out
}

// ---------------------------------------------------------------------------
// Stateful NbCrypto context
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct NbCrypto {
    key1: Option<Vec<u8>>,
    key2: Option<Vec<u8>>,
    auth: [u8; 16],
    counter: u32,
    ecb_input: [u8; 16],
}

impl Default for NbCrypto {
    fn default() -> Self {
        Self::new([0u8; 16])
    }
}

impl NbCrypto {
    pub fn new(ecb_input: [u8; 16]) -> Self {
        Self {
            key1: None,
            key2: None,
            auth: [0u8; 16],
            counter: 0,
            ecb_input,
        }
    }

    pub fn set_key(&mut self, key1: Option<&[u8]>, key2: Option<&[u8]>) {
        self.key1 = key1.map(|k| k.to_vec());
        self.key2 = key2.map(|k| k.to_vec());
    }

    pub fn set_auth_param(&mut self, auth: &[u8]) {
        self.auth = pad16(auth);
    }

    pub fn start_sn(&mut self) {
        self.counter = 1;
    }

    pub fn reset_sn(&mut self) {
        self.counter = 0;
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }

    pub fn set_counter(&mut self, counter: u32) {
        self.counter = counter;
    }

    fn aes_key(&self) -> [u8; 16] {
        let k1 = self.key1.as_deref().unwrap_or(&[]);
        derive_key(k1, self.key2.as_deref())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let aes_key = self.aes_key();
        let header = &plaintext[..plaintext.len().min(3)];
        if self.counter > 0 {
            self.encrypt_sn(&aes_key, plaintext, header)
        } else {
            self.encrypt_non_sn(&aes_key, plaintext, header)
        }
    }

    fn encrypt_sn(&mut self, aes_key: &[u8; 16], pt: &[u8], header: &[u8]) -> Vec<u8> {
        self.counter = self.counter.wrapping_add(1);
        let ctr = self.counter;
        let nonce = build_nonce(ctr, &self.auth);
        let raw_tag = cbc_mac(aes_key, pt, &nonce);
        let payload = if pt.len() > 3 { &pt[3..] } else { &[] };
        let ciphertext = ctr_xor(aes_key, payload, &nonce, 1);
        let a0_ks = aes128_encrypt_block(aes_key, &build_a_block(&nonce, 0));

        let mut out = Vec::with_capacity(header.len() + ciphertext.len() + 6);
        out.extend_from_slice(header);
        out.extend_from_slice(&ciphertext);
        for i in 0..4 {
            out.push(raw_tag[i] ^ a0_ks[i]);
        }
        out.push(((ctr >> 8) & 0xff) as u8);
        out.push((ctr & 0xff) as u8);
        out
    }

    fn encrypt_non_sn(&self, aes_key: &[u8; 16], pt: &[u8], header: &[u8]) -> Vec<u8> {
        let payload = if pt.len() > 3 { &pt[3..] } else { &[] };
        let sum: u32 = payload.iter().map(|&b| b as u32).sum();
        let checksum = (!sum) & 0xffff;

        let ks = aes128_encrypt_block(aes_key, &self.ecb_input);
        let mut out = Vec::with_capacity(header.len() + payload.len() + 6);
        out.extend_from_slice(header);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ ks[i % 16]);
        }
        out.extend_from_slice(&[
            0x00,
            0x00,
            (checksum & 0xff) as u8,
            ((checksum >> 8) & 0xff) as u8,
            0x00,
            0x00,
        ]);
        out
    }

    /// Decrypts a wire frame and strictly validates its CBC-MAC (SN mode) or checksum (non-SN).
    /// Returns `(plaintext, 0)` on valid authentication or `(plaintext, 1)` on failure.
    pub fn decrypt(&self, cipherframe: &[u8]) -> (Vec<u8>, u8) {
        if cipherframe.len() < 9 {
            return (Vec::new(), 1);
        }
        let aes_key = self.aes_key();
        let header = &cipherframe[..3];
        let tail = &cipherframe[cipherframe.len() - 6..];
        let enc_body = &cipherframe[3..cipherframe.len() - 6];
        let recv_ctr = u16::from_be_bytes([tail[4], tail[5]]) as u32;
        if recv_ctr > 0 {
            self.decrypt_sn(&aes_key, header, enc_body, tail, recv_ctr)
        } else {
            self.decrypt_non_sn(&aes_key, header, enc_body, tail)
        }
    }

    fn decrypt_sn(
        &self,
        aes_key: &[u8; 16],
        header: &[u8],
        enc_body: &[u8],
        tail: &[u8],
        recv_ctr: u32,
    ) -> (Vec<u8>, u8) {
        let nonce = build_nonce(recv_ctr, &self.auth);
        let payload = ctr_xor(aes_key, enc_body, &nonce, 1);
        let a0_ks = aes128_encrypt_block(aes_key, &build_a_block(&nonce, 0));
        let recv_tag = [
            tail[0] ^ a0_ks[0],
            tail[1] ^ a0_ks[1],
            tail[2] ^ a0_ks[2],
            tail[3] ^ a0_ks[3],
        ];
        let mut plaintext = Vec::with_capacity(header.len() + payload.len());
        plaintext.extend_from_slice(header);
        plaintext.extend_from_slice(&payload);
        let expected_tag = cbc_mac(aes_key, &plaintext, &nonce);
        let rc = if recv_tag == expected_tag { 0 } else { 1 };
        (plaintext, rc)
    }

    fn decrypt_non_sn(
        &self,
        aes_key: &[u8; 16],
        header: &[u8],
        enc_body: &[u8],
        tail: &[u8],
    ) -> (Vec<u8>, u8) {
        let ks = aes128_encrypt_block(aes_key, &self.ecb_input);
        let mut plaintext = Vec::with_capacity(header.len() + enc_body.len());
        plaintext.extend_from_slice(header);
        for (i, &b) in enc_body.iter().enumerate() {
            plaintext.push(b ^ ks[i % 16]);
        }
        let sum: u32 = plaintext[3..].iter().map(|&b| b as u32).sum();
        let expected = ((!sum) & 0xffff) as u16;
        let recv = u16::from_le_bytes([tail[2], tail[3]]);
        let rc = if expected == recv { 0 } else { 1 };
        (plaintext, rc)
    }
}

// ---------------------------------------------------------------------------
// java.util.Random (48-bit LCG) & session password generation
// ---------------------------------------------------------------------------

const JAVA_MASK: u64 = 0x0000_ffff_ffff_ffff;
const JAVA_MULT: u64 = 0x5_deec_e66d;
const JAVA_ADD: u64 = 0x0b;

pub struct JavaRandom {
    seed: u64,
}

impl JavaRandom {
    pub fn new(seed: i64) -> Self {
        Self {
            seed: ((seed as u64) ^ JAVA_MULT) & JAVA_MASK,
        }
    }

    fn next(&mut self, bits: u32) -> i32 {
        self.seed = (self.seed.wrapping_mul(JAVA_MULT).wrapping_add(JAVA_ADD)) & JAVA_MASK;
        (self.seed >> (48 - bits)) as i32
    }

    pub fn next_int(&mut self) -> i32 {
        self.next(32)
    }

    pub fn next_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        let mut i = 0;
        while i < n {
            let rnd = self.next_int() as u32;
            let lim = 4.min(n - i);
            for j in 0..lim {
                out[i] = ((rnd >> (8 * j)) & 0xff) as u8;
                i += 1;
            }
        }
        out
    }
}

/// Deterministic password derivation matching Java/Python reference (`SHA-256(JavaRandom(time_ms + j).nextBytes(16))[0..16]`).
pub fn generate_password(auth: &[u8], time_ms: i64) -> [u8; 16] {
    let mut j: i64 = 0;
    for (i, &b) in auth.iter().enumerate() {
        let sb = (b as i8) as i32;
        let shift = ((i % 8) * 8) as u32;
        let val = (sb.wrapping_shl(shift & 31)) as i64;
        j = j.wrapping_add(val);
    }
    let seed = time_ms.wrapping_add(j);
    let mut rng = JavaRandom::new(seed);
    let random_bytes = rng.next_bytes(16);
    let digest = sha256(&random_bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Runs g3-connect's exact Encryption2 + chained-counter vectors inside the live
/// runtime (including `wasm32-unknown-unknown` in the browser).
pub fn self_test() -> Result<(), &'static str> {
    let bt_name = b"1CGBC2510C0000";
    let auth = hex_to_bytes("00112233445566778899aabbccddeeff").ok_or("bad auth hex")?;
    let key1 = hex_to_bytes("ffeeddccbbaa99887766554433221100").ok_or("bad key1 hex")?;

    // Gen2 PRE_COMM encrypt/decrypt
    let mut c = NbCrypto::new(FW_DATA);
    c.set_key(Some(bt_name), Some(&FW_DATA));
    let pre_pt = hex_to_bytes("5aa5003e045b00").ok_or("bad pre_pt")?;
    let pre_ct = c.encrypt(&pre_pt);
    if bytes_to_hex(&pre_ct) != "5aa500aac9c778000062ff0000" {
        return Err("gen2 pre_comm encrypt mismatch");
    }
    let (pre_dec, pre_rc) = c.decrypt(&pre_ct);
    if pre_rc != 0 || pre_dec != pre_pt {
        return Err("gen2 pre_comm decrypt mismatch");
    }

    // Gen2 SN single-block + multi-block
    c.set_auth_param(&auth);
    c.start_sn();
    c.set_key(Some(&key1), Some(&auth));
    let pt1 = hex_to_bytes("5aa5023e16026e0300").ok_or("bad pt1")?;
    let ct1 = c.encrypt(&pt1);
    if bytes_to_hex(&ct1) != "5aa5026a8e1f7a51ce808f068b0002" {
        return Err("gen2 sn single-block encrypt mismatch");
    }
    let pt2 = hex_to_bytes(
        "5aa520043e5b01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )
    .ok_or("bad pt2")?;
    let ct2 = c.encrypt(&pt2);
    if bytes_to_hex(&ct2)
        != "5aa520ede325e06c50e51a624d1169cffb7afe741ab87fa8995b383de7dd336ab4817c1d85231e6dcf88340003"
    {
        return Err("gen2 sn multi-block encrypt mismatch");
    }
    let (d1, rc1) = c.decrypt(&ct1);
    if rc1 != 0 || d1 != pt1 {
        return Err("gen2 sn single-block decrypt mismatch");
    }
    let (d2, rc2) = c.decrypt(&ct2);
    if rc2 != 0 || d2 != pt2 {
        return Err("gen2 sn multi-block decrypt mismatch");
    }

    // Tampered tag must fail MAC
    let mut bad = ct1.clone();
    bad[7] ^= 0x01;
    if c.decrypt(&bad).1 == 0 {
        return Err("tampered tag unexpectedly passed");
    }

    // Chained counter vector (ctr=7 -> 8)
    let mut cc = NbCrypto::new(FW_DATA);
    cc.set_auth_param(&auth);
    cc.set_key(Some(&key1), Some(&auth));
    cc.set_counter(7);
    let out_pt = hex_to_bytes("5aa50e3e045d003143474243323531304330303030").ok_or("bad out_pt")?;
    let out_ct = cc.encrypt(&out_pt);
    if bytes_to_hex(&out_ct) != "5aa50e4ca299a896d062d911fbf03e05b3bad8734862c67ce50008" {
        return Err("chained counter vector mismatch");
    }

    Ok(())
}
