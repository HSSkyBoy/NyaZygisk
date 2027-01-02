#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Lightweight companion binary SHA-256 verification embedded at Gradle build time.
//!
//! Zero external crates, zero ELF notes, and zero runtime strings added to injected libraries.
//! When compiled outside Gradle (e.g. host unit tests), the `option_env!` digests are `None`
//! and verification becomes a no-op.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
pub struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.chunks_exact(4)) {
            *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.bit_len;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn parse_hex_sha256(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let (Some(hi), Some(lo)) = (hex_nibble(bytes[i * 2]), hex_nibble(bytes[i * 2 + 1])) else {
            return None;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

#[allow(clippy::panic)]
const fn parse_expected_sha256(raw: Option<&str>) -> Option<[u8; 32]> {
    match raw {
        None => None,
        Some(s) => match parse_hex_sha256(s) {
            Some(digest) => Some(digest),
            None => panic!("invalid SHA-256 hex digest in build environment"),
        },
    }
}

#[cfg(target_arch = "aarch64")]
const EXPECTED_SHA256_LIBZYGISK: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM64_LIBZYGISK"));
#[cfg(target_arch = "aarch64")]
const EXPECTED_SHA256_LIBSYS_BRIDGE: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM64_LIBSYS_BRIDGE"));
#[cfg(target_arch = "aarch64")]
const EXPECTED_SHA256_PTRACER: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM64_PTRACER"));

#[cfg(target_arch = "arm")]
const EXPECTED_SHA256_LIBZYGISK: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM32_LIBZYGISK"));
#[cfg(target_arch = "arm")]
const EXPECTED_SHA256_LIBSYS_BRIDGE: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM32_LIBSYS_BRIDGE"));
#[cfg(target_arch = "arm")]
const EXPECTED_SHA256_PTRACER: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_ARM32_PTRACER"));

#[cfg(target_arch = "x86_64")]
const EXPECTED_SHA256_LIBZYGISK: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_X86_64_LIBZYGISK"));
#[cfg(target_arch = "x86_64")]
const EXPECTED_SHA256_LIBSYS_BRIDGE: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_X86_64_LIBSYS_BRIDGE"));
#[cfg(target_arch = "x86_64")]
const EXPECTED_SHA256_PTRACER: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_X86_64_PTRACER"));

#[cfg(target_arch = "riscv64")]
const EXPECTED_SHA256_LIBZYGISK: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_RISCV64_LIBZYGISK"));
#[cfg(target_arch = "riscv64")]
const EXPECTED_SHA256_LIBSYS_BRIDGE: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_RISCV64_LIBSYS_BRIDGE"));
#[cfg(target_arch = "riscv64")]
const EXPECTED_SHA256_PTRACER: Option<[u8; 32]> =
    parse_expected_sha256(option_env!("SHA256_RISCV64_PTRACER"));

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
const EXPECTED_SHA256_LIBZYGISK: Option<[u8; 32]> = None;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
const EXPECTED_SHA256_LIBSYS_BRIDGE: Option<[u8; 32]> = None;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
const EXPECTED_SHA256_PTRACER: Option<[u8; 32]> = None;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn hex_prefix8(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn verify_file_sha256(path: &Path, expected: Option<&[u8; 32]>) -> Result<(), String> {
    let Some(exp) = expected else {
        return Ok(());
    };
    let actual = sha256_file(path)
        .map_err(|e| format!("failed to read {} for SHA-256 check: {e}", path.display()))?;
    if !ct_eq_32(&actual, exp) {
        return Err(format!(
            "SHA-256 mismatch for {} (got {}..., expected {}...)",
            path.display(),
            hex_prefix8(&actual),
            hex_prefix8(exp),
        ));
    }
    Ok(())
}

/// Verifies `libzygisk.so`, `libsys_bridge.so`, and `zygisk-ptrace{64,32}` against the
/// raw SHA-256 digests embedded into `zygiskd` at build time.
pub fn verify_companion_binaries(moddir: &Path) -> bool {
    let (lib_sub, ptracer_name) = if cfg!(target_pointer_width = "64") {
        ("lib64", "zygisk-ptrace64")
    } else {
        ("lib", "zygisk-ptrace32")
    };
    let checks = [
        (
            moddir.join(lib_sub).join("libzygisk.so"),
            EXPECTED_SHA256_LIBZYGISK.as_ref(),
        ),
        (
            moddir.join(lib_sub).join("libsys_bridge.so"),
            EXPECTED_SHA256_LIBSYS_BRIDGE.as_ref(),
        ),
        (
            moddir.join("bin").join(ptracer_name),
            EXPECTED_SHA256_PTRACER.as_ref(),
        ),
    ];
    for (path, expected) in checks {
        if let Err(err) = verify_file_sha256(&path, expected) {
            log::error!("integrity: {err}");
            return false;
        }
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn sha256_matches_nist_vectors_and_streaming() {
        assert_eq!(
            sha256_bytes(b""),
            parse_hex_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap()
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            parse_hex_sha256("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap()
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            parse_hex_sha256("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
                .unwrap()
        );

        let large = vec![b'a'; 10_000];
        let single = sha256_bytes(&large);
        let mut streaming = Sha256::new();
        for chunk in large.chunks(73) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize(), single);
    }

    #[test]
    fn parse_hex_sha256_validates_format_and_case() {
        let lower = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let upper = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";
        assert_eq!(parse_hex_sha256(lower), parse_hex_sha256(upper));
        assert!(parse_hex_sha256("short").is_none());
        assert!(parse_hex_sha256("zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").is_none());
    }

    #[test]
    fn verify_file_sha256_handles_match_mismatch_missing_and_none() {
        let path = std::env::temp_dir().join(format!(
            "nyazygisk_integrity_test_{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"payload-integrity-check").unwrap();
        let expected = sha256_bytes(b"payload-integrity-check");

        assert!(verify_file_sha256(&path, None).is_ok());
        assert!(verify_file_sha256(&path, Some(&expected)).is_ok());

        let mut flipped = expected;
        flipped[31] ^= 0x01;
        assert!(verify_file_sha256(&path, Some(&flipped)).is_err());

        let _ = fs::remove_file(&path);
        assert!(verify_file_sha256(&path, Some(&expected)).is_err());
    }

    #[test]
    fn build_id_vector_matches_cpp_contract() {
        assert_eq!(
            crate::constants::fnv1a64_build_id("v2.7.2-524-abcdef0-release"),
            0x73a0a01676f393be
        );
    }
}
