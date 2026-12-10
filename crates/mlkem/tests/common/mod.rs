//! Helpers shared by the integration tests: the three parameter sets erased
//! to one shape, and vector-file loading.

#![allow(dead_code, unreachable_pub)] // each test binary uses a subset

pub mod relation;

use std::path::PathBuf;

use latticegate_mlkem::{Error, mlkem512, mlkem768, mlkem1024};

/// `(encapsulation key, expanded decapsulation key)`.
pub type KeyPair = (Vec<u8>, Vec<u8>);
/// `(ciphertext, shared secret)`.
pub type Encapsulation = (Vec<u8>, [u8; 32]);
/// `(key, ciphertext) -> shared secret`.
pub type DecapsulateFn = fn(&[u8], &[u8]) -> Result<[u8; 32], Error>;

/// One parameter set, as a table of byte-oriented operations.
pub struct Ops {
    pub name: &'static str,
    pub k: usize,
    /// `η1` (FIPS 203, Table 2).
    pub eta1: i64,
    pub ek_len: usize,
    pub dk_len: usize,
    pub ct_len: usize,
    /// `from_seed_slice`, returning `(ek, expanded dk)`.
    pub keygen: fn(&[u8]) -> Result<KeyPair, Error>,
    /// `EncapsulationKey::from_bytes`, returning the re-encoded key.
    pub import_ek: fn(&[u8]) -> Result<Vec<u8>, Error>,
    /// `DecapsulationKey::from_expanded_bytes`, returning `(ek, re-encoded dk)`.
    pub import_dk: fn(&[u8]) -> Result<KeyPair, Error>,
    /// `DecapsulationKey::from_expanded_bytes_expecting(expected ek, dk)`,
    /// returning `(ek, re-encoded dk)`.
    pub import_dk_expecting: fn(&[u8], &[u8]) -> Result<KeyPair, Error>,
    /// `EncapsulationKey::from_bytes` then `encapsulate_deterministic`.
    pub encaps: fn(&[u8], &[u8; 32]) -> Result<Encapsulation, Error>,
    /// `DecapsulationKey::from_expanded_bytes` then `decapsulate_slice`.
    pub decaps_expanded: DecapsulateFn,
    /// `DecapsulationKey::from_seed_slice` then `decapsulate_slice`.
    pub decaps_seed: DecapsulateFn,
}

macro_rules! ops {
    ($module:ident, $name:literal, $k:literal, $eta1:literal) => {
        Ops {
            name: $name,
            k: $k,
            eta1: $eta1,
            ek_len: $module::ENCAPSULATION_KEY_LEN,
            dk_len: $module::DECAPSULATION_KEY_LEN,
            ct_len: $module::CIPHERTEXT_LEN,
            keygen: |seed| {
                let dk = $module::DecapsulationKey::from_seed_slice(seed)?;
                Ok((
                    dk.encapsulation_key().to_bytes().to_vec(),
                    dk.to_expanded_bytes().to_vec(),
                ))
            },
            import_ek: |ek| {
                Ok($module::EncapsulationKey::from_bytes(ek)?
                    .to_bytes()
                    .to_vec())
            },
            import_dk: |dk| {
                let dk = $module::DecapsulationKey::from_expanded_bytes(dk)?;
                assert!(dk.to_seed().is_none(), "expanded keys carry no seed");
                Ok((
                    dk.encapsulation_key().to_bytes().to_vec(),
                    dk.to_expanded_bytes().to_vec(),
                ))
            },
            import_dk_expecting: |ek, dk| {
                let expected = $module::EncapsulationKey::from_bytes(ek)?;
                let dk = $module::DecapsulationKey::from_expanded_bytes_expecting(&expected, dk)?;
                assert!(dk.to_seed().is_none(), "expanded keys carry no seed");
                Ok((
                    dk.encapsulation_key().to_bytes().to_vec(),
                    dk.to_expanded_bytes().to_vec(),
                ))
            },
            encaps: |ek, m| {
                let ek = $module::EncapsulationKey::from_bytes(ek)?;
                let (c, k) = ek.encapsulate_deterministic(m);
                Ok((c.to_vec(), *k.as_bytes()))
            },
            decaps_expanded: |dk, c| {
                let dk = $module::DecapsulationKey::from_expanded_bytes(dk)?;
                Ok(*dk.decapsulate_slice(c)?.as_bytes())
            },
            decaps_seed: |seed, c| {
                let dk = $module::DecapsulationKey::from_seed_slice(seed)?;
                Ok(*dk.decapsulate_slice(c)?.as_bytes())
            },
        }
    };
}

pub const ALL: [Ops; 3] = [
    ops!(mlkem512, "ML-KEM-512", 2, 3),
    ops!(mlkem768, "ML-KEM-768", 3, 2),
    ops!(mlkem1024, "ML-KEM-1024", 4, 2),
];

/// The operations of the parameter set called `name` ("ML-KEM-768").
pub fn by_name(name: &str) -> &'static Ops {
    ALL.iter()
        .find(|ops| ops.name == name)
        .unwrap_or_else(|| panic!("unknown parameter set {name}"))
}

/// The raw 12-bit value of coefficient `index` of a `ByteEncode_12` area
/// (not reduced modulo `q`).
pub fn coefficient12(encoded: &[u8], index: usize) -> u16 {
    let b = &encoded[3 * (index / 2)..3 * (index / 2) + 3];
    if index % 2 == 0 {
        u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8)
    } else {
        u16::from(b[1] >> 4) | (u16::from(b[2]) << 4)
    }
}

/// Writes the 12-bit `value` (below 4096) into coefficient `index` of a
/// `ByteEncode_12` area.
pub fn set_coefficient12(encoded: &mut [u8], index: usize, value: u16) {
    let [low, high] = (value & 0x0fff).to_le_bytes();
    let b = &mut encoded[3 * (index / 2)..3 * (index / 2) + 3];
    if index % 2 == 0 {
        b[0] = low;
        b[1] = (b[1] & 0xf0) | high;
    } else {
        b[1] = (b[1] & 0x0f) | (low << 4);
        b[2] = (low >> 4) | (high << 4);
    }
}

/// The `vectors/` directory at the workspace root.
pub fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

pub fn read(relative: &str) -> String {
    let path = vectors().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

pub fn load_json(relative: &str) -> serde_json::Value {
    serde_json::from_str(&read(relative)).unwrap_or_else(|e| panic!("cannot parse {relative}: {e}"))
}

pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("invalid hex in vector file: {e}"))
}

pub fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

/// `J(z‖c) = SHAKE256(z‖c, 256)` (FIPS 203 equation (4.4)), computed here
/// independently of the crate, with `z` taken from the end of an expanded
/// decapsulation key.
pub fn implicit_rejection_key(expanded_dk: &[u8], c: &[u8]) -> [u8; 32] {
    let z = &expanded_dk[expanded_dk.len() - 32..];
    let mut xof = latticegate_keccak::Shake256::new();
    xof.absorb(z);
    xof.absorb(c);
    let mut out = [0u8; 32];
    xof.finalize().squeeze(&mut out);
    out
}

/// A `name = value` text vector file of C2SP CCTV, in order.
pub fn parse_cctv(relative: &str) -> Vec<(String, String)> {
    read(relative)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut parts = line.split(" = ");
            let name = parts.next().expect("name").trim().to_owned();
            let value = parts.last().expect("value").trim().to_owned();
            (name, value)
        })
        .collect()
}

pub fn cctv_field<'a>(lines: &'a [(String, String)], name: &str) -> &'a str {
    &lines
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .1
}
