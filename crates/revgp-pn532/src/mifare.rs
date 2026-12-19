//! MIFARE Classic authentication and nested hardnested nonce capture.

use revgp_core::{Error, Result};
use revgp_crypto1::crypto1::{
    crypto1_byte, crypto1_create, crypto1_word, filter, oddparity8, prng_successor, Crypto1State,
};
use revgp_core::CardInfo;

use crate::pn532::{append_crc_a, Pn532};

/// ISO14443A target selected by `InListPassiveTarget`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub uid: Vec<u8>,
    pub atqa: [u8; 2],
    pub sak: u8,
}

impl Target {
    pub fn uid_u32(&self) -> Result<u32> {
        if self.uid.len() != 4 {
            return Err(Error::Unsupported("only 4-byte MIFARE Classic UIDs are supported"));
        }
        Ok(u32::from_be_bytes([
            self.uid[0],
            self.uid[1],
            self.uid[2],
            self.uid[3],
        ]))
    }

    pub fn info(&self) -> CardInfo {
        CardInfo {
            atqa: format!("{:02X}{:02X}", self.atqa[1], self.atqa[0]),
            uid: self.uid.iter().map(|b| format!("{b:02X}")).collect(),
            sak: format!("{:02X}", self.sak),
        }
    }
}

/// MIFARE Classic key type / auth command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    A,
    B,
}

impl KeyType {
    pub fn cmdf(self) -> u8 {
        match self {
            Self::A => 0x60,
            Self::B => 0x61,
        }
    }

    pub fn flag(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
}

/// One captured nested-auth encrypted nonce + parity nibble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardnestedCapture {
    pub nonce_enc: u32,
    pub par_enc: u8,
}

fn auth_command(key_type: KeyType, block: u8) -> Vec<u8> {
    let mut cmd = vec![key_type.cmdf(), block];
    append_crc_a(&mut cmd);
    cmd
}

fn build_reader_response(key: u64, uid: u32, nt_bytes: &[u8]) -> Result<([u8; 8], [u8; 8], Crypto1State, u32)> {
    if nt_bytes.len() < 4 {
        return Err(Error::Protocol("tag nonce shorter than 4 bytes".into()));
    }
    let nt_be = u32::from_be_bytes([nt_bytes[0], nt_bytes[1], nt_bytes[2], nt_bytes[3]]);
    let mut st = crypto1_create(key);
    let _ = crypto1_word(&mut st, nt_be ^ uid, false);

    let mut tx = [0u8; 8];
    let mut par = [0u8; 8];
    // First 4 bytes: encrypted reader challenge Nr (fixed all-zero plaintext).
    for i in 0..4 {
        let plain = 0u8;
        let ks = crypto1_byte(&mut st, plain, false);
        tx[i] = ks ^ plain;
        par[i] = filter(st.odd) ^ oddparity8(plain);
    }
    // Next 4 bytes: encrypted reader answer Ar = PRNG successor bytes.
    let mut w = prng_successor(nt_be, 32);
    for i in 0..4 {
        w = prng_successor(w, 8);
        let plain = (w & 0xff) as u8;
        let ks = crypto1_byte(&mut st, 0, false);
        tx[4 + i] = ks ^ plain;
        par[4 + i] = filter(st.odd) ^ oddparity8(plain);
    }
    Ok((tx, par, st, w))
}

/// Complete the first authentication round with `key` and return the Crypto1
/// state after validating the tag's final answer. `Ok(None)` means the key was
/// wrong (tag rejected the exchange).
fn complete_auth(
    pn532: &mut Pn532<impl revgp_core::Transport>,
    uid: u32,
    key: u64,
    key_type: KeyType,
    block: u8,
) -> Result<Option<Crypto1State>> {
    let cmd = auth_command(key_type, block);
    let rx = pn532.transceive_bytes_raw(&cmd)?;
    if rx.len() < 4 {
        return Ok(None);
    }
    let (tx, par, mut st, w) = build_reader_response(key, uid, &rx)?;
    let resp = match pn532.transceive_bits(&tx, &par, 64, Some(4)) {
        Ok(r) => r,
        Err(Error::Protocol(_)) | Err(Error::Device { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    if resp.data.len() < 4 {
        return Ok(None);
    }
    let expected = prng_successor(w, 32);
    let ks = crypto1_word(&mut st, 0, false);
    let rx_word = u32::from_be_bytes([
        resp.data[0],
        resp.data[1],
        resp.data[2],
        resp.data[3],
    ]);
    if rx_word ^ ks != expected {
        return Ok(None);
    }
    Ok(Some(st))
}

/// Select the card and test whether `key` authenticates `block`.
pub fn authenticate(
    pn532: &mut Pn532<impl revgp_core::Transport>,
    target: &Target,
    key: u64,
    key_type: KeyType,
    block: u8,
) -> Result<bool> {
    let uid = target.uid_u32()?;
    pn532.in_list_passive_target()?
        .ok_or_else(|| Error::Protocol("no card present".into()))?;
    Ok(complete_auth(pn532, uid, key, key_type, block)?.is_some())
}

/// Perform one nested-authenticated target-sector exchange and capture the
/// target response nonce + parity bits for the hardnested solver.
pub fn capture_nested_nonce(
    pn532: &mut Pn532<impl revgp_core::Transport>,
    target: &Target,
    known_key: u64,
    known_key_type: KeyType,
    known_block: u8,
    target_key_type: KeyType,
    target_block: u8,
) -> Result<Option<HardnestedCapture>> {
    let uid = target.uid_u32()?;
    pn532.in_list_passive_target()?
        .ok_or_else(|| Error::Protocol("no card present".into()))?;
    let Some(mut st) = complete_auth(pn532, uid, known_key, known_key_type, known_block)? else {
        return Ok(None);
    };

    // Encrypted second auth command for the target sector.
    let mut plain_cmd = vec![target_key_type.cmdf(), target_block];
    append_crc_a(&mut plain_cmd);
    let mut tx = [0u8; 4];
    let mut par = [0u8; 4];
    for i in 0..4 {
        let ks = crypto1_byte(&mut st, 0, false);
        let plain = plain_cmd[i];
        tx[i] = ks ^ plain;
        par[i] = filter(st.odd) ^ oddparity8(plain);
    }
    let resp = match pn532.transceive_bits(&tx, &par, 32, Some(4)) {
        Ok(r) => r,
        Err(Error::Protocol(_)) | Err(Error::Device { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    if resp.data.len() < 4 || resp.parity.len() < 4 {
        return Ok(None);
    }
    let nonce_enc = u32::from_be_bytes([resp.data[0], resp.data[1], resp.data[2], resp.data[3]]);
    let par_enc = ((resp.parity[0] & 1) << 3)
        | ((resp.parity[1] & 1) << 2)
        | ((resp.parity[2] & 1) << 1)
        | (resp.parity[3] & 1);
    Ok(Some(HardnestedCapture { nonce_enc, par_enc }))
}

/// Read the plaintext tag nonce from a fresh auth command attempt (used for
/// PRNG weakness checks). Does not complete authentication.
pub fn read_plain_nonce(
    pn532: &mut Pn532<impl revgp_core::Transport>,
    block: u8,
) -> Result<u32> {
    pn532.in_list_passive_target()?
        .ok_or_else(|| Error::Protocol("no card present".into()))?;
    let cmd = auth_command(KeyType::A, block);
    let rx = pn532.transceive_bytes_raw(&cmd)?;
    if rx.len() < 4 {
        return Err(Error::Protocol("auth response too short".into()));
    }
    Ok(u32::from_be_bytes([rx[0], rx[1], rx[2], rx[3]]))
}
