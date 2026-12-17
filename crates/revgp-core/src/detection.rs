use crate::error::{Error, Result};

/// Unit magic used by RevGP detection records.
pub const DETECTION_UNIT_MAGIC: u8 = 0xC0;
/// Crypto1 detection record for key A.
pub const DETECTION_TYPE_KEY_A: u8 = 0x60;
/// Crypto1 detection record for key B.
pub const DETECTION_TYPE_KEY_B: u8 = 0x61;

const UNIT_HEADER_LEN: usize = 2;
const UNIT_MIN_PAYLOAD_LEN: usize = 18;

/// One detection record captured by the device.
///
/// Verified against the Android client's `DetectionResult.processResult`:
/// - packet header: `u16` total length, little-endian
/// - unit: `magic=0xC0`, `len_unit`, then payload
/// - payload: `type`, `block`, `uid`, `nt`, `nr`, `ar`, optional padding
/// - `uid` and all nonces are 4-byte big-endian integers
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionUnit {
    pub magic: u8,
    pub len_unit: u8,
    pub unit_type: u8,
    pub block: u8,
    pub uid: u32,
    pub nonce_nt: u32,
    pub nonce_nr: u32,
    pub nonce_ar: u32,
    pub padding: Vec<u8>,
}

impl DetectionUnit {
    /// Whether this unit is a MIFARE Classic nonce record (key A or key B).
    pub fn is_classic_nonce(&self) -> bool {
        matches!(self.unit_type, DETECTION_TYPE_KEY_A | DETECTION_TYPE_KEY_B)
    }

    /// Whether this record is for key A (`true`) or key B (`false`).
    pub fn is_key_a(&self) -> bool {
        self.unit_type == DETECTION_TYPE_KEY_A
    }

    /// Convert the raw nonce record into the group key `(uid, block, key_a)`
    /// used to cluster samples that share one Crypto1 key.
    pub fn group_key(&self) -> (u32, u8, bool) {
        (self.uid, self.block, self.is_key_a())
    }
}

/// A parsed detection data packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionPacket {
    pub units: Vec<DetectionUnit>,
}

impl DetectionPacket {
    /// Read and validate the 16-bit declared packet length (little-endian).
    pub fn declared_length(data: &[u8]) -> Result<usize> {
        if data.len() < 2 {
            return Err(Error::InvalidDetectionData(
                "missing 16-bit packet length".into(),
            ));
        }
        let declared_len = u16::from_le_bytes([data[0], data[1]]) as usize;
        if declared_len < 2 {
            return Err(Error::InvalidDetectionData(format!(
                "packet length {declared_len} is smaller than the 2-byte header"
            )));
        }
        if data.len() < declared_len {
            return Err(Error::InvalidDetectionData(format!(
                "truncated packet: declared {declared_len} bytes, got {}",
                data.len()
            )));
        }
        Ok(declared_len)
    }

    /// Parse a detection packet from raw bytes (including fixed-size padding).
    pub fn parse(data: &[u8]) -> Result<Self> {
        let declared_len = Self::declared_length(data)?;
        let body = &data[2..declared_len];
        let mut units = Vec::new();
        let mut offset = 0;

        while offset < body.len() {
            if body.len() - offset < UNIT_HEADER_LEN {
                return Err(Error::InvalidDetectionData(format!(
                    "truncated unit header at offset {offset}"
                )));
            }

            let magic = body[offset];
            let len_unit = body[offset + 1];
            let unit_total = UNIT_HEADER_LEN + len_unit as usize;

            if magic != DETECTION_UNIT_MAGIC {
                return Err(Error::InvalidDetectionData(format!(
                    "unexpected unit magic 0x{magic:02X} at offset {offset}"
                )));
            }
            if unit_total > body.len() - offset {
                return Err(Error::InvalidDetectionData(format!(
                    "truncated unit at offset {offset}: need {unit_total} bytes"
                )));
            }
            if (len_unit as usize) < UNIT_MIN_PAYLOAD_LEN {
                return Err(Error::InvalidDetectionData(format!(
                    "unit at offset {offset} has len_unit {len_unit}, need at least {UNIT_MIN_PAYLOAD_LEN}"
                )));
            }

            let unit = &body[offset..offset + unit_total];
            units.push(DetectionUnit {
                magic,
                len_unit,
                unit_type: unit[2],
                block: unit[3],
                uid: read_u32_be(&unit[4..8]),
                nonce_nt: read_u32_be(&unit[8..12]),
                nonce_nr: read_u32_be(&unit[12..16]),
                nonce_ar: read_u32_be(&unit[16..20]),
                padding: unit[20..].to_vec(),
            });

            offset += unit_total;
        }

        Ok(Self { units })
    }
}

fn read_u32_be(bytes: &[u8]) -> u32 {
    let mut value = [0u8; 4];
    value.copy_from_slice(bytes);
    u32::from_be_bytes(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_unit(unit_type: u8, block: u8, uid: u32) -> Vec<u8> {
        let mut unit = vec![DETECTION_UNIT_MAGIC, 18, unit_type, block];
        unit.extend_from_slice(&uid.to_be_bytes());
        unit.extend_from_slice(&0x1111_2222u32.to_be_bytes());
        unit.extend_from_slice(&0x3333_4444u32.to_be_bytes());
        unit.extend_from_slice(&0x5555_6666u32.to_be_bytes());
        unit
    }

    #[test]
    fn parses_single_unit_packet() {
        let unit = make_unit(DETECTION_TYPE_KEY_A, 0x02, 0x1234_5678);
        let mut packet = ((unit.len() + 2) as u16).to_le_bytes().to_vec();
        packet.extend_from_slice(&unit);

        let parsed = DetectionPacket::parse(&packet).unwrap();
        assert_eq!(parsed.units.len(), 1);
        let record = &parsed.units[0];
        assert_eq!(record.magic, DETECTION_UNIT_MAGIC);
        assert_eq!(record.unit_type, DETECTION_TYPE_KEY_A);
        assert_eq!(record.block, 0x02);
        assert_eq!(record.uid, 0x1234_5678);
        assert_eq!(record.nonce_nt, 0x1111_2222);
        assert_eq!(record.nonce_nr, 0x3333_4444);
        assert_eq!(record.nonce_ar, 0x5555_6666);
        assert!(record.is_classic_nonce());
        assert!(record.is_key_a());
        assert!(record.padding.is_empty());
    }

    #[test]
    fn parses_multiple_units_with_trailing_xmodem_padding() {
        let mut body = make_unit(DETECTION_TYPE_KEY_A, 0, 1);
        body.extend_from_slice(&make_unit(DETECTION_TYPE_KEY_B, 1, 2));
        let mut packet = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        packet.extend_from_slice(&body);
        packet.resize(4096, 0xFF);

        let parsed = DetectionPacket::parse(&packet).unwrap();
        assert_eq!(parsed.units.len(), 2);
        assert_eq!(parsed.units[1].unit_type, DETECTION_TYPE_KEY_B);
        assert!(!parsed.units[1].is_key_a());
    }

    #[test]
    fn rejects_bad_magic() {
        let mut unit = make_unit(DETECTION_TYPE_KEY_A, 0, 1);
        unit[0] = 0xA5;
        let mut packet = ((unit.len() + 2) as u16).to_le_bytes().to_vec();
        packet.extend_from_slice(&unit);
        assert!(DetectionPacket::parse(&packet).is_err());
    }

    #[test]
    fn rejects_truncated_packet() {
        let err = DetectionPacket::parse(&[0x10, 0x00, 0x00]).unwrap_err();
        assert!(err.to_string().contains("truncated packet"));
    }
}
