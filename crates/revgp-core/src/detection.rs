use crate::error::{Error, Result};

const UNIT_HEADER_LEN: usize = 2;
const UNIT_MIN_PAYLOAD_LEN: usize = 18;

/// One detection record captured by the device.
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

/// A parsed detection data packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionPacket {
    pub units: Vec<DetectionUnit>,
}

impl DetectionPacket {
    /// Parse a detection packet from raw bytes.
    ///
    /// Layout (matching `DetectionData.c`):
    /// `u16 length` followed by `length - 2` bytes of units. Each unit is
    /// `magic: u8, len_unit: u8`, then `len_unit` payload bytes containing
    /// `type, block, uid, nt, nr, ar` in big-endian order, followed by padding.
    ///
    /// The original C parser reads the packet length in host byte order, so
    /// little-endian is assumed here until hardware captures are verified.
    pub fn parse(data: &[u8]) -> Result<Self> {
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

    #[test]
    fn parses_single_unit_packet() {
        let mut unit = vec![
            0xA5, // magic
            0x12, // len_unit (18 payload bytes, no padding)
            0x01, // type
            0x02, // block
        ];
        unit.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        unit.extend_from_slice(&0x1111_2222u32.to_be_bytes());
        unit.extend_from_slice(&0x3333_4444u32.to_be_bytes());
        unit.extend_from_slice(&0x5555_6666u32.to_be_bytes());

        let mut packet = ((unit.len() + 2) as u16).to_le_bytes().to_vec();
        packet.extend_from_slice(&unit);

        let parsed = DetectionPacket::parse(&packet).unwrap();
        assert_eq!(parsed.units.len(), 1);
        let record = &parsed.units[0];
        assert_eq!(record.magic, 0xA5);
        assert_eq!(record.unit_type, 0x01);
        assert_eq!(record.block, 0x02);
        assert_eq!(record.uid, 0x1234_5678);
        assert_eq!(record.nonce_nt, 0x1111_2222);
        assert_eq!(record.nonce_nr, 0x3333_4444);
        assert_eq!(record.nonce_ar, 0x5555_6666);
        assert!(record.padding.is_empty());
    }

    #[test]
    fn rejects_truncated_packet() {
        let err = DetectionPacket::parse(&[0x10, 0x00, 0x00]).unwrap_err();
        assert!(err.to_string().contains("truncated packet"));
    }
}
