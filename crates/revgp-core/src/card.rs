//! Parsed result of the RevGP `IDENTIFY` command (physical card read).

use crate::error::{Error, Result};

/// Card identification returned by the `IDENTIFY` command.
///
/// The firmware response body looks like:
///
/// ```text
/// ATQA:	0000
/// UID:	84932154
/// SAK:	00
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardInfo {
    /// Answer to request (ATQA), as reported by the firmware.
    pub atqa: String,
    /// Card UID as uppercase/lowercase hex text, as reported by the firmware.
    pub uid: String,
    /// Select acknowledge (SAK), as reported by the firmware.
    pub sak: String,
}

impl CardInfo {
    /// Parse the text payload of an `IDENTIFY` response body.
    pub fn parse(data: &str) -> Result<Self> {
        let mut info = Self::default();

        for line in data.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().to_owned();
            match key.trim().to_ascii_uppercase().as_str() {
                "ATQA" => info.atqa = value,
                "UID" => info.uid = value,
                "SAK" => info.sak = value,
                _ => {}
            }
        }

        if info.uid.is_empty() {
            return Err(Error::UnexpectedResponse(format!(
                "IDENTIFY response missing UID: {data:?}"
            )));
        }
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_identify_payload() {
        let info = CardInfo::parse("ATQA:\t0000\nUID:\t84932154\nSAK:\t00").unwrap();
        assert_eq!(info.atqa, "0000");
        assert_eq!(info.uid, "84932154");
        assert_eq!(info.sak, "00");
    }

    #[test]
    fn rejects_payload_without_uid() {
        assert!(CardInfo::parse("ATQA:\t0000\nSAK:\t00").is_err());
    }
}
