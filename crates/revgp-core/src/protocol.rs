use crate::device::{Slot, SlotGroup};
use crate::error::{Error, Result};

/// Line terminator used by the device text protocol.
pub const LINE_ENDING: &str = "\r\n";

pub const CMD_INIT: &str = "PCRPANDA?";
pub const CMD_GET_SLOT: &str = "SETTING?";
pub const CMD_GET_GROUP: &str = "groups?";
pub const CMD_GET_UID: &str = "UID?";
pub const CMD_GET_CONFIG: &str = "CONFIG?";
pub const CMD_GET_MEMORY_SIZE: &str = "MEMSIZE?";
pub const CMD_GET_UID_SIZE: &str = "UIDSIZE?";
pub const CMD_GET_RSSI: &str = "RSSI?";
pub const CMD_GET_DETECTION: &str = "PCRDETECTION?";
pub const CMD_CLEAR_ACTIVE_SLOT: &str = "PCRCLEAR";
pub const CMD_CLEAR_DETECTION_LOG: &str = "PCRDETECTION=0";
pub const CMD_DOWNLOAD: &str = "DOWNLOAD";
pub const CMD_UPLOAD: &str = "PCRUPLOAD";
pub const CMD_KEY_DOWNLOAD: &str = "KEYDOWNLOAD";
pub const CMD_KEY_UPLOAD: &str = "KEYUPLOAD";
pub const CMD_RESET: &str = "RESET";
pub const CMD_STORE: &str = "STORE";
pub const CMD_IDENTIFY: &str = "IDENTIFY";
pub const CMD_HELP: &str = "HELP";

pub const RESP_OK: u16 = 100;
pub const RESP_OK_WITH_TEXT: u16 = 101;
pub const RESP_WAITING_FOR_MODEM: u16 = 110;
pub const RESP_FALSE: u16 = 120;
pub const RESP_TRUE: u16 = 121;
pub const RESP_UNKNOWN_COMMAND: u16 = 200;
pub const RESP_INVALID_COMMAND_USAGE: u16 = 201;
pub const RESP_INVALID_PARAMETER: u16 = 202;
pub const RESP_TIMEOUT: u16 = 203;

/// A command understood by the RevGP text protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Initialize the session (`PCRPANDA?`).
    Init,
    /// Query the active slot (`SETTING?`).
    GetSlot,
    /// Select a slot group (`groups=<n>`).
    SelectGroup(SlotGroup),
    /// Query the selected slot group (`groups?`).
    GetGroup,
    /// Select an active slot (`SETTING=<n>`).
    SelectSlot(Slot),
    /// Query the slot UID field (`UID?`).
    GetUid,
    /// Set a card UID (`UID=<hex>`).
    SetUid(String),
    /// Query the emulation configuration (`CONFIG?`).
    GetConfig,
    /// Set the emulation configuration (`CONFIG=<mode>`).
    SetConfig(String),
    /// Query the slot memory size (`MEMSIZE?`).
    GetMemorySize,
    /// Query the UID size (`UIDSIZE?`).
    GetUidSize,
    /// Query the RSSI/voltage (`RSSI?`).
    GetRssi,
    /// Request detection data (`PCRDETECTION?`).
    GetDetection,
    /// Clear the active slot (`PCRCLEAR`).
    ClearActiveSlot,
    /// Clear the detection log (`PCRDETECTION=0`).
    ClearDetectionLog,
    /// Request a dump download (`DOWNLOAD`).
    DownloadDump,
    /// Start a dump upload (`PCRUPLOAD`).
    UploadDump,
    /// Request a key download (`KEYDOWNLOAD`).
    DownloadKeys,
    /// Start a key upload (`KEYUPLOAD`).
    UploadKeys,
    /// Reset the device (`RESET`).
    Reset,
    /// Store the current slot data (`STORE`).
    Store,
    /// Identify a card (`IDENTIFY`).
    Identify,
    /// Request the command help page (`HELP`).
    Help,
    /// Escape hatch for commands not yet modeled.
    Raw(String),
}

impl Command {
    /// Serialize the command as a single protocol line without the terminator.
    pub fn as_line(&self) -> String {
        match self {
            Self::Init => CMD_INIT.into(),
            Self::GetSlot => CMD_GET_SLOT.into(),
            Self::SelectGroup(group) => format!("groups={group}"),
            Self::GetGroup => CMD_GET_GROUP.into(),
            Self::SelectSlot(slot) => format!("SETTING={slot}"),
            Self::GetUid => CMD_GET_UID.into(),
            Self::SetUid(uid) => format!("UID={uid}"),
            Self::GetConfig => CMD_GET_CONFIG.into(),
            Self::SetConfig(mode) => format!("CONFIG={mode}"),
            Self::GetMemorySize => CMD_GET_MEMORY_SIZE.into(),
            Self::GetUidSize => CMD_GET_UID_SIZE.into(),
            Self::GetRssi => CMD_GET_RSSI.into(),
            Self::GetDetection => CMD_GET_DETECTION.into(),
            Self::ClearActiveSlot => CMD_CLEAR_ACTIVE_SLOT.into(),
            Self::ClearDetectionLog => CMD_CLEAR_DETECTION_LOG.into(),
            Self::DownloadDump => CMD_DOWNLOAD.into(),
            Self::UploadDump => CMD_UPLOAD.into(),
            Self::DownloadKeys => CMD_KEY_DOWNLOAD.into(),
            Self::UploadKeys => CMD_KEY_UPLOAD.into(),
            Self::Reset => CMD_RESET.into(),
            Self::Store => CMD_STORE.into(),
            Self::Identify => CMD_IDENTIFY.into(),
            Self::Help => CMD_HELP.into(),
            Self::Raw(line) => line.clone(),
        }
    }

    /// Serialize the command including the `\r\n` line terminator.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut line = self.as_line();
        line.push_str(LINE_ENDING);
        line.into_bytes()
    }
}

/// A parsed response from the device.
///
/// The RevGP firmware prefixes responses with a numeric status code, e.g.
/// `101:OK WITH TEXT\r\n<text>\r\n` or `100:OK\r\n`. Multi-line text payloads
/// are normalized to `\n`-separated lines without trailing line endings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Numeric status code (e.g. 100, 101, 110, 200).
    pub code: u16,
    /// Text after the colon in the status line (e.g. `OK WITH TEXT`).
    pub header: String,
    /// Response body lines joined with `\n`; empty when there is no body.
    pub data: String,
    /// Complete raw bytes received from the device.
    pub raw: Vec<u8>,
}

impl Response {
    /// Parse one complete text response from raw bytes.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() {
            return Err(Error::Protocol("empty response".into()));
        }

        let text = String::from_utf8_lossy(raw);
        let mut lines = text
            .split(|c| c == '\r' || c == '\n')
            .filter(|line| !line.is_empty());

        let status_line = lines
            .next()
            .ok_or_else(|| Error::Protocol("response has no status line".into()))?;

        let (prefix, header) = status_line
            .split_once(':')
            .ok_or_else(|| Error::Protocol(format!("invalid status line: {status_line:?}")))?;
        let code = parse_status_code(prefix).ok_or_else(|| {
            Error::Protocol(format!(
                "status line does not contain a 3-digit code: {status_line:?}"
            ))
        })?;
        let data = lines.collect::<Vec<_>>().join("\n");

        Ok(Self {
            code,
            header: header.trim().to_owned(),
            data,
            raw: raw.to_vec(),
        })
    }

    /// Whether the response indicates a successful command completion.
    pub fn is_success(&self) -> bool {
        matches!(self.code, RESP_OK | RESP_OK_WITH_TEXT | RESP_TRUE)
    }

    /// Whether the device is ready for an XMODEM transfer.
    pub fn is_waiting_for_modem(&self) -> bool {
        self.code == RESP_WAITING_FOR_MODEM
    }

    /// Return the response body if present.
    pub fn body(&self) -> Option<&str> {
        (!self.data.is_empty()).then_some(self.data.as_str())
    }

    /// Convert a non-success response into an `Error::Device`.
    pub fn ensure_success(&self) -> Result<()> {
        if self.is_success() {
            Ok(())
        } else {
            Err(Error::Device {
                code: self.code,
                message: self.error_text(),
            })
        }
    }

    /// Human-readable error text for a failed response.
    pub fn error_text(&self) -> String {
        if self.data.is_empty() {
            self.header.clone()
        } else {
            format!("{}: {}", self.header, self.data)
        }
    }
}

fn parse_status_code(prefix: &str) -> Option<u16> {
    let trimmed = prefix.trim();
    if trimmed.len() < 3 {
        return None;
    }
    let start = trimmed.len() - 3;
    let candidate = &trimmed[start..];
    if candidate.len() == 3 && candidate.bytes().all(|b| b.is_ascii_digit()) {
        candidate.parse().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_commands() {
        assert_eq!(Command::Init.to_wire(), b"PCRPANDA?\r\n");
        assert_eq!(Command::GetSlot.to_wire(), b"SETTING?\r\n");
        assert_eq!(Command::SelectSlot(Slot(2)).as_line(), "SETTING=2");
        assert_eq!(Command::GetGroup.to_wire(), b"groups?\r\n");
        assert_eq!(Command::SelectGroup(SlotGroup(1)).as_line(), "groups=1");
        assert_eq!(Command::SetUid("DEADBEEF".into()).as_line(), "UID=DEADBEEF");
        assert_eq!(Command::GetConfig.as_line(), "CONFIG?");
        assert_eq!(Command::ClearDetectionLog.as_line(), "PCRDETECTION=0");
    }

    #[test]
    fn parses_ok_response() {
        let response = Response::parse(b"100:OK\r\n").unwrap();
        assert_eq!(response.code, RESP_OK);
        assert_eq!(response.header, "OK");
        assert!(response.data.is_empty());
        assert!(response.is_success());
    }

    #[test]
    fn parses_ok_with_text_response() {
        let response =
            Response::parse(b"101:OK WITH TEXT\r\nChameleonMini RevGP compiled at Nov  4 2022\r\n")
                .unwrap();
        assert_eq!(response.code, RESP_OK_WITH_TEXT);
        assert_eq!(response.header, "OK WITH TEXT");
        assert_eq!(response.data, "ChameleonMini RevGP compiled at Nov  4 2022");
        assert!(response.is_success());
    }

    #[test]
    fn parses_multiline_body() {
        let response = Response::parse(b"101:OK WITH TEXT\r\nline one\r\nline two\r\n").unwrap();
        assert_eq!(response.data, "line one\nline two");
        assert_eq!(response.body(), Some("line one\nline two"));
    }

    #[test]
    fn parses_waiting_for_modem() {
        let response = Response::parse(b"110:WAITING FOR MODEM\r\n").unwrap();
        assert_eq!(response.code, RESP_WAITING_FOR_MODEM);
        assert!(response.is_waiting_for_modem());
        assert!(!response.is_success());
    }

    #[test]
    fn parses_device_error_response() {
        let response = Response::parse(b"200:UNKNOWN COMMAND\r\n").unwrap();
        assert_eq!(response.code, RESP_UNKNOWN_COMMAND);
        assert_eq!(response.error_text(), "UNKNOWN COMMAND");
        assert!(matches!(
            response.ensure_success(),
            Err(Error::Device { code: 200, .. })
        ));
    }

    #[test]
    fn rejects_malformed_status_line() {
        assert!(Response::parse(b"nonsense\r\n").is_err());
        assert!(Response::parse(b"OK\r\n").is_err());
    }
}
