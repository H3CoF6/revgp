use crate::device::{Slot, SlotGroup};

/// Line terminator used by the device text protocol.
pub const LINE_ENDING: &str = "\r\n";

pub const CMD_INIT: &str = "PCRPANDA?";
pub const CMD_GET_DETECTION: &str = "PCRDETECTION?";
pub const CMD_CLEAR_DETECTION: &str = "PCRCLEAR";
pub const CMD_CLEAR_ALL_DETECTION: &str = "PCRDETECTION=0";
pub const CMD_DOWNLOAD: &str = "DOWNLOAD";
pub const CMD_UPLOAD: &str = "PCRUPLOAD";

/// A command understood by the RevGP text protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Initialize the session (`PCRPANDA?`).
    Init,
    /// Select a slot group (`groups=<n>`).
    SelectGroup(SlotGroup),
    /// Select an active slot (`SETTING=<n>`).
    SelectSlot(Slot),
    /// Set a card UID (`UID=<hex>`).
    SetUid(String),
    /// Request detection data.
    GetDetection,
    /// Clear detection data in the active slot.
    ClearDetection,
    /// Clear detection data in all slots.
    ClearAllDetection,
    /// Request a dump download.
    DownloadDump,
    /// Start a dump upload.
    UploadDump,
    /// Escape hatch for commands not yet modeled.
    Raw(String),
}

impl Command {
    /// Serialize the command as a single protocol line without the terminator.
    pub fn as_line(&self) -> String {
        match self {
            Self::Init => CMD_INIT.into(),
            Self::SelectGroup(group) => format!("groups={group}"),
            Self::SelectSlot(slot) => format!("SETTING={slot}"),
            Self::SetUid(uid) => format!("UID={uid}"),
            Self::GetDetection => CMD_GET_DETECTION.into(),
            Self::ClearDetection => CMD_CLEAR_DETECTION.into(),
            Self::ClearAllDetection => CMD_CLEAR_ALL_DETECTION.into(),
            Self::DownloadDump => CMD_DOWNLOAD.into(),
            Self::UploadDump => CMD_UPLOAD.into(),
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

/// A single response line parsed from the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The command succeeded (`OK`).
    Ok,
    /// The command succeeded and returned text (`OK WITH TEXT...`).
    OkWithText(String),
    /// The device is ready for an XMODEM transfer.
    WaitingForXmodem,
    /// Any other response line.
    Other(String),
}

/// Parse one response line from the device.
pub fn parse_response_line(line: &str) -> Response {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed == "OK" {
        Response::Ok
    } else if trimmed.contains("WAITING FOR XMODEM") {
        Response::WaitingForXmodem
    } else if trimmed.starts_with("OK WITH TEXT") {
        Response::OkWithText(trimmed.to_owned())
    } else {
        Response::Other(trimmed.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_commands() {
        assert_eq!(Command::Init.to_wire(), b"PCRPANDA?\r\n");
        assert_eq!(Command::SelectSlot(Slot(2)).as_line(), "SETTING=2");
        assert_eq!(Command::SelectGroup(SlotGroup(1)).as_line(), "groups=1");
        assert_eq!(Command::SetUid("DEADBEEF".into()).as_line(), "UID=DEADBEEF");
    }

    #[test]
    fn parses_response_lines() {
        assert_eq!(parse_response_line("OK\r\n"), Response::Ok);
        assert_eq!(
            parse_response_line("WAITING FOR XMODEM\r\n"),
            Response::WaitingForXmodem
        );
        assert_eq!(
            parse_response_line("OK WITH TEXT\r\n"),
            Response::OkWithText("OK WITH TEXT".into())
        );
        assert_eq!(
            parse_response_line("200:UNKNOWN COMMAND"),
            Response::Other("200:UNKNOWN COMMAND".into())
        );
    }
}
