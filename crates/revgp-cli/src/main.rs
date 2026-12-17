use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use revgp_core::{
    Command, DetectionPacket, Device, DeviceTimeouts, Error, Result, Slot, SlotGroup, Transport,
};
use revgp_transport_ble::{BleConfig, BleTransport};
use revgp_transport_serial::{SerialConfig, SerialTransport};

#[derive(Debug, Parser)]
#[command(
    name = "revgp",
    version,
    about = "Cross-platform host tool for RevGP devices"
)]
struct Cli {
    /// Serial path (e.g. /dev/ttyUSB0, COM3) or BLE address/name.
    #[arg(short, long, global = true)]
    device: Option<String>,

    /// Transport backend; inferred from --device when omitted.
    #[arg(long, value_enum, global = true)]
    transport: Option<TransportKind>,

    /// Serial baud rate (used by the serial transport).
    #[arg(long, global = true, default_value_t = 115_200)]
    baud: u32,

    /// Maximum response wait in milliseconds.
    #[arg(long, global = true, default_value_t = 3000)]
    timeout_ms: u64,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TransportKind {
    Serial,
    Rfcomm,
    Ble,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Query device information.
    Info,
    /// Query or change the active slot / slot group.
    Slot {
        /// Slot number to select.
        slot: Option<u8>,
        /// Slot group number to select.
        #[arg(long)]
        group: Option<u8>,
    },
    /// Set the card UID.
    Uid {
        /// UID as a hex string.
        uid: String,
    },
    /// Download or upload card dumps.
    Dump {
        #[command(subcommand)]
        action: DumpAction,
    },
    /// Download or clear detection data.
    Detect {
        #[command(subcommand)]
        action: DetectAction,
    },
    /// Send a raw text command line.
    Raw {
        /// Command line without CRLF.
        line: String,
    },
    /// Offline Crypto1 recovery utilities.
    Crypto {
        #[command(subcommand)]
        action: CryptoAction,
    },
}

#[derive(Debug, Subcommand)]
enum DumpAction {
    /// Download the dump from the active slot.
    Get {
        file: String,
        /// Optionally truncate the received dump (e.g. 1024 or 4096).
        #[arg(long)]
        size: Option<usize>,
    },
    /// Upload a dump to the active slot.
    Put { file: String },
}

#[derive(Debug, Subcommand)]
enum DetectAction {
    /// Download detection data.
    Get { file: String },
    /// Clear the detection log.
    Clear,
    /// Clear the detection log (alias kept for CLI compatibility).
    ClearAll,
}

#[derive(Debug, Subcommand)]
enum CryptoAction {
    /// Recover a key from mfkey32 nonce samples.
    Mfkey32 { file: String },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match &cli.command {
        Commands::Info => {
            let mut device = open_device(&cli)?;
            let info = device.info()?;
            println!("{info}");
        }
        Commands::Slot { slot, group } => {
            let mut device = open_device(&cli)?;
            match (*slot, *group) {
                (None, None) => {
                    println!("setting: {}", device.active_slot_setting()?);
                    println!("group: {}", device.slot_group()?);
                }
                (Some(slot), None) => {
                    device.set_slot(Slot::new(slot))?;
                    println!("OK");
                }
                (None, Some(group)) => {
                    device.set_group(SlotGroup::new(group))?;
                    println!("OK");
                }
                (Some(_), Some(_)) => {
                    return Err(Error::Protocol(
                        "specify either a slot number or --group, not both".into(),
                    ));
                }
            }
        }
        Commands::Uid { uid } => {
            let uid = uid.trim();
            if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Protocol("UID must be a non-empty hex string".into()));
            }
            let mut device = open_device(&cli)?;
            let response = device.set_uid(uid)?;
            print_response(&response);
        }
        Commands::Raw { line } => {
            let mut device = open_device(&cli)?;
            let response = device.query(&Command::Raw(line.clone()))?;
            println!("code: {}", response.code);
            println!("header: {}", response.header);
            if !response.data.is_empty() {
                println!("data: {}", response.data);
            }
            if !response.is_success() {
                return Err(Error::Device {
                    code: response.code,
                    message: response.error_text(),
                });
            }
        }
        Commands::Detect { action } => match action {
            DetectAction::Clear | DetectAction::ClearAll => {
                let mut device = open_device(&cli)?;
                let response = device.clear_detection_log()?;
                print_response(&response);
            }
            DetectAction::Get { file } => {
                let mut device = open_device(&cli)?;
                let data = device.download_detection()?;
                std::fs::write(file, &data)?;
                match DetectionPacket::declared_length(&data) {
                    Ok(length) => {
                        println!(
                            "saved {} bytes to {file} (declared length {length})",
                            data.len()
                        );
                    }
                    Err(err) => {
                        eprintln!("warning: invalid detection header: {err}");
                    }
                }
                match DetectionPacket::parse(&data) {
                    Ok(packet) => {
                        println!("detection units: {}", packet.units.len());
                        for (index, unit) in packet.units.iter().enumerate() {
                            println!(
                                "[{index}] type=0x{:02X} block={} uid={:08X} nt={:08X} nr={:08X} ar={:08X}",
                                unit.unit_type,
                                unit.block,
                                unit.uid,
                                unit.nonce_nt,
                                unit.nonce_nr,
                                unit.nonce_ar
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("warning: failed to parse detection packet: {err}");
                    }
                }
            }
        },
        Commands::Dump { action } => match action {
            DumpAction::Get { file, size } => {
                let mut device = open_device(&cli)?;
                let mut data = device.download_dump()?;
                if let Some(size) = *size {
                    if size > data.len() {
                        return Err(Error::Protocol(format!(
                            "requested size {size} exceeds received {} bytes",
                            data.len()
                        )));
                    }
                    data.truncate(size);
                }
                std::fs::write(file, &data)?;
                println!("saved {} bytes to {file}", data.len());
            }
            DumpAction::Put { file } => {
                let data = std::fs::read(file)?;
                if data.is_empty() {
                    return Err(Error::Protocol("dump file is empty".into()));
                }
                let mut device = open_device(&cli)?;
                device.upload_dump(&data)?;
                println!("uploaded {} bytes", data.len());
            }
        },
        Commands::Crypto { action } => match action {
            CryptoAction::Mfkey32 { file } => {
                let data = std::fs::read(file)?;
                let packet = DetectionPacket::parse(&data)?;
                let results = crack_detection_packet(&packet);
                if results.is_empty() {
                    return Err(Error::Protocol(
                        "no recoverable key groups in detection data".into(),
                    ));
                }
                for (unit_type, block, uid, recovery) in results {
                    let key_kind = if unit_type == revgp_core::detection::DETECTION_TYPE_KEY_A {
                        "KeyA"
                    } else {
                        "KeyB"
                    };
                    println!(
                        "uid={uid:08X} block={block} {key_kind} key={} ({}/{} samples verified)",
                        recovery.key, recovery.matched, recovery.total
                    );
                }
            }
        },
    }
    Ok(())
}

/// Cluster classic nonce units by `(uid, block, key A/B)` and recover one key
/// per group using mfkey32v2.
fn crack_detection_packet(
    packet: &DetectionPacket,
) -> Vec<(u8, u8, u32, revgp_crypto1::mfkey32::GroupRecovery)> {
    use std::collections::BTreeMap;

    let mut groups: BTreeMap<(u8, u8, u32), Vec<revgp_crypto1::NonceSample>> = BTreeMap::new();
    for unit in &packet.units {
        if !unit.is_classic_nonce() {
            continue;
        }
        groups
            .entry((unit.unit_type, unit.block, unit.uid))
            .or_default()
            .push(revgp_crypto1::NonceSample::new(
                unit.uid,
                unit.nonce_nt,
                unit.nonce_nr,
                unit.nonce_ar,
            ));
    }

    let mut results = Vec::new();
    for ((unit_type, block, uid), samples) in groups {
        if let Some(recovery) = revgp_crypto1::mfkey32::recover_key_for_group(&samples) {
            results.push((unit_type, block, uid, recovery));
        }
    }
    results
}

fn open_device(cli: &Cli) -> Result<Device<Box<dyn Transport>>> {
    let target = cli.device.as_deref().ok_or_else(|| {
        Error::Protocol("missing --device (serial path or BLE address/name)".into())
    })?;
    let kind = cli.transport.unwrap_or_else(|| infer_transport(target));

    let transport: Box<dyn Transport> = match kind {
        TransportKind::Serial => Box::new(SerialTransport::open(
            target,
            SerialConfig {
                baud_rate: cli.baud,
                ..SerialConfig::default()
            },
        )?),
        TransportKind::Ble => Box::new(BleTransport::connect(target, BleConfig::default())?),
        TransportKind::Rfcomm => return Err(Error::Unsupported("RFCOMM transport")),
    };

    let timeouts = DeviceTimeouts {
        response: Duration::from_millis(cli.timeout_ms),
        ..DeviceTimeouts::default()
    };
    Ok(Device::with_timeouts(transport, timeouts))
}

fn infer_transport(target: &str) -> TransportKind {
    if target.starts_with("/dev/")
        || target.starts_with("COM")
        || target.contains('/')
        || target.contains('\\')
    {
        TransportKind::Serial
    } else {
        TransportKind::Ble
    }
}

fn print_response(response: &revgp_core::Response) {
    if response.data.is_empty() {
        println!("{}", response.header);
    } else {
        println!("{}", response.data);
    }
}
