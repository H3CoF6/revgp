use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use revgp_core::{
    Command, DetectionPacket, Device, DeviceTimeouts, Error, Result, Slot, SlotGroup, Transport,
};
use revgp_pn532::mifare::{capture_nested_nonce, read_plain_nonce};
use revgp_pn532::{KeyType, Pn532};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KeyKind {
    #[value(name = "A", alias = "a")]
    A,
    #[value(name = "B", alias = "b")]
    B,
}

impl From<KeyKind> for KeyType {
    fn from(value: KeyKind) -> Self {
        match value {
            KeyKind::A => KeyType::A,
            KeyKind::B => KeyType::B,
        }
    }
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
    /// Query or set the emulated slot UID (`UID?` / `UID=<hex>`).
    Uid {
        /// UID as a hex string; omit to query the current slot UID.
        uid: Option<String>,
    },
    /// Read a physical card placed on the antenna (`IDENTIFY`).
    Identify,
    /// Probe card PRNG weaknesses through the PN532 reader bridge.
    Check {
        /// Number of plaintext tag nonces to sample.
        #[arg(long, default_value_t = 16)]
        samples: usize,
        /// Block whose auth command is used to solicit nonces.
        #[arg(long, default_value_t = 0)]
        block: u8,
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
    /// Recover keys from a RevGP/Crypto1 detection capture (mfkey32v2/Moebius).
    Mfkey32 { file: String },
    /// Classic mfkey32: two reader responses on the same tag nonce.
    Mfkey32Classic {
        uid: String,
        nt: String,
        nr0: String,
        ar0: String,
        nr1: String,
        ar1: String,
    },
    /// Moebius mfkey32v2: two reader responses on two different tag nonces.
    Mfkey32v2 {
        uid: String,
        nt0: String,
        nr0: String,
        ar0: String,
        nt1: String,
        nr1: String,
        ar1: String,
    },
    /// Known-plaintext-nT nested scenario (one reader response).
    Mfkey32nested {
        uid: String,
        nt: String,
        nt_enc: String,
        nr_enc: String,
        ar_enc: String,
    },
    /// Complete authentication (64 bits of keystream).
    Mfkey64 {
        uid: String,
        nt: String,
        nr: String,
        ar: String,
        at: String,
    },
    /// Offline darkside nonce2key recovery from NACK parity/keystream data.
    Darkside {
        uid: String,
        nt: String,
        par: String,
        ks: String,
        #[arg(long, default_value = "0")]
        nr: String,
        #[arg(long, default_value = "0")]
        ar: String,
    },
    /// Ciphertext-only hardnested attack on a PM3 nonces.bin file.
    Hardnested { file: String },
    /// Collect encrypted target-sector nonces for the hardnested solver using
    /// a known sector key and the device's PN532 reader bridge.
    HardnestedCollect {
        /// Known 48-bit sector key (12 hex digits, e.g. FFFFFFFFFFFF).
        #[arg(long)]
        known_key: String,
        /// Key type of the known key.
        #[arg(long, value_enum, default_value_t = KeyKind::A)]
        known_key_type: KeyKind,
        /// Block authenticated with the known key.
        #[arg(long)]
        known_block: u8,
        /// Key type whose nonces should be collected.
        #[arg(long, value_enum, default_value_t = KeyKind::A)]
        target_key_type: KeyKind,
        /// Target block whose key will be recovered.
        #[arg(long)]
        target_block: u8,
        /// Number of nonces to collect (must be even for PM3 records).
        #[arg(long, default_value_t = 300)]
        count: usize,
        /// Output PM3 nonce file path.
        #[arg(short, long)]
        out: String,
    },
    /// PCR532/APK `combrute` weak-PRNG nonce brute force (8 hex fields:
    /// uid nt_enc nt_par_err nr_enc ar_enc ar_par_err at_enc at_par_err).
    Combrute {
        uid: String,
        nt_enc: String,
        nt_par_err: String,
        nr_enc: String,
        ar_enc: String,
        ar_par_err: String,
        at_enc: String,
        at_par_err: String,
    },
    /// Check tag nonces for the deterministic (weak) Crypto1 PRNG.
    Prng { nonce: Vec<String> },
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
        Commands::Uid { uid } => match uid {
            None => {
                let mut device = open_device(&cli)?;
                println!("{}", device.uid_raw()?);
            }
            Some(uid) => {
                let uid = uid.trim();
                if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Protocol("UID must be a non-empty hex string".into()));
                }
                let mut device = open_device(&cli)?;
                let response = device.set_uid(uid)?;
                print_response(&response);
            }
        },
        Commands::Identify => {
            let mut device = open_device(&cli)?;
            let card = device.identify_card()?;
            println!("ATQA: {}", card.atqa);
            println!("UID: {}", card.uid);
            println!("SAK: {}", card.sak);
        }
        Commands::Check { samples, block } => {
            use revgp_crypto1::crypto1::validate_prng_nonce;

            let mut pn = open_pn532(&cli)?;
            let target = pn
                .in_list_passive_target()?
                .ok_or_else(|| Error::Protocol("no card found on antenna".into()))?;
            println!(
                "UID: {}",
                target
                    .uid
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>()
            );
            println!(
                "ATQA: {:02X}{:02X}  SAK: {:02X}",
                target.atqa[1], target.atqa[0], target.sak
            );
            let mut nonces = Vec::with_capacity(*samples);
            for _ in 0..*samples {
                nonces.push(read_plain_nonce(&mut pn, *block)?);
            }
            let weak = nonces
                .iter()
                .filter(|&&nonce| validate_prng_nonce(nonce))
                .count();
            print!("sampled tag nonces:");
            for nonce in &nonces {
                print!(" {nonce:08X}");
            }
            println!();
            let distances: Vec<i32> = nonces
                .windows(2)
                .map(|pair| revgp_crypto1::crypto1::nonce_distance(pair[0], pair[1]))
                .collect();
            if !distances.is_empty() {
                println!("consecutive nonce_distance: {distances:?}");
            }
            if weak > 0 {
                println!(
                    "PRNG check: WEAK ({weak}/{} deterministic nonce(s)) — card exposes a PRNG weakness",
                    nonces.len()
                );
            } else {
                println!(
                    "PRNG check: no weak deterministic nonce pattern detected ({}/{} samples)",
                    weak,
                    nonces.len()
                );
            }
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
            CryptoAction::Mfkey32Classic {
                uid,
                nt,
                nr0,
                ar0,
                nr1,
                ar1,
            } => {
                let key = revgp_crypto1::mfkey::mfkey32(
                    parse_hex_u32(uid)?,
                    parse_hex_u32(nt)?,
                    parse_hex_u32(nr0)?,
                    parse_hex_u32(ar0)?,
                    parse_hex_u32(nr1)?,
                    parse_hex_u32(ar1)?,
                )
                .ok_or_else(|| Error::Protocol("mfkey32: key not found".into()))?;
                println!("Found Key: [{key}]");
            }
            CryptoAction::Mfkey32v2 {
                uid,
                nt0,
                nr0,
                ar0,
                nt1,
                nr1,
                ar1,
            } => {
                let key = revgp_crypto1::mfkey::mfkey32v2(
                    parse_hex_u32(uid)?,
                    parse_hex_u32(nt0)?,
                    parse_hex_u32(nr0)?,
                    parse_hex_u32(ar0)?,
                    parse_hex_u32(nt1)?,
                    parse_hex_u32(nr1)?,
                    parse_hex_u32(ar1)?,
                )
                .ok_or_else(|| Error::Protocol("mfkey32v2: key not found".into()))?;
                println!("Found Key: [{key}]");
            }
            CryptoAction::Mfkey32nested {
                uid,
                nt,
                nt_enc,
                nr_enc,
                ar_enc,
            } => {
                let key = revgp_crypto1::mfkey::mfkey32nested(
                    parse_hex_u32(uid)?,
                    parse_hex_u32(nt)?,
                    parse_hex_u32(nt_enc)?,
                    parse_hex_u32(nr_enc)?,
                    parse_hex_u32(ar_enc)?,
                )
                .ok_or_else(|| Error::Protocol("mfkey32nested: key not found".into()))?;
                println!("Found Key: [{key}]");
            }
            CryptoAction::Mfkey64 {
                uid,
                nt,
                nr,
                ar,
                at,
            } => {
                let key = revgp_crypto1::mfkey::mfkey64(
                    parse_hex_u32(uid)?,
                    parse_hex_u32(nt)?,
                    parse_hex_u32(nr)?,
                    parse_hex_u32(ar)?,
                    parse_hex_u32(at)?,
                )
                .ok_or_else(|| Error::Protocol("mfkey64: key not found".into()))?;
                println!("Found Key: [{key}]");
            }
            CryptoAction::Darkside {
                uid,
                nt,
                par,
                ks,
                nr,
                ar,
            } => {
                let keys = revgp_crypto1::darkside::nonce2key(
                    parse_hex_u32(uid)?,
                    parse_hex_u32(nt)?,
                    parse_hex_u32(nr)?,
                    parse_hex_u32(ar)?,
                    parse_hex_u64(par)?,
                    parse_hex_u64(ks)?,
                );
                if keys.is_empty() {
                    return Err(Error::Protocol("darkside nonce2key: no key found".into()));
                }
                for key in keys {
                    println!("Found Key: [{key:012X}]");
                }
            }
            CryptoAction::Hardnested { file } => {
                use revgp_crypto1::hardnested::read_nonce_file;
                let nf = read_nonce_file(file).map_err(|e| Error::Protocol(e.to_string()))?;
                println!(
                    "cuid={:08X} block={} key_type={} nonces={}",
                    nf.cuid,
                    nf.block,
                    if nf.key_type == 0 { 'A' } else { 'B' },
                    nf.nonces.len()
                );
                let key = revgp_crypto1::hardnested::recover_from_nonces(nf.cuid, &nf.nonces)
                    .map_err(|e| Error::Protocol(e.to_string()))?
                    .ok_or_else(|| Error::Protocol("hardnested: key not found".into()))?;
                println!("Found Key: [{key}]");
            }
            CryptoAction::HardnestedCollect {
                known_key,
                known_key_type,
                known_block,
                target_key_type,
                target_block,
                count,
                out,
            } => {
                if *count == 0 || count % 2 != 0 {
                    return Err(Error::Protocol(
                        "hardnested-collect count must be a positive even number".into(),
                    ));
                }
                let key = parse_hex_u48(known_key)?;
                let mut pn = open_pn532(&cli)?;
                let target = pn
                    .in_list_passive_target()?
                    .ok_or_else(|| Error::Protocol("no card found on antenna".into()))?;
                let uid = target.uid_u32()?;
                println!(
                    "card UID: {}",
                    target
                        .uid
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>()
                );
                let started = Instant::now();
                let mut captures = Vec::with_capacity(*count);
                for index in 0..*count {
                    let capture = capture_nested_nonce(
                        &mut pn,
                        &target,
                        key,
                        (*known_key_type).into(),
                        *known_block,
                        (*target_key_type).into(),
                        *target_block,
                    )?
                    .ok_or_else(|| {
                        Error::Protocol(format!(
                            "nested auth failed after {index} nonce(s); wrong known key or card rejected nested auth"
                        ))
                    })?;
                    captures.push(capture);
                    let done = index + 1;
                    if done % 20 == 0 || done == *count {
                        let elapsed = started.elapsed();
                        println!(
                            "collected {done}/{} nonces in {:.2?} ({:.1} ms/nonce)",
                            *count,
                            elapsed,
                            elapsed.as_secs_f64() * 1000.0 / done as f64
                        );
                    }
                }
                let mut data = Vec::with_capacity(6 + captures.len() / 2 * 9);
                data.extend_from_slice(&uid.to_be_bytes());
                data.push(*target_block);
                data.push(KeyType::from(*target_key_type).flag());
                for pair in captures.chunks_exact(2) {
                    data.extend_from_slice(&pair[0].nonce_enc.to_be_bytes());
                    data.extend_from_slice(&pair[1].nonce_enc.to_be_bytes());
                    data.push(((pair[0].par_enc & 0x0f) << 4) | (pair[1].par_enc & 0x0f));
                }
                std::fs::write(out, &data)?;
                println!(
                    "saved {} nonces to {out}; run `revgp crypto hardnested {out}` to recover the key",
                    captures.len()
                );
            }
            CryptoAction::Combrute {
                uid,
                nt_enc,
                nt_par_err,
                nr_enc,
                ar_enc,
                ar_par_err,
                at_enc,
                at_par_err,
            } => {
                let input = revgp_crypto1::combrute::BruteForceInput {
                    uid: parse_hex_u32(uid)?,
                    nt_enc: parse_hex_u32(nt_enc)?,
                    nt_par_err: parse_hex_u16(nt_par_err)?,
                    nr_enc: parse_hex_u32(nr_enc)?,
                    ar_enc: parse_hex_u32(ar_enc)?,
                    ar_par_err: parse_hex_u16(ar_par_err)?,
                    at_enc: parse_hex_u32(at_enc)?,
                    at_par_err: parse_hex_u16(at_par_err)?,
                };
                let constraint = input.constraint();
                println!("uid:            {:08X}", input.uid);
                println!("nt encrypted:   {:08X}", input.nt_enc);
                println!("nt parity err:  {:04X}", input.nt_par_err);
                println!("nr encrypted:   {:08X}", input.nr_enc);
                println!("ar encrypted:   {:08X}", input.ar_enc);
                println!("ar parity err:  {:04X}", input.ar_par_err);
                println!("at encrypted:   {:08X}", input.at_enc);
                println!("at parity err:  {:04X}", input.at_par_err);
                println!(
                    "constraint:     {:04X} (10-bit filter {:010b})",
                    constraint,
                    constraint & 0x3ff
                );
                let started = Instant::now();
                let key = revgp_crypto1::combrute::recover_key(&input)
                    .ok_or_else(|| Error::Protocol("combrute: key not found".into()))?;
                println!("Found Key: [{}] ({:.2?})", key, started.elapsed());
            }
            CryptoAction::Prng { nonce } => {
                let mut parsed = Vec::new();
                for n in nonce {
                    let nt = parse_hex_u32(n)?;
                    parsed.push(nt);
                    let weak = revgp_crypto1::crypto1::validate_prng_nonce(nt);
                    println!(
                        "{nt:08X}: {} PRNG",
                        if weak { "WEAK (deterministic)" } else { "HARD" }
                    );
                }
                for pair in parsed.windows(2) {
                    let d = revgp_crypto1::crypto1::nonce_distance(pair[0], pair[1]);
                    println!("nonce_distance({:08X}, {:08X}) = {d}", pair[0], pair[1]);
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

fn parse_hex_u32(s: &str) -> Result<u32> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u32::from_str_radix(t, 16)
        .map_err(|_| Error::Protocol(format!("invalid 32-bit hex value: {s}")))
}

fn parse_hex_u16(s: &str) -> Result<u16> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(t, 16)
        .map_err(|_| Error::Protocol(format!("invalid 16-bit hex value: {s}")))
}

fn parse_hex_u64(s: &str) -> Result<u64> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16)
        .map_err(|_| Error::Protocol(format!("invalid 64-bit hex value: {s}")))
}

fn parse_hex_u48(s: &str) -> Result<u64> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if t.is_empty() || t.len() > 12 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Protocol(format!(
            "key must be 12 hex digits (48 bits): {s}"
        )));
    }
    u64::from_str_radix(t, 16)
        .map_err(|_| Error::Protocol(format!("invalid 48-bit hex key: {s}")))
}

fn open_transport(cli: &Cli) -> Result<Box<dyn Transport>> {
    let target = cli.device.as_deref().ok_or_else(|| {
        Error::Protocol("missing --device (serial path or BLE address/name)".into())
    })?;
    let kind = cli.transport.unwrap_or_else(|| infer_transport(target));

    match kind {
        TransportKind::Serial => Ok(Box::new(SerialTransport::open(
            target,
            SerialConfig {
                baud_rate: cli.baud,
                ..SerialConfig::default()
            },
        )?)),
        TransportKind::Ble => Ok(Box::new(BleTransport::connect(
            target,
            BleConfig::default(),
        )?)),
        TransportKind::Rfcomm => Err(Error::Unsupported("RFCOMM transport")),
    }
}

fn open_device(cli: &Cli) -> Result<Device<Box<dyn Transport>>> {
    let transport = open_transport(cli)?;
    let timeouts = DeviceTimeouts {
        response: Duration::from_millis(cli.timeout_ms),
        ..DeviceTimeouts::default()
    };
    Ok(Device::with_timeouts(transport, timeouts))
}

/// Open a PN532 reader session (switches the device to slot 9 reader mode).
fn open_pn532(cli: &Cli) -> Result<Pn532<Box<dyn Transport>>> {
    let transport = open_transport(cli)?;
    let mut device = Device::new(transport);
    if device.active_slot_setting()? != 9 {
        device.set_slot(Slot::new(9))?;
    }
    let transport = device.into_inner();
    let mut pn532 = Pn532::with_timeout(transport, Duration::from_millis(cli.timeout_ms.max(500)));
    pn532.init_reader()?;
    Ok(pn532)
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
