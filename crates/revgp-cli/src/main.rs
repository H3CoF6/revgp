use clap::{Parser, Subcommand, ValueEnum};
use revgp_core::{Error, Result};

#[derive(Debug, Parser)]
#[command(
    name = "revgp",
    version,
    about = "Cross-platform host tool for RevGP devices"
)]
struct Cli {
    /// Serial path (e.g. /dev/ttyUSB0, COM3), RFCOMM address, or BLE address.
    #[arg(short, long, global = true)]
    device: Option<String>,

    /// Transport backend; inferred from --device when omitted.
    #[arg(long, value_enum, global = true)]
    transport: Option<TransportKind>,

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
    /// Select the active slot or slot group.
    Slot {
        /// Slot number.
        slot: Option<u8>,
        /// Slot group number.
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
    /// Offline Crypto1 recovery utilities.
    Crypto {
        #[command(subcommand)]
        action: CryptoAction,
    },
}

#[derive(Debug, Subcommand)]
enum DumpAction {
    /// Download the dump from the active slot.
    Get { file: String },
    /// Upload a dump to the active slot.
    Put { file: String },
}

#[derive(Debug, Subcommand)]
enum DetectAction {
    /// Download detection data.
    Get { file: String },
    /// Clear detection data in the active slot.
    Clear,
    /// Clear detection data in all slots.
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
    match cli.command {
        Commands::Info => Err(Error::Unsupported("info command")),
        Commands::Slot { .. } => Err(Error::Unsupported("slot command")),
        Commands::Uid { .. } => Err(Error::Unsupported("uid command")),
        Commands::Dump { action } => match action {
            DumpAction::Get { .. } => Err(Error::Unsupported("dump get command")),
            DumpAction::Put { .. } => Err(Error::Unsupported("dump put command")),
        },
        Commands::Detect { action } => match action {
            DetectAction::Get { .. } => Err(Error::Unsupported("detect get command")),
            DetectAction::Clear => Err(Error::Unsupported("detect clear command")),
            DetectAction::ClearAll => Err(Error::Unsupported("detect clear-all command")),
        },
        Commands::Crypto { action } => match action {
            CryptoAction::Mfkey32 { .. } => Err(Error::Unsupported("crypto mfkey32 command")),
        },
    }
}
