# revgp

Cross-platform open-source host program for **ChameleonMini RevGP / PCR Panda V2.0 / pcr532**, written in Rust.

> Status: protocol core, BLE/serial transports, XMODEM dump/detection transfer, and offline Crypto1 key recovery (mfkey32v2) are working. CLI supports `info`, slot/group queries and updates, UID updates, raw commands, detection download/clear, dump download/upload, and `crypto mfkey32 <detect.bin>`.

## Workspace layout

| Crate | Description |
|---|---|
| `crates/revgp-core` | Transport-agnostic protocol commands, response parser, device session, XMODEM, detection data parser |
| `crates/revgp-transport-serial` | USB serial / UART transport (8N1, default 115200 baud) |
| `crates/revgp-transport-ble` | BLE GATT transparent-UART transport (`ff00/ff01/ff02`) |
| `crates/revgp-crypto1` | Crypto1 primitives and offline key recovery (mfkey32, ...) |
| `crates/revgp-cli` | Command-line interface (`revgp`) |

The upper layers only depend on `revgp_core::Transport`; serial and BLE are
interchangeable transport implementations behind that trait. A desktop GUI
crate (`eframe`) can be added later without touching the transports or
protocol layer.

## Usage

```sh
# BLE (address or advertised device name)
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D info
cargo run -p revgp-cli -- --device 'PcrGP_V2.0(BLE)' info

# Serial (once the host serial driver exposes /dev/ttyUSB0)
cargo run -p revgp-cli -- --device /dev/ttyUSB0 --baud 115200 info

# Read-only queries
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D slot
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D raw 'UIDSIZE?'

# XMODEM transfers
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D detect get detect.bin
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D detect clear
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D dump get dump.bin --size 4096
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D dump put dump.bin

# Offline Crypto1 key recovery from a detection capture
cargo run -p revgp-cli -- crypto mfkey32 detect.bin
```

## Planned features

- Real serial / BLE transports (working; RFCOMM/SPP still TODO)
- Slot/group selection, UID setting (working)
- Card dump upload/download via XMODEM (working; upload not yet live-tested)
- Detection data download/clear/parse via XMODEM (working)
- Crypto1 attacks: mfkey32v2 (working, offline from detection data), darkside, nested, hardnested (incremental)
- Optional cross-platform desktop GUI

## Build and test

```sh
cargo build
cargo test
```

## License

GPL-3.0-only. See `LICENSE`.
