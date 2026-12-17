# revgp

Cross-platform open-source host program for **ChameleonMini RevGP / PCR Panda V2.0 / pcr532**, written in Rust.

> Status: workspace skeleton / work in progress.

## Workspace layout

| Crate | Description |
|---|---|
| `crates/revgp-core` | Protocol commands, transport abstraction, detection data parser |
| `crates/revgp-crypto1` | Crypto1 primitives and offline key recovery (mfkey32, ...) |
| `crates/revgp-cli` | Command-line interface (`revgp`) |

A desktop GUI crate (`eframe`) can be added later as an additional workspace member.

## Planned features

- Transports: USB serial, classic Bluetooth RFCOMM/SPP, BLE GATT transparent UART
- Slot/group selection, UID setting
- Card dump upload/download (XMODEM)
- Detection data download/clear/parse
- Crypto1 attacks: mfkey32, darkside, nested, hardnested (incremental)
- Optional cross-platform desktop GUI

## Build

```sh
cargo build
cargo test
```

## License

GPL-3.0-only. See `LICENSE`.
