# revgp

Cross-platform open-source host program for **ChameleonMini RevGP / PCR Panda V2.0 / pcr532**, written in Rust.

> Status: protocol core, BLE/serial transports, XMODEM dump/detection transfer, PN532 reader bridge, and offline Crypto1 attack suite are working. CLI supports `info`, slot/group queries and updates, UID updates, raw commands, card PRNG checking, detection download/clear, dump download/upload, hardnested nonce collection, and offline key recovery (`mfkey32`, `mfkey32v2`, `mfkey32nested`, `mfkey64`, darkside `nonce2key`, and hardnested).

## Workspace layout

| Crate | Description |
|---|---|
| `crates/revgp-core` | Transport-agnostic protocol commands, response parser, device session, XMODEM, detection data parser |
| `crates/revgp-transport-serial` | USB serial / UART transport (8N1, default 115200 baud) |
| `crates/revgp-transport-ble` | BLE GATT transparent-UART transport (`ff00/ff01/ff02`) |
| `crates/revgp-crypto1` | Crypto1 primitives, PRNG helpers and offline key recovery (mfkey*, darkside, hardnested) |
| `crates/revgp-pn532` | PN532 UART framing, register/bit-level transceives, MIFARE Classic auth and nested nonce capture |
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
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D uid
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D identify
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D raw 'UIDSIZE?'

# PN532 reader bridge (slot 9 / PN532_ONLINE_READER)
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D check --samples 16

# Collect nested-auth nonces for the hardnested solver using a known sector key
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D crypto hardnested-collect \
    --known-key FFFFFFFFFFFF --known-block 0 --known-key-type A \
    --target-block 4 --target-key-type A --count 300 --out nonces.bin

# XMODEM transfers
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D detect get detect.bin
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D detect clear
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D dump get dump.bin --size 4096
cargo run -p revgp-cli -- --device D7:5F:36:B7:F9:5D dump put dump.bin

# Offline Crypto1 key recovery from a detection capture (mfkey32v2 groups)
cargo run -p revgp-cli -- crypto mfkey32 detect.bin

# Individual offline attacks (hex arguments, 0x optional)
cargo run -p revgp-cli -- crypto mfkey32-classic <uid> <nt> <nr0> <ar0> <nr1> <ar1>
cargo run -p revgp-cli -- crypto mfkey32v2 <uid> <nt0> <nr0> <ar0> <nt1> <nr1> <ar1>
cargo run -p revgp-cli -- crypto mfkey32nested <uid> <nt> <nt_enc> <nr_enc> <ar_enc>
cargo run -p revgp-cli -- crypto mfkey64 <uid> <nt> <nr> <ar> <at>
cargo run -p revgp-cli -- crypto darkside <uid> <nt> <par_info> <ks_info> [--nr N] [--ar A]
cargo run -p revgp-cli -- crypto hardnested nonces.bin
# PCR532/APK -X 22 "nobugcard" combrute solver (offline encrypted auth transcript)
cargo run -p revgp-cli -- crypto combrute <uid> <nt_enc> <nt_par_err> <nr_enc> <ar_enc> <ar_par_err> <at_enc> <at_par_err>
cargo run -p revgp-cli -- crypto prng <nt1> [nt2 ...]
```

## Crypto1 attacks implemented

| Attack | Module | Notes |
|---|---|---|
| mfkey32 (classic) | `mfkey::mfkey32` | two reader responses, same tag nonce |
| mfkey32v2 / Moebius | `mfkey::mfkey32v2` | two reader responses, different tag nonces; also drives `crypto mfkey32 <detect.bin>` |
| mfkey32nested | `mfkey::mfkey32nested` | known-plaintext-nT nested scenario |
| mfkey64 | `mfkey::mfkey64` | one complete authentication (`lfsr_recovery64`) |
| darkside nonce2key | `darkside::nonce2key` | common-prefix recovery from NACK parity/keystream |
| hardnested | `hardnested::*` | ciphertext-only, PM3 `nonces.bin` input, bitsliced multi-core brute force |
| combrute nonce brute force | `combrute::recover_key` | port of PCR532/APK `combrute` (`libmfoc.so`): enumerates weak-PRNG tag nonces (`hi << 16 \| suc(hi,16)`), filters with parity/encrypted-word constraints, then recovers via `lfsr_recovery64`; multi-core via `rayon` |
| PRNG checks | `crypto1::validate_prng_nonce`, `nonce_distance` | weak/hard nonce detection |

The hardnested solver loads the Proxmark3 bitflip tables bundled in
`crates/revgp-crypto1/resources/hardnested_tables.pack`, performs the bitflip
and sum-property filtering in parallel with `rayon`, and runs a 64-way
bitsliced Crypto1 brute force across candidate buckets. It is memory hungry
(about 2.5 GiB peak) and CPU heavy, matching the reference implementation's
design; on a 16-core machine the included 2969-nonce synthetic end-to-end test
completes in roughly 6 seconds.

## Planned features

- Real serial / BLE transports (working; RFCOMM/SPP still TODO)
- Slot/group selection, UID setting (working)
- Device PN532 reader mode: card PRNG check and hardnested nonce acquisition (working)
- Card dump upload/download via XMODEM (working; upload not yet live-tested)
- Detection data download/clear/parse via XMODEM (working)
- On-device RF collection for active nested/darkside/hardnested nonce
  acquisition (offline solvers are ready; current RevGP text protocol only
  exposes emulation/sniffing/detection commands)
- Optional cross-platform desktop GUI

## Build and test

```sh
cargo build
cargo test
# Heavy synthetic hardnested end-to-end simulation (2969 nonces, recovers key)
cargo test -p revgp-crypto1 --release hardnested::solver::tests::synthetic -- --ignored
```

## License

GPL-3.0-only. See `LICENSE`.
