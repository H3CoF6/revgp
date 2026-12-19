# RevGP / ChameleonMini text protocol notes

Derived from the PCR532 Android app (`com.pcr532.leon`) and verified against a
`PcrGP_V2.0(BLE)` device (firmware `ChameleonMini RevGP`, compiled Nov 4 2022).

## Transports

All supported transports carry the same CRLF-terminated text protocol.

| Transport | Settings / endpoints |
|---|---|
| USB serial | 8N1, no flow control, 115200 baud |
| BLE GATT | Service `0000ff00-0000-1000-8000-00805f9b34fb` |
| BLE RX (device -> host) | `0000ff01-0000-1000-8000-00805f9b34fb` (`notify`/`read`) |
| BLE TX (host -> device) | `0000ff02-0000-1000-8000-00805f9b34fb` (`write`/`write-without-response`) |

Commands are ASCII lines terminated with `\r\n`.

## Response format

```text
<code>:<header>\r\n
[data line 1\r\n]
[data line 2\r\n]
```

Example:

```text
101:OK WITH TEXT\r\n
ChameleonMini RevGP compiled at Nov  4 2022 16:11:55 using RISC-V with GCC. Genuine authorized. Copyright RFIDFANS.COM.\r\n
```

Status codes (from `ChameleonRespSet`):

| Code | Meaning |
|---:|---|
| 100 | `OK` |
| 101 | `OK WITH TEXT` |
| 110 | `WAITING FOR MODEM` (XMODEM transfer) |
| 120 | `FALSE` |
| 121 | `TRUE` |
| 200 | `UNKNOWN COMMAND` |
| 201 | `INVALID COMMAND USAGE` |
| 202 | `INVALID PARAMETER` |
| 203 | `TIMEOUT` |

## Commands

Commands known from the Android app (`ChameleonCMDStr.revgCMDMap`):

| Command | Meaning |
|---|---|
| `PCRPANDA?` | Firmware/version info |
| `HELP` | Help |
| `SETTING?` / `SETTING=<n>` | Query/select active slot |
| `groups?` / `groups=<n>` | Query/select slot group |
| `UID?` / `UID=<hex>` | Query/set UID field |
| `CONFIG?` / `CONFIG=<mode>` | Query/set emulation mode |
| `GDMMODE?` / `GDMMODE=<n>` | Query/set GDM mode |
| `SAKMODE?` / `SAKMODE=<value>` | Query/set SAK mode |
| `UIDMODE?` / `UIDMODE=<value>` | Query/set UID mode |
| `FIREWALLMODE?` / `FIREWALLMODE=<value>` | Query/set firewall mode |
| `AUTOCHANGEMODE?` / `AUTOCHANGEMODE=<value>` | Query/set auto-change mode |
| `THRESHOLD?` / `THRESHOLD=<value>` | Query/set quick mode threshold |
| `historymode?` / `historymode=<value>` | Query/set history mode |
| `MEMSIZE?` | Slot memory size |
| `UIDSIZE?` | UID size |
| `RSSI?` | RSSI/voltage |
| `LBUTTON?` / `LBUTTON=<value>` | Query/set left button action |
| `LBUTTON_LONG?` / `RBUTTON_LONG?` | Query long-press actions |
| `PCRDETECTION?` | Download detection data (XMODEM) |
| `PCRDETECTION=0` | Clear detection log |
| `PCRCLEAR` | Clear active slot |
| `DOWNLOAD` | Download dump (XMODEM) |
| `PCRUPLOAD` | Upload dump (XMODEM) |
| `KEYDOWNLOAD` / `KEYUPLOAD` | Download/upload keys (XMODEM) |
| `STORE` | Store slot data |
| `RESET` | Reset device |
| `IDENTIFY` | Identify physical card on antenna; returns `ATQA:\t<hex>`, `UID:\t<hex>`, `SAK:\t<hex>` lines |

### Verified queries

Observed against the test unit:

| Command | Response body |
|---|---|
| `PCRPANDA?` | `ChameleonMini RevGP compiled at Nov  4 2022 16:11:55 using RISC-V with GCC. Genuine authorized. Copyright RFIDFANS.COM.` |
| `SETTING?` | `9` |
| `groups?` | `2` |
| `UIDSIZE?` | `255` |
| `MEMSIZE?` | `0` |
| `RSSI?` | empty body |

## XMODEM transfers

After commands such as `DOWNLOAD`, `PCRUPLOAD`, `PCRDETECTION?`, and key
transfers, the device replies with `110:WAITING FOR MODEM` and switches to
XMODEM. The Android client uses the classic **128-byte checksum** variant
(not XMODEM-CRC):

- Receiver starts the transfer by sending `NAK` (0x15).
- Frame: `SOH` (0x01), block number (starts at 1), `~block`, 128 data bytes,
  1-byte checksum (wrapping sum of the 128 data bytes).
- Receiver replies `ACK` (0x06) per valid frame, `NAK` on errors/timeouts, and
  `ACK` to `EOT` (0x04).
- Sender pads the final block with `0xFF`.
- APK transfer sequences:
  - dump download: `DOWNLOAD` -> XMODEM receive
  - upload: `GDMMODE=0` -> `PCRUPLOAD` -> XMODEM send -> `GDMMODE=0` -> `STORE`
  - detection download: `PCRDETECTION?` -> XMODEM receive
  - key download/upload: `KEYDOWNLOAD` / `KEYUPLOAD` -> XMODEM

The number of bytes delivered is whatever the device sends before `EOT`
(e.g. 768 bytes for a 29-record detection log), not necessarily 4096.

## Detection packet format

Verified against `DetectionResult.processResult` and a live capture from the
test unit:

- `u16` total packet length, little-endian, including the 2-byte header.
- Repeated units:
  - `magic`: `0xC0`
  - `len_unit`: payload length (live capture used `22`: 18 meaningful bytes +
    4 zero padding bytes)
  - payload:
    - `type`: `0x60` (key A) or `0x61` (key B)
    - `block`: MIFARE block number
    - `uid`: 4-byte big-endian
    - `nt`, `nr`, `ar`: 4-byte big-endian each
    - trailing padding (`len_unit - 18` bytes)

The remaining bytes after the declared packet length are XMODEM padding and
should be ignored by the parser.

## Notes

- A response may be split across multiple BLE notifications. Read until the
  line transfer has been idle for a short period.
- The local CH340 adapter currently fails probe on newer kernels with
  `failed to read break control: -121`; this is a host driver issue, not a
  protocol issue.

## PN532 online reader mode (slot 9)

Selecting slot `9` puts the device into `PN532_ONLINE_READER` mode. In this
mode the device bridges raw PN532 UART frames instead of the text protocol:

- Host sends the 16-byte wakeup sequence `55 55 00 ... 00`, then sleeps ~100 ms.
- Frames are `00 00 FF LEN LCS D4 CMD ... DCS 00`; the device replies with an
  ACK frame `00 00 FF 00 FF 00` followed by a `D5` response frame.
- Commands used by the CLI: `GetFirmwareVersion` (0x02), `ReadRegister` (0x06),
  `WriteRegister` (0x08), `SAMConfiguration` (0x14), `RFConfiguration` (0x32),
  `InCommunicateThru` (0x42) and `InListPassiveTarget` (0x4A).
- For raw MIFARE Classic auth, clear the Tx/RxMode auto-CRC bit (bit 7 of
  registers `0x6302`/`0x6303`) and send the command with its own CRC_A.
- Bit-level transceives (needed to capture response parity bits) set bit 4 of
  `0x630D`, program `0x633D` to the number of valid bits in the final byte,
  and use the libnfc 9-bit data+parity packing for `InCommunicateThru`.

