//! BLE GATT transparent-UART transport for RevGP devices.
//!
//! The RevGP BLE interface exposes service `0000ff00-...` with:
//! - `0000ff01-...`: notifications from device to host
//! - `0000ff02-...`: writes from host to device (also notifies on some units)

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use btleplug::api::{
    Central, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter,
    ValueNotification, WriteType,
};
use btleplug::platform::{Manager, Peripheral};
use futures::StreamExt;
use revgp_core::{Error, Result, Transport};
use tokio::sync::mpsc as tokio_mpsc;
use uuid::Uuid;

pub const DEFAULT_SERVICE_UUID: &str = "0000ff00-0000-1000-8000-00805f9b34fb";
pub const DEFAULT_RX_UUID: &str = "0000ff01-0000-1000-8000-00805f9b34fb";
pub const DEFAULT_TX_UUID: &str = "0000ff02-0000-1000-8000-00805f9b34fb";

/// BLE transport configuration.
#[derive(Debug, Clone)]
pub struct BleConfig {
    pub service_uuid: Uuid,
    pub rx_uuid: Uuid,
    pub tx_uuid: Uuid,
    /// Maximum time to scan for the target before giving up.
    pub scan_timeout: Duration,
    /// Maximum time to establish the BLE connection.
    pub connect_timeout: Duration,
    /// Maximum time for an individual GATT write.
    pub write_timeout: Duration,
    /// Maximum payload bytes per GATT write.
    pub write_chunk_size: usize,
}

impl Default for BleConfig {
    fn default() -> Self {
        Self {
            service_uuid: Uuid::parse_str(DEFAULT_SERVICE_UUID).expect("valid service UUID"),
            rx_uuid: Uuid::parse_str(DEFAULT_RX_UUID).expect("valid RX UUID"),
            tx_uuid: Uuid::parse_str(DEFAULT_TX_UUID).expect("valid TX UUID"),
            scan_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(5),
            write_chunk_size: 20,
        }
    }
}

struct WriteRequest {
    data: Vec<u8>,
    done: Sender<Result<()>>,
}

struct WorkerChannels {
    write_tx: Option<tokio_mpsc::UnboundedSender<WriteRequest>>,
    notify_rx: Receiver<Vec<u8>>,
    connected: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// A [`Transport`] backed by a BLE GATT transparent-UART bridge.
///
/// Internally a dedicated thread owns the async BLE stack, while the public
/// API remains synchronous and identical to the serial transport.
pub struct BleTransport {
    channels: WorkerChannels,
    pending: VecDeque<u8>,
}

impl BleTransport {
    /// Connect to a peripheral by Bluetooth address or advertised name.
    pub fn connect(target: &str, config: BleConfig) -> Result<Self> {
        let (write_tx, mut write_rx) = tokio_mpsc::unbounded_channel::<WriteRequest>();
        let (notify_tx, notify_rx) = mpsc::channel::<Vec<u8>>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<()>>();
        let connected = Arc::new(AtomicBool::new(false));
        let connected_thread = Arc::clone(&connected);
        let ready_timeout = config
            .scan_timeout
            .saturating_add(config.connect_timeout)
            .saturating_add(Duration::from_secs(5));
        let worker_config = config.clone();

        let target = target.to_owned();
        let thread = thread::Builder::new()
            .name("revgp-ble".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        let _ = ready_tx.send(Err(Error::Transport(format!(
                            "failed to create BLE runtime: {err}"
                        ))));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let setup = open_peripheral(&target, &worker_config).await;
                    let (peripheral, rx_char, tx_char, write_type, mut notifications) = match setup
                    {
                        Ok(value) => value,
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                            return;
                        }
                    };

                    connected_thread.store(true, Ordering::SeqCst);
                    if ready_tx.send(Ok(())).is_err() {
                        return;
                    }

                    let rx_uuid = rx_char.uuid;
                    loop {
                        tokio::select! {
                            request = write_rx.recv() => {
                                let Some(request) = request else {
                                    break;
                                };
                                let result = write_chunks(
                                    &peripheral,
                                    &tx_char,
                                    write_type,
                                    &request.data,
                                    &worker_config,
                                ).await;
                                if result.is_err() {
                                    connected_thread.store(false, Ordering::SeqCst);
                                }
                                let _ = request.done.send(result);
                            }
                            notification = notifications.next() => {
                                let Some(notification) = notification else {
                                    break;
                                };
                                if notification.uuid == rx_uuid && !notification.value.is_empty() {
                                    let _ = notify_tx.send(notification.value);
                                }
                            }
                        }
                    }
                    connected_thread.store(false, Ordering::SeqCst);
                    let _ = peripheral.disconnect().await;
                });
            })
            .map_err(|err| Error::Transport(format!("failed to spawn BLE worker: {err}")))?;

        let ready = ready_rx.recv_timeout(ready_timeout);

        match ready {
            Ok(Ok(())) => Ok(Self {
                channels: WorkerChannels {
                    write_tx: Some(write_tx),
                    notify_rx,
                    connected,
                    thread: Some(thread),
                },
                pending: VecDeque::new(),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                drop(write_tx);
                let _ = thread.join();
                Err(Error::Transport("BLE setup timed out".into()))
            }
        }
    }
}

impl Transport for BleTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if !self.is_connected() {
            return Err(Error::NotConnected);
        }
        let Some(write_tx) = self.channels.write_tx.as_ref() else {
            return Err(Error::NotConnected);
        };

        let (done_tx, done_rx) = mpsc::channel();
        write_tx
            .send(WriteRequest {
                data: data.to_vec(),
                done: done_tx,
            })
            .map_err(|_| Error::NotConnected)?;

        match done_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(result) => result,
            Err(_) => Err(Error::Timeout),
        }
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.pending.is_empty() {
            let deadline = Instant::now() + timeout;
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(0);
                }
                match self.channels.notify_rx.recv_timeout(deadline - now) {
                    Ok(chunk) => {
                        if !chunk.is_empty() {
                            self.pending.extend(chunk);
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => return Ok(0),
                    Err(RecvTimeoutError::Disconnected) => {
                        self.channels.connected.store(false, Ordering::SeqCst);
                        return Err(Error::NotConnected);
                    }
                }
            }
        }

        let count = buf.len().min(self.pending.len());
        for slot in buf.iter_mut().take(count) {
            if let Some(byte) = self.pending.pop_front() {
                *slot = byte;
            }
        }
        Ok(count)
    }

    fn is_connected(&self) -> bool {
        self.channels.connected.load(Ordering::SeqCst)
    }
}

impl Drop for BleTransport {
    fn drop(&mut self) {
        self.channels.connected.store(false, Ordering::SeqCst);
        self.channels.write_tx.take();
        if let Some(thread) = self.channels.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn open_peripheral(
    target: &str,
    config: &BleConfig,
) -> Result<(
    Peripheral,
    Characteristic,
    Characteristic,
    WriteType,
    std::pin::Pin<Box<dyn futures::Stream<Item = ValueNotification> + Send>>,
)> {
    let manager = Manager::new()
        .await
        .map_err(|err| Error::Transport(format!("failed to open BLE manager: {err}")))?;
    let adapters = manager
        .adapters()
        .await
        .map_err(|err| Error::Transport(format!("failed to list BLE adapters: {err}")))?;
    let adapter = adapters
        .into_iter()
        .next()
        .ok_or_else(|| Error::Transport("no Bluetooth adapter available".into()))?;

    let mut peripheral = find_peripheral(&adapter, target).await?;
    if peripheral.is_none() {
        adapter
            .start_scan(ScanFilter::default())
            .await
            .map_err(|err| Error::Transport(format!("failed to start BLE scan: {err}")))?;
        let scan_deadline = tokio::time::Instant::now() + config.scan_timeout;
        while tokio::time::Instant::now() < scan_deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
            peripheral = find_peripheral(&adapter, target).await?;
            if peripheral.is_some() {
                break;
            }
        }
        let _ = adapter.stop_scan().await;
    }
    let peripheral = peripheral.ok_or_else(|| {
        Error::Transport(format!(
            "BLE device {target:?} not found within {:?}",
            config.scan_timeout
        ))
    })?;

    if !peripheral
        .is_connected()
        .await
        .map_err(|err| Error::Transport(format!("failed to query BLE connection: {err}")))?
    {
        peripheral
            .connect_with_timeout(config.connect_timeout)
            .await
            .map_err(|err| Error::Transport(format!("failed to connect BLE device: {err}")))?;
    }

    peripheral
        .discover_services_with_timeout(Duration::from_secs(5))
        .await
        .map_err(|err| Error::Transport(format!("failed to discover BLE services: {err}")))?;

    let characteristics = peripheral.characteristics();
    let rx_char = characteristics
        .iter()
        .find(|characteristic| {
            characteristic.uuid == config.rx_uuid
                && characteristic.service_uuid == config.service_uuid
                && characteristic.properties.contains(CharPropFlags::NOTIFY)
        })
        .cloned()
        .ok_or_else(|| {
            Error::Transport(format!(
                "BLE notify characteristic {} not found",
                config.rx_uuid
            ))
        })?;
    let tx_char = characteristics
        .iter()
        .find(|characteristic| {
            characteristic.uuid == config.tx_uuid
                && characteristic.service_uuid == config.service_uuid
                && (characteristic
                    .properties
                    .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
                    || characteristic.properties.contains(CharPropFlags::WRITE))
        })
        .cloned()
        .ok_or_else(|| {
            Error::Transport(format!(
                "BLE write characteristic {} not found",
                config.tx_uuid
            ))
        })?;

    let write_type = if tx_char
        .properties
        .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
    {
        WriteType::WithoutResponse
    } else {
        WriteType::WithResponse
    };

    let notifications = peripheral
        .notifications()
        .await
        .map_err(|err| Error::Transport(format!("failed to open BLE notifications: {err}")))?;
    peripheral
        .subscribe(&rx_char)
        .await
        .map_err(|err| Error::Transport(format!("failed to subscribe BLE notifications: {err}")))?;

    Ok((peripheral, rx_char, tx_char, write_type, notifications))
}

async fn find_peripheral(
    adapter: &btleplug::platform::Adapter,
    target: &str,
) -> Result<Option<Peripheral>> {
    let peripherals = adapter
        .peripherals()
        .await
        .map_err(|err| Error::Transport(format!("failed to list BLE peripherals: {err}")))?;
    for peripheral in peripherals {
        if peripheral
            .address()
            .to_string()
            .eq_ignore_ascii_case(target)
        {
            return Ok(Some(peripheral));
        }
        if let Ok(Some(properties)) = peripheral.properties().await {
            let name_matches = properties
                .local_name
                .as_deref()
                .is_some_and(|name| name == target)
                || properties
                    .advertisement_name
                    .as_deref()
                    .is_some_and(|name| name == target);
            if name_matches {
                return Ok(Some(peripheral));
            }
        }
    }
    Ok(None)
}

async fn write_chunks(
    peripheral: &Peripheral,
    tx_char: &Characteristic,
    write_type: WriteType,
    data: &[u8],
    config: &BleConfig,
) -> Result<()> {
    let chunk_size = config.write_chunk_size.max(1);
    for chunk in data.chunks(chunk_size) {
        tokio::time::timeout(
            config.write_timeout,
            peripheral.write(tx_char, chunk, write_type),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|err| Error::Transport(format!("BLE write failed: {err}")))?;
        // Give the UART bridge a tiny moment between chunks when splitting.
        if data.len() > chunk_size {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    Ok(())
}
