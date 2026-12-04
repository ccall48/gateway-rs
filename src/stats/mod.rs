//! LoRaWAN, RF and service statistics for the gateway.
//!
//! A single process-wide [`Stats`] registry is updated by the gateway, packet
//! router and beaconer as packets flow through the system. A consistent
//! [`StatsSnapshot`] can be taken at any time and is exposed over HTTP in both
//! JSON (`/stats`) and Prometheus text (`/metrics`) form by [`server`], and
//! fetched from the command line with `helium_gateway stats`.
//!
//! The registry is global (rather than passed to each component) so that
//! recording a statistic never requires changing the public constructors of
//! the gateway components.

use crate::{packet::datarate, PacketUp};
use lorawan::{MType, PHYPayloadFrame};
use semtech_udp::{pull_resp::TxPk, push_data::Stat};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub mod prometheus;
pub mod server;

/// Maximum number of distinct keys kept in any labelled breakdown (frequency,
/// NetID, etc). Further keys are aggregated under [`OTHER_KEY`] to bound
/// memory and metric cardinality.
pub const MAX_KEYS: usize = 64;
pub const OTHER_KEY: &str = "other";

/// RSSI histogram bucket upper bounds in dBm.
pub const RSSI_BUCKETS: &[f64] = &[
    -130.0, -125.0, -120.0, -115.0, -110.0, -105.0, -100.0, -95.0, -90.0, -80.0, -70.0, -60.0,
    -50.0, -40.0,
];
/// SNR histogram bucket upper bounds in dB.
pub const SNR_BUCKETS: &[f64] = &[
    -20.0, -17.5, -15.0, -12.5, -10.0, -7.5, -5.0, -2.5, 0.0, 2.5, 5.0, 7.5, 10.0, 15.0,
];

static STATS: OnceLock<Stats> = OnceLock::new();

/// Returns the process-wide statistics registry.
pub fn stats() -> &'static Stats {
    STATS.get_or_init(Stats::new)
}

pub struct Stats {
    started: Instant,
    inner: Mutex<StatsSnapshot>,
}

impl Stats {
    fn new() -> Self {
        let snapshot = StatsSnapshot {
            started_at: unix_now(),
            rf: RfStats {
                rssi_histogram: Histogram::new(RSSI_BUCKETS),
                snr_histogram: Histogram::new(SNR_BUCKETS),
                ..Default::default()
            },
            ..Default::default()
        };
        Self {
            started: Instant::now(),
            inner: Mutex::new(snapshot),
        }
    }

    /// Apply an arbitrary update to the statistics.
    pub fn update<F: FnOnce(&mut StatsSnapshot)>(&self, f: F) {
        // A poisoned lock only means a panic happened mid-update; counters are
        // still usable so keep going rather than propagating the panic.
        let mut guard = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        f(&mut guard)
    }

    /// Returns a point-in-time copy of all statistics.
    pub fn snapshot(&self) -> StatsSnapshot {
        let mut snapshot = self
            .inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        snapshot.uptime_secs = self.started.elapsed().as_secs();
        snapshot
    }

    /// Record the gateway's identity.
    pub fn set_gateway_info(&self, key: &crate::PublicKey) {
        use angry_purple_tiger::AnimalName;
        let key = key.to_string();
        let name = key
            .parse::<AnimalName>()
            .map(|name| name.to_string())
            .unwrap_or_default();
        let version = crate::settings::version().to_string();
        self.update(|s| {
            s.gateway.key = key;
            s.gateway.name = name;
            s.gateway.version = version;
        })
    }

    /// Record the gateway's current region.
    pub fn set_region(&self, region: &crate::RegionParams) {
        let region = (!region.is_unknown()).then(|| region.region.to_string());
        self.update(|s| s.gateway.region = region)
    }

    /// Record a received radio packet with a valid CRC and data rate.
    pub fn record_rx(&self, packet: &PacketUp) {
        let mtype = PacketUp::parse_header(packet.payload())
            .map(|header| mtype_label(header.mtype()))
            .unwrap_or("invalid");
        let net_id = PacketUp::parse_frame(lorawan::Direction::Uplink, packet.payload())
            .ok()
            .and_then(|frame| match frame {
                PHYPayloadFrame::MACPayload(payload) => Some(net_id(payload.dev_addr())),
                _ => None,
            });
        let rssi = packet.rssi as f64;
        let snr = packet.snr as f64;
        let datarate = format!("{:?}", packet.datarate());
        let frequency = packet.frequency.to_string();
        let payload_len = packet.payload().len() as u64;

        self.update(|s| {
            s.uplink.received += 1;
            s.uplink.payload_bytes += payload_len;
            s.uplink.last_received_at = Some(unix_now());
            increment(&mut s.uplink.by_mtype, mtype);
            if let Some(net_id) = net_id {
                increment(&mut s.uplink.by_net_id, &format!("{net_id:06X}"));
            }
            s.rf.rssi.record(rssi);
            s.rf.snr.record(snr);
            s.rf.rssi_histogram.record(rssi);
            s.rf.snr_histogram.record(snr);
            channel_entry(&mut s.rf.by_datarate, &datarate).record(rssi, snr);
            channel_entry(&mut s.rf.by_frequency, &frequency).record(rssi, snr);
        })
    }

    /// Record a periodic `stat` report from the packet forwarder.
    pub fn record_forwarder_stat(&self, stat: &Stat) {
        self.update(|s| {
            let fwd = &mut s.forwarder;
            fwd.stat_reports += 1;
            fwd.rx_received += stat.rxnb;
            fwd.rx_ok += stat.rxok;
            fwd.rx_forwarded += stat.rxfw;
            fwd.tx_requested += stat.dwnb;
            fwd.tx_emitted += stat.txnb;
            fwd.last_stat = Some(ForwarderStatReport {
                received_at: unix_now(),
                time: stat.time.clone(),
                rxnb: stat.rxnb,
                rxok: stat.rxok,
                rxfw: stat.rxfw,
                ackr: stat.ackr,
                dwnb: stat.dwnb,
                txnb: stat.txnb,
                temp: stat.temp,
                lati: stat.lati,
                long: stat.long,
                alti: stat.alti,
            });
        })
    }

    /// Record a downlink that the packet forwarder accepted for transmission.
    pub fn record_downlink_sent(&self, window: DownlinkWindow, txpk: &TxPk) {
        let datarate = datarate::to_proto(txpk.datr)
            .map(|dr| format!("{dr:?}"))
            .unwrap_or_else(|_| txpk.datr.to_string());
        let frequency = crate::packet::to_hz(txpk.freq).to_string();
        let payload_len = txpk.data.len() as u64;
        self.update(|s| {
            let dl = &mut s.downlink;
            match window {
                DownlinkWindow::Rx1 => dl.rx1_sent += 1,
                DownlinkWindow::Rx2 => dl.rx2_sent += 1,
            }
            dl.payload_bytes += payload_len;
            dl.last_sent_at = Some(unix_now());
            increment(&mut dl.by_datarate, &datarate);
            increment(&mut dl.by_frequency, &frequency);
        })
    }

    /// Record a downlink transmit error, keyed by a short error label.
    pub fn record_downlink_error(&self, error: &str) {
        self.update(|s| increment(&mut s.downlink.errors, error))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum DownlinkWindow {
    Rx1,
    Rx2,
}

/// A short, stable label for a semtech downlink error used as a metric label.
pub fn downlink_error_label(err: &semtech_udp::server_runtime::Error) -> &'static str {
    use semtech_udp::{server_runtime::Error, tx_ack::Error as Ack};
    match err {
        Error::Ack(ack) => match ack {
            Ack::TooLate => "too_late",
            Ack::TooEarly => "too_early",
            Ack::CollisionPacket => "collision_packet",
            Ack::CollisionBeacon => "collision_beacon",
            Ack::InvalidTransmitFrequency => "invalid_tx_frequency",
            Ack::InvalidTransmitPower(_) => "invalid_tx_power",
            Ack::AdjustedTransmitPower(_, _) => "adjusted_tx_power",
            Ack::GpsUnlocked => "gps_unlocked",
            Ack::SendLBT => "lbt",
            Ack::SendFail => "send_fail",
        },
        Error::SendTimeout => "timeout",
        Error::UnknownMac => "unknown_mac",
        _ => "other",
    }
}

impl StatsSnapshot {
    /// Packets received with an invalid CRC.
    ///
    /// Most packet forwarders drop CRC failures rather than forwarding them,
    /// so `uplink.crc_fail` alone undercounts. The forwarder's own `rxnb` and
    /// `rxok` totals include every packet, and also cover any CRC failures it
    /// did forward, so the larger of the two counts is used.
    pub fn crc_failures(&self) -> u64 {
        let fwd = &self.forwarder;
        fwd.rx_received
            .saturating_sub(fwd.rx_ok)
            .max(self.uplink.crc_fail)
    }
}

/// Complete set of gateway statistics at a point in time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsSnapshot {
    /// Seconds since the gateway process started
    pub uptime_secs: u64,
    /// Unix timestamp (seconds) the gateway process started
    pub started_at: u64,
    #[serde(default)]
    pub gateway: GatewayInfo,
    pub forwarder: ForwarderStats,
    pub uplink: UplinkStats,
    pub rf: RfStats,
    pub downlink: DownlinkStats,
    pub router: RouterStats,
    pub poc: PocStats,
}

/// Identity of the gateway the statistics belong to.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayInfo {
    /// Firmware (gateway-rs) version
    pub version: String,
    /// Gateway public key (b58)
    pub key: String,
    /// Human readable (animal) name derived from the public key
    pub name: String,
    /// Current LoRaWAN region, or None while unknown
    pub region: Option<String>,
}

/// Statistics about the semtech UDP packet forwarder connection, including the
/// forwarder's own periodic `stat` reports.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForwarderStats {
    pub connected: bool,
    pub mac: Option<String>,
    pub connects: u64,
    pub disconnects: u64,
    /// UDP frames from the forwarder that could not be parsed
    pub udp_parse_errors: u64,
    /// Number of `stat` reports received from the forwarder
    pub stat_reports: u64,
    /// Sum of `rxnb`: radio packets received by the concentrator
    pub rx_received: u64,
    /// Sum of `rxok`: radio packets received with a valid CRC
    pub rx_ok: u64,
    /// Sum of `rxfw`: radio packets forwarded to the gateway
    pub rx_forwarded: u64,
    /// Sum of `dwnb`: downlinks received by the forwarder
    pub tx_requested: u64,
    /// Sum of `txnb`: packets emitted by the concentrator
    pub tx_emitted: u64,
    pub last_stat: Option<ForwarderStatReport>,
}

/// The most recent `stat` report from the packet forwarder.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForwarderStatReport {
    pub received_at: u64,
    pub time: String,
    pub rxnb: u64,
    pub rxok: u64,
    pub rxfw: u64,
    /// Percentage of upstream datagrams acknowledged
    pub ackr: Option<f64>,
    pub dwnb: u64,
    pub txnb: u64,
    /// Concentrator temperature in °C, when reported
    pub temp: Option<f64>,
    pub lati: Option<f64>,
    pub long: Option<f64>,
    pub alti: Option<i64>,
}

/// Received packet statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UplinkStats {
    /// Packets received with a valid CRC and supported data rate
    pub received: u64,
    pub crc_fail: u64,
    pub crc_disabled: u64,
    pub invalid_datarate: u64,
    pub decode_errors: u64,
    /// LoRaWAN uplinks handed to the packet router
    pub forwarded: u64,
    /// Uplinks dropped because the gateway region is not yet known
    pub ignored_no_region: u64,
    /// Valid packets that are not LoRaWAN uplinks (e.g. join accepts)
    pub ignored_non_uplink: u64,
    /// Packets that look like PoC beacons from other gateways
    pub potential_beacons: u64,
    pub payload_bytes: u64,
    pub last_received_at: Option<u64>,
    /// Received packets by LoRaWAN message type
    pub by_mtype: BTreeMap<String, u64>,
    /// Data uplinks by LoRaWAN NetID (hex) derived from the DevAddr
    pub by_net_id: BTreeMap<String, u64>,
}

/// Radio signal statistics for received packets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RfStats {
    /// RSSI in dBm
    pub rssi: Summary,
    /// SNR in dB
    pub snr: Summary,
    pub rssi_histogram: Histogram,
    pub snr_histogram: Histogram,
    /// Packets and mean signal by data rate
    pub by_datarate: BTreeMap<String, ChannelStats>,
    /// Packets and mean signal by frequency in Hz
    pub by_frequency: BTreeMap<String, ChannelStats>,
}

/// Downlink transmit statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DownlinkStats {
    /// Downlinks received from the packet router for transmission
    pub requested: u64,
    pub rx1_sent: u64,
    pub rx2_sent: u64,
    /// Downlinks that could not be transmitted in any window
    pub failed: u64,
    /// Downlinks dropped before transmission (e.g. unknown region/tx power)
    pub dropped: u64,
    pub payload_bytes: u64,
    pub last_sent_at: Option<u64>,
    /// Downlinks transmitted, but at a lower power than requested. These are
    /// counted as sent and are not transmit errors.
    #[serde(default)]
    pub power_adjusted: u64,
    /// Transmit errors reported by the packet forwarder, by error
    pub errors: BTreeMap<String, u64>,
    pub by_datarate: BTreeMap<String, u64>,
    pub by_frequency: BTreeMap<String, u64>,
}

/// Packet router (LNS uplink delivery) statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouterStats {
    pub connected: bool,
    /// Uplinks currently queued for delivery
    pub queue_len: u64,
    pub uplinks_queued: u64,
    pub uplinks_sent: u64,
    pub uplink_send_errors: u64,
    /// Uplinks dropped because the queue was full
    pub uplinks_dropped: u64,
    /// Uplinks discarded because they were held too long
    pub uplinks_expired: u64,
    /// Time uplinks spent queued before delivery, in milliseconds
    pub hold_time_ms: Summary,
    pub downlinks_received: u64,
    pub session_offers: u64,
    pub reconnects: u64,
    pub reconnect_failures: u64,
    pub disconnects: u64,
}

/// Proof-of-coverage statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PocStats {
    pub connected: bool,
    pub beacons_transmitted: u64,
    pub beacon_tx_failures: u64,
    /// Conducted power of the most recent transmitted beacon in dBm
    pub last_beacon_tx_power: Option<i32>,
    pub last_beacon_at: Option<u64>,
    pub beacon_reports_submitted: u64,
    pub beacon_report_failures: u64,
    /// Beacons from other gateways received for witnessing
    pub witnesses_received: u64,
    pub witnesses_duplicate: u64,
    pub witnesses_submitted: u64,
    pub witness_failures: u64,
    pub last_witness_at: Option<u64>,
}

/// Running count/min/max/mean/last summary of a value.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub count: u64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub mean: Option<f64>,
    pub last: Option<f64>,
    #[serde(skip)]
    sum: f64,
}

impl Summary {
    pub fn record(&mut self, value: f64) {
        self.count += 1;
        self.sum += value;
        self.min = Some(self.min.map_or(value, |min| min.min(value)));
        self.max = Some(self.max.map_or(value, |max| max.max(value)));
        self.mean = Some(self.sum / self.count as f64);
        self.last = Some(value);
    }

    pub fn sum(&self) -> f64 {
        self.sum
    }
}

/// Fixed bucket histogram. `counts[i]` holds values `<= bounds[i]` (and
/// greater than the previous bound); the final entry holds values above the
/// last bound.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Histogram {
    pub bounds: Vec<f64>,
    pub counts: Vec<u64>,
    pub sum: f64,
    pub count: u64,
}

impl Histogram {
    pub fn new(bounds: &[f64]) -> Self {
        Self {
            bounds: bounds.to_vec(),
            counts: vec![0; bounds.len() + 1],
            sum: 0.0,
            count: 0,
        }
    }

    pub fn record(&mut self, value: f64) {
        let idx = self
            .bounds
            .iter()
            .position(|bound| value <= *bound)
            .unwrap_or(self.bounds.len());
        if let Some(count) = self.counts.get_mut(idx) {
            *count += 1;
        }
        self.sum += value;
        self.count += 1;
    }
}

/// Packet count and mean signal quality for a channel or data rate.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelStats {
    pub packets: u64,
    pub rssi_mean: f64,
    pub snr_mean: f64,
    #[serde(skip)]
    rssi_sum: f64,
    #[serde(skip)]
    snr_sum: f64,
}

impl ChannelStats {
    fn record(&mut self, rssi: f64, snr: f64) {
        self.packets += 1;
        self.rssi_sum += rssi;
        self.snr_sum += snr;
        self.rssi_mean = self.rssi_sum / self.packets as f64;
        self.snr_mean = self.snr_sum / self.packets as f64;
    }
}

/// Returns the bounded map key to use for `key`, folding new keys into
/// [`OTHER_KEY`] once the map is full.
fn bounded_key<V>(map: &BTreeMap<String, V>, key: &str) -> String {
    if map.contains_key(key) || map.len() < MAX_KEYS {
        key.to_string()
    } else {
        OTHER_KEY.to_string()
    }
}

fn increment(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(bounded_key(map, key)).or_default() += 1;
}

fn channel_entry<'a>(
    map: &'a mut BTreeMap<String, ChannelStats>,
    key: &str,
) -> &'a mut ChannelStats {
    map.entry(bounded_key(map, key)).or_default()
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn mtype_label(mtype: MType) -> &'static str {
    match mtype {
        MType::JoinRequest => "join_request",
        MType::JoinAccept => "join_accept",
        MType::UnconfirmedUp => "unconfirmed_up",
        MType::UnconfirmedDown => "unconfirmed_down",
        MType::ConfirmedUp => "confirmed_up",
        MType::ConfirmedDown => "confirmed_down",
        MType::Proprietary => "proprietary",
        MType::Invalid(_) => "invalid",
    }
}

/// Derive the 24 bit LoRaWAN NetID from a DevAddr.
///
/// The DevAddr type is given by the number of leading 1 bits (0..=7), which
/// also determines the width of the NwkID that follows the type prefix (see
/// the LoRaWAN Backend Interfaces specification). The NetID is the 3 bit type
/// followed by the NwkID in the low bits.
pub fn net_id(dev_addr: u32) -> u32 {
    const NWK_ID_BITS: [u32; 8] = [6, 6, 9, 11, 12, 13, 15, 17];
    let addr_type = dev_addr.leading_ones().min(7);
    let prefix_len = addr_type + 1;
    let nwk_id_bits = NWK_ID_BITS[addr_type as usize];
    let nwk_id = (dev_addr >> (32 - prefix_len - nwk_id_bits)) & ((1 << nwk_id_bits) - 1);
    (addr_type << 21) | nwk_id
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn crc_failures() {
        let mut snap = StatsSnapshot::default();
        // Forwarder dropped CRC failures; the gateway never saw them
        snap.forwarder.rx_received = 28_674;
        snap.forwarder.rx_ok = 11_214;
        assert_eq!(17_460, snap.crc_failures());
        // No forwarder stat reports yet: fall back to the gateway's count
        snap.forwarder = ForwarderStats::default();
        snap.uplink.crc_fail = 3;
        assert_eq!(3, snap.crc_failures());
    }

    #[test]
    fn net_id_from_dev_addr() {
        // Helium legacy NetID 0x000024 (type 0)
        assert_eq!(net_id(0x4800_0800), 0x00_0024);
        // Helium NetID 0x00003C (type 0)
        assert_eq!(net_id(0x7800_0000), 0x00_003C);
        // Helium NetID 0x60002D (type 3): prefix 1110, nwkid 0x2D (11 bits)
        assert_eq!(net_id(0xE05A_0000), 0x60_002D);
        // Helium NetID 0xC00053 (type 6): prefix 1111110, nwkid 0x53 (15 bits)
        assert_eq!(net_id(0xFC01_4C00), 0xC0_0053);
    }

    #[test]
    fn histogram_buckets() {
        let mut h = Histogram::new(&[-100.0, -50.0]);
        h.record(-120.0);
        h.record(-100.0);
        h.record(-70.0);
        h.record(-10.0);
        assert_eq!(h.counts, vec![2, 1, 1]);
        assert_eq!(h.count, 4);
    }

    #[test]
    fn summary() {
        let mut s = Summary::default();
        s.record(-100.0);
        s.record(-80.0);
        assert_eq!(s.count, 2);
        assert_eq!(s.min, Some(-100.0));
        assert_eq!(s.max, Some(-80.0));
        assert_eq!(s.mean, Some(-90.0));
        assert_eq!(s.last, Some(-80.0));
    }

    #[test]
    fn bounded_keys() {
        let mut map = BTreeMap::new();
        for i in 0..MAX_KEYS + 10 {
            increment(&mut map, &i.to_string());
        }
        assert_eq!(map.len(), MAX_KEYS + 1);
        assert_eq!(map.get(OTHER_KEY), Some(&10));
    }
}
