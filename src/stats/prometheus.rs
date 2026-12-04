//! Render a [`StatsSnapshot`] in the Prometheus text exposition format.
use super::{ChannelStats, Histogram, StatsSnapshot, Summary};
use std::{collections::BTreeMap, fmt::Write};

const PREFIX: &str = "helium_gateway";

pub fn render(s: &StatsSnapshot) -> String {
    let mut w = Writer::default();

    w.gauge("uptime_seconds", "Seconds since the gateway started")
        .value(s.uptime_secs);

    // Packet forwarder
    let fwd = &s.forwarder;
    w.gauge(
        "forwarder_connected",
        "Whether a packet forwarder is connected",
    )
    .value(fwd.connected as u8);
    w.counter("forwarder_connects_total", "Packet forwarder connects")
        .value(fwd.connects);
    w.counter(
        "forwarder_disconnects_total",
        "Packet forwarder disconnects",
    )
    .value(fwd.disconnects);
    w.counter(
        "forwarder_udp_parse_errors_total",
        "Unparseable UDP frames from the packet forwarder",
    )
    .value(fwd.udp_parse_errors);
    w.counter(
        "forwarder_stat_reports_total",
        "Stat reports received from the packet forwarder",
    )
    .value(fwd.stat_reports);
    w.counter(
        "forwarder_rx_packets_total",
        "Radio packets reported by the packet forwarder",
    )
    .label("status", "received", fwd.rx_received)
    .label("status", "crc_ok", fwd.rx_ok)
    .label("status", "forwarded", fwd.rx_forwarded);
    w.counter(
        "rx_crc_failures_total",
        "Radio packets received with an invalid CRC, including those the packet forwarder dropped",
    )
    .value(s.crc_failures());
    w.counter(
        "forwarder_tx_packets_total",
        "Downlink packets reported by the packet forwarder",
    )
    .label("status", "requested", fwd.tx_requested)
    .label("status", "emitted", fwd.tx_emitted);
    if let Some(last) = &fwd.last_stat {
        if let Some(ackr) = last.ackr {
            w.gauge(
                "forwarder_ack_ratio_percent",
                "Percentage of upstream datagrams acknowledged in the last stat interval",
            )
            .value(ackr);
        }
        if let Some(temp) = last.temp {
            w.gauge(
                "forwarder_temperature_celsius",
                "Concentrator temperature from the last stat report",
            )
            .value(temp);
        }
    }

    // Uplinks
    let up = &s.uplink;
    w.counter(
        "rx_packets_total",
        "Radio packets received from the packet forwarder by decode status",
    )
    .label("status", "ok", up.received)
    .label("status", "crc_fail", up.crc_fail)
    .label("status", "crc_disabled", up.crc_disabled)
    .label("status", "invalid_datarate", up.invalid_datarate)
    .label("status", "decode_error", up.decode_errors);
    w.counter("uplinks_total", "Received packets by handling outcome")
        .label("outcome", "forwarded", up.forwarded)
        .label("outcome", "ignored_no_region", up.ignored_no_region)
        .label("outcome", "ignored_non_uplink", up.ignored_non_uplink)
        .label("outcome", "potential_beacon", up.potential_beacons);
    w.counter(
        "uplink_payload_bytes_total",
        "PHY payload bytes of received packets",
    )
    .value(up.payload_bytes);
    w.counter(
        "rx_packets_by_mtype_total",
        "Received packets by LoRaWAN message type",
    )
    .labels("mtype", &up.by_mtype);
    w.counter(
        "uplinks_by_net_id_total",
        "Received data uplinks by LoRaWAN NetID",
    )
    .labels("net_id", &up.by_net_id);
    if let Some(ts) = up.last_received_at {
        w.gauge(
            "last_uplink_timestamp_seconds",
            "Unix time of the last received packet",
        )
        .value(ts);
    }

    // RF
    w.histogram(
        "rx_rssi_dbm",
        "RSSI of received packets",
        &s.rf.rssi_histogram,
    );
    w.histogram("rx_snr_db", "SNR of received packets", &s.rf.snr_histogram);
    summary_gauges(
        &mut w,
        "rx_rssi",
        "dbm",
        "RSSI of received packets",
        &s.rf.rssi,
    );
    summary_gauges(&mut w, "rx_snr", "db", "SNR of received packets", &s.rf.snr);
    channel_metrics(&mut w, "datarate", &s.rf.by_datarate);
    channel_metrics(&mut w, "frequency_hz", &s.rf.by_frequency);

    // Downlinks
    let dl = &s.downlink;
    w.counter("downlinks_total", "Downlinks by outcome")
        .label("outcome", "requested", dl.requested)
        .label("outcome", "rx1_sent", dl.rx1_sent)
        .label("outcome", "rx2_sent", dl.rx2_sent)
        .label("outcome", "failed", dl.failed)
        .label("outcome", "dropped", dl.dropped);
    w.counter(
        "downlinks_power_adjusted_total",
        "Downlinks transmitted at a lower power than requested",
    )
    .value(dl.power_adjusted);
    w.counter(
        "downlink_errors_total",
        "Downlink transmit errors reported by the packet forwarder",
    )
    .labels("error", &dl.errors);
    w.counter(
        "downlink_payload_bytes_total",
        "PHY payload bytes of transmitted downlinks",
    )
    .value(dl.payload_bytes);
    w.counter(
        "downlinks_by_datarate_total",
        "Transmitted downlinks by data rate",
    )
    .labels("datarate", &dl.by_datarate);
    w.counter(
        "downlinks_by_frequency_total",
        "Transmitted downlinks by frequency",
    )
    .labels("frequency_hz", &dl.by_frequency);

    // Packet router
    let r = &s.router;
    w.gauge(
        "router_connected",
        "Whether the packet router session is up",
    )
    .value(r.connected as u8);
    w.gauge(
        "router_queue_length",
        "Uplinks queued for the packet router",
    )
    .value(r.queue_len);
    w.counter("router_uplinks_total", "Packet router uplinks by outcome")
        .label("outcome", "queued", r.uplinks_queued)
        .label("outcome", "sent", r.uplinks_sent)
        .label("outcome", "send_error", r.uplink_send_errors)
        .label("outcome", "dropped_queue_full", r.uplinks_dropped)
        .label("outcome", "expired", r.uplinks_expired);
    w.counter(
        "router_downlinks_received_total",
        "Downlinks received from the packet router",
    )
    .value(r.downlinks_received);
    w.counter(
        "router_session_offers_total",
        "Session offers received from the packet router",
    )
    .value(r.session_offers);
    w.counter(
        "router_reconnects_total",
        "Packet router reconnect attempts",
    )
    .label("result", "attempt", r.reconnects)
    .label("result", "failure", r.reconnect_failures);
    w.counter("router_disconnects_total", "Packet router disconnects")
        .value(r.disconnects);
    summary_gauges(
        &mut w,
        "router_hold_time",
        "milliseconds",
        "Time uplinks were queued before delivery",
        &r.hold_time_ms,
    );

    // Proof of coverage
    let poc = &s.poc;
    w.gauge("poc_connected", "Whether the PoC ingest session is up")
        .value(poc.connected as u8);
    w.counter("poc_beacons_total", "PoC beacons by outcome")
        .label("outcome", "transmitted", poc.beacons_transmitted)
        .label("outcome", "tx_failed", poc.beacon_tx_failures)
        .label("outcome", "report_submitted", poc.beacon_reports_submitted)
        .label("outcome", "report_failed", poc.beacon_report_failures);
    w.counter("poc_witnesses_total", "PoC witnesses by outcome")
        .label("outcome", "received", poc.witnesses_received)
        .label("outcome", "duplicate", poc.witnesses_duplicate)
        .label("outcome", "submitted", poc.witnesses_submitted)
        .label("outcome", "failed", poc.witness_failures);
    if let Some(power) = poc.last_beacon_tx_power {
        w.gauge(
            "poc_beacon_tx_power_dbm",
            "Conducted power of the last transmitted beacon",
        )
        .value(power);
    }

    w.out
}

fn summary_gauges(w: &mut Writer, name: &str, unit: &str, help: &str, summary: &Summary) {
    let stats = [
        ("min", summary.min),
        ("max", summary.max),
        ("mean", summary.mean),
        ("last", summary.last),
    ];
    if summary.count == 0 {
        return;
    }
    let mut metric = w.gauge(&format!("{name}_summary_{unit}"), help);
    for (stat, value) in stats {
        if let Some(value) = value {
            metric = metric.label("stat", stat, value);
        }
    }
}

fn channel_metrics(w: &mut Writer, label: &str, map: &BTreeMap<String, ChannelStats>) {
    if map.is_empty() {
        return;
    }
    let packets: BTreeMap<_, _> = map.iter().map(|(k, v)| (k.clone(), v.packets)).collect();
    let rssi: BTreeMap<_, _> = map.iter().map(|(k, v)| (k.clone(), v.rssi_mean)).collect();
    let snr: BTreeMap<_, _> = map.iter().map(|(k, v)| (k.clone(), v.snr_mean)).collect();
    let short = label.trim_end_matches("_hz");
    w.counter(
        &format!("rx_packets_by_{short}_total"),
        &format!("Received packets by {short}"),
    )
    .labels(label, &packets);
    w.gauge(
        &format!("rx_rssi_mean_by_{short}_dbm"),
        &format!("Mean RSSI of received packets by {short}"),
    )
    .labels(label, &rssi);
    w.gauge(
        &format!("rx_snr_mean_by_{short}_db"),
        &format!("Mean SNR of received packets by {short}"),
    )
    .labels(label, &snr);
}

#[derive(Default)]
struct Writer {
    out: String,
}

struct Metric<'a> {
    w: &'a mut Writer,
    name: String,
}

impl Writer {
    fn header(&mut self, name: &str, help: &str, kind: &str) -> Metric<'_> {
        let name = format!("{PREFIX}_{name}");
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
        Metric { w: self, name }
    }

    fn counter(&mut self, name: &str, help: &str) -> Metric<'_> {
        self.header(name, help, "counter")
    }

    fn gauge(&mut self, name: &str, help: &str) -> Metric<'_> {
        self.header(name, help, "gauge")
    }

    fn histogram(&mut self, name: &str, help: &str, h: &Histogram) {
        let metric = self.header(name, help, "histogram");
        let name = metric.name;
        let mut cumulative = 0;
        for (bound, count) in h.bounds.iter().zip(&h.counts) {
            cumulative += count;
            let _ = writeln!(self.out, "{name}_bucket{{le=\"{bound}\"}} {cumulative}");
        }
        let _ = writeln!(self.out, "{name}_bucket{{le=\"+Inf\"}} {}", h.count);
        let _ = writeln!(self.out, "{name}_sum {}", h.sum);
        let _ = writeln!(self.out, "{name}_count {}", h.count);
    }
}

impl Metric<'_> {
    fn value<V: std::fmt::Display>(self, value: V) {
        let _ = writeln!(self.w.out, "{} {value}", self.name);
    }

    fn label<V: std::fmt::Display>(self, key: &str, label: &str, value: V) -> Self {
        let _ = writeln!(
            self.w.out,
            "{}{{{key}=\"{}\"}} {value}",
            self.name,
            escape(label)
        );
        self
    }

    fn labels<V: std::fmt::Display>(mut self, key: &str, map: &BTreeMap<String, V>) -> Self {
        for (label, value) in map {
            self = self.label(key, label, value);
        }
        self
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn renders_histogram_cumulative() {
        let mut snapshot = StatsSnapshot::default();
        snapshot.rf.rssi_histogram = Histogram::new(&[-100.0, -50.0]);
        snapshot.rf.rssi_histogram.record(-120.0);
        snapshot.rf.rssi_histogram.record(-70.0);
        snapshot.rf.rssi_histogram.record(-10.0);
        let out = render(&snapshot);
        assert!(out.contains("helium_gateway_rx_rssi_dbm_bucket{le=\"-100\"} 1\n"));
        assert!(out.contains("helium_gateway_rx_rssi_dbm_bucket{le=\"-50\"} 2\n"));
        assert!(out.contains("helium_gateway_rx_rssi_dbm_bucket{le=\"+Inf\"} 3\n"));
        assert!(out.contains("helium_gateway_rx_rssi_dbm_count 3\n"));
    }

    #[test]
    fn renders_labels() {
        let mut snapshot = StatsSnapshot::default();
        snapshot.uplink.by_mtype.insert("join_request".into(), 3);
        snapshot.uplink.received = 5;
        let out = render(&snapshot);
        assert!(
            out.contains("helium_gateway_rx_packets_by_mtype_total{mtype=\"join_request\"} 3\n")
        );
        assert!(out.contains("helium_gateway_rx_packets_total{status=\"ok\"} 5\n"));
    }
}
