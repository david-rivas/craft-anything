//! BACnet MS/TP buses through a USB to RS-485 adapter. `packets_mstp_listen` never sends a byte.
//! `packets_mstp_who_is` joins the token ring at an address the person picks, broadcasts one
//! Who-Is and passes the token on; it reads and writes no controller property.

use super::native_common::{params_json, spec};
use super::static_input::builder;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_bacnet::mstp::{Frame, FrameType, MAX_MASTER, Receiver, WhoIsStation};
use craft_anything_bacnet::{Message, decode_npdu};
use craft_anything_evidence::{Authority, Confidence, Coverage, Limitation, Subject, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Baud rates ASHRAE 135 allows on MS/TP.
const BAUD_RATES: [u32; 6] = [9600, 19200, 38400, 57600, 76800, 115_200];
const MAX_SECONDS: u32 = 120;
/// Bytes kept from one listen; 115200 baud for 120 s is under 1.4 MiB.
const MAX_BYTES: usize = 4 << 20;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "packets_serial_ports_list",
            "List serial ports",
            "List the serial ports this computer has now (COM ports on Windows, /dev/tty* on Linux and macOS), for example a USB to RS-485 adapter to pass to packets_mstp_listen.",
            "See which serial ports and USB adapters are plugged in.",
            Toolset::Formats,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<PortsParams>,
            packets_serial_ports_list,
        ),
        spec(
            "packets_mstp_listen",
            "Listen to a BACnet MS/TP bus",
            "Listen to a BACnet MS/TP (RS-485) bus through a serial port for up to 120 seconds without sending anything. Reports the MS/TP addresses heard passing the token or polling (masters), the stations that sent data, frame counts by type, CRC errors (many errors usually mean a wrong baud rate or swapped A/B wires), and the devices that announced themselves with I-Am (device instance, MS/TP address, vendor id). Never transmits, so it cannot disturb the bus or change a controller; it does not discover devices that stay silent while it listens.",
            "Hear which building controllers are talking on an RS-485 wire.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<ListenParams>,
            packets_mstp_listen,
        ),
        spec(
            "packets_mstp_who_is",
            "Ask who is on a BACnet MS/TP bus",
            "Join a BACnet MS/TP bus as a master at a free address (mac, 0 to 127) through a serial port, broadcast one Who-Is when handed the token, and collect the I-Am answers for up to 120 seconds. It listens for 3 seconds first and sends nothing if another station already uses mac. It sends only poll replies, the one Who-Is and token passes (to the next master it heard, so no station drops out of the ring), and reads or writes no controller property. The existing master must poll mac: pick an address just above it, below its highest master address.",
            "Ask every building controller on an RS-485 wire to say who it is.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<WhoIsParams>,
            packets_mstp_who_is,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortsParams {}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenParams {
    /// Serial port, for example COM5 or /dev/ttyUSB0 (see packets_serial_ports_list).
    pub port: String,
    /// Bus speed: 9600, 19200, 38400, 57600, 76800 or 115200. Must match the controllers.
    pub baud: u32,
    /// How long to listen, 1 to 120 seconds (default 10).
    #[serde(default = "default_seconds")]
    pub seconds: u32,
}

fn default_seconds() -> u32 {
    10
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WhoIsParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Bus speed: 9600, 19200, 38400, 57600, 76800 or 115200. Must match the controllers.
    pub baud: u32,
    /// Our MS/TP address, 0 to 127. Must be free on the bus.
    pub mac: u8,
    /// How long to stay on the bus, 5 to 120 seconds (default 20).
    #[serde(default = "default_who_is_seconds")]
    pub seconds: u32,
    /// Lowest device instance to ask for (with high); every device when both are omitted.
    #[serde(default)]
    pub low: Option<u32>,
    /// Highest device instance to ask for (with low).
    #[serde(default)]
    pub high: Option<u32>,
}

fn default_who_is_seconds() -> u32 {
    20
}

/// What was heard on the bus.
#[derive(Default)]
struct Tally {
    bytes: usize,
    frames: u64,
    by_type: BTreeMap<String, u64>,
    masters: BTreeSet<u8>,
    senders: BTreeSet<u8>,
    devices: BTreeMap<u32, Value>,
    undecoded: u64,
}

impl Tally {
    fn add(&mut self, f: &Frame) {
        self.frames += 1;
        let kind = serde_json::to_value(f.frame_type).ok().map(|v| v.to_string().trim_matches('"').to_string()).unwrap_or_default();
        *self.by_type.entry(kind).or_default() += 1;
        if matches!(f.frame_type, FrameType::Token | FrameType::PollForMaster) {
            self.masters.insert(f.source);
        }
        if f.frame_type.carries_npdu() {
            self.senders.insert(f.source);
            match decode_npdu(&f.data) {
                Ok(Message::IAm(i)) => {
                    self.devices.insert(
                        i.device.instance,
                        json!({"device_instance": i.device.instance, "mstp_address": f.source, "vendor_id": i.vendor_id, "max_apdu": i.max_apdu}),
                    );
                }
                Ok(_) => {}
                Err(_) => self.undecoded += 1,
            }
        }
    }

    fn result(&self, errors: craft_anything_bacnet::mstp::Errors) -> Value {
        json!({
            "bytes": self.bytes,
            "frames": self.frames,
            "frames_by_type": self.by_type,
            "masters": self.masters,
            "data_senders": self.senders,
            "devices": self.devices.values().collect::<Vec<_>>(),
            "undecoded_data_frames": self.undecoded,
            "errors": errors,
        })
    }

    fn wiring_limits(&self, errors: craft_anything_bacnet::mstp::Errors, lims: &mut Vec<Limitation>) {
        let crc_errors = errors.header_crc + errors.data_crc;
        if self.bytes == 0 {
            lims.push(Limitation::new(
                "no_bytes",
                "No bytes arrived. Check the wiring, that the adapter is set to RS-485 2-wire with echo off, and that the bus is powered.",
            ));
        } else if self.frames == 0 || crc_errors > self.frames {
            lims.push(Limitation::new(
                "likely_wrong_settings",
                "Bytes arrived but few or no good frames: the baud rate is probably wrong, or the A and B wires are swapped.",
            ));
        }
        if self.bytes >= MAX_BYTES {
            lims.push(Limitation::new("byte_cap", "Stopped early at the 4 MiB limit."));
        }
        if errors.too_long > 0 {
            lims.push(Limitation::new(
                "oversized_frames",
                "Some frames were longer than standard MS/TP allows and were skipped (extended frames are not read yet).",
            ));
        }
    }
}

fn check_baud(baud: u32) -> Result<(), ToolError> {
    if BAUD_RATES.contains(&baud) {
        Ok(())
    } else {
        Err(ToolError::invalid(format!("{baud} is not an MS/TP baud rate")).with_remediation("Use 9600, 19200, 38400, 57600, 76800 or 115200."))
    }
}

fn open_error(port: &str, e: std::io::Error) -> ToolError {
    ToolError::io(port, e).with_remediation("Check the port name with packets_serial_ports_list and that no other program has it open.")
}

fn port_subject(name: &str) -> Subject {
    Subject { kind: "serial_port".into(), sha256: None, name: Some(name.into()) }
}

fn packets_serial_ports_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PortsParams = parse_params(params)?;
    let ports: Vec<String> =
        craft_anything_platform::serial::ports().map_err(|e| ToolError::io("listing serial ports", e))?.iter().map(|p| p.display().to_string()).collect();
    let summary = match ports.len() {
        0 => "No serial ports found. Plug in the USB adapter and check its driver is installed.".to_string(),
        n => format!("{n} serial port(s): {}.", ports.join(", ")),
    };
    let e = builder(ctx, "packets_serial_ports_list", port_subject("this computer"), params_json(&p))
        .result(json!({"ports": ports}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .coverage(Coverage::complete(ports.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn packets_mstp_listen(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListenParams = parse_params(params)?;
    check_baud(p.baud)?;
    if !(1..=MAX_SECONDS).contains(&p.seconds) {
        return Err(ToolError::invalid(format!("seconds must be 1 to {MAX_SECONDS}")));
    }
    let port = craft_anything_platform::serial::Listener::open(&p.port, p.baud, Duration::from_millis(200)).map_err(|e| open_error(&p.port, e))?;
    ctx.report(None, format!("Listening on {} at {} baud for {} s", p.port, p.baud, p.seconds));

    let mut rx = Receiver::new();
    let mut buf = [0u8; 512];
    let mut t = Tally::default();
    let deadline = Instant::now() + Duration::from_secs(u64::from(p.seconds));
    while Instant::now() < deadline && t.bytes < MAX_BYTES {
        ctx.cancel.check()?;
        let n = port.read(&mut buf).map_err(|e| ToolError::io(&p.port, e))?;
        t.bytes += n;
        for f in rx.push(buf.get(..n).unwrap_or(&[])) {
            t.add(&f);
        }
    }

    let errors = rx.errors;
    let mut lims = vec![Limitation::new(
        "listen_only",
        "Nothing was sent, so only devices that spoke while listening appear; a device announces itself (I-Am) only when another station asks or it restarts. packets_mstp_who_is asks.",
    )];
    t.wiring_limits(errors, &mut lims);
    let summary = format!(
        "Heard {} frame(s) from {} master(s) in {} s at {} baud; {} device(s) announced themselves; {} CRC error(s).",
        t.frames,
        t.masters.len(),
        p.seconds,
        p.baud,
        t.devices.len(),
        errors.header_crc + errors.data_crc
    );
    let mut result = t.result(errors);
    result["port"] = json!(p.port);
    result["baud"] = json!(p.baud);
    result["seconds"] = json!(p.seconds);
    let e = builder(ctx, "packets_mstp_listen", port_subject(&p.port), params_json(&p))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(t.frames))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn packets_mstp_who_is(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WhoIsParams = parse_params(params)?;
    check_baud(p.baud)?;
    if !(5..=MAX_SECONDS).contains(&p.seconds) {
        return Err(ToolError::invalid(format!("seconds must be 5 to {MAX_SECONDS}")));
    }
    if p.mac > MAX_MASTER {
        return Err(ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}")));
    }
    let range = match (p.low, p.high) {
        (None, None) => None,
        (Some(l), Some(h)) => Some((l, h)),
        _ => return Err(ToolError::invalid("give both low and high, or neither")),
    };
    let npdu = craft_anything_bacnet::who_is_npdu(range).map_err(|e| ToolError::invalid(format!("device range: {e}")))?;
    let mut station = WhoIsStation::new(p.mac, npdu).ok_or_else(|| ToolError::invalid("mac or range out of bounds"))?;
    // A short wait per read, so a poll or the token is answered quickly.
    let port = craft_anything_platform::serial::Port::open(&p.port, p.baud, Duration::from_millis(5)).map_err(|e| open_error(&p.port, e))?;
    ctx.report(None, format!("Listening on {} for 3 s before joining at address {}", p.port, p.mac));

    let mut rx = Receiver::new();
    let mut buf = [0u8; 512];
    let mut t = Tally::default();
    let start = Instant::now();
    let arm_at = start + Duration::from_secs(3);
    let deadline = start + Duration::from_secs(u64::from(p.seconds));
    let mut armed = false;
    // The first frames and any on our address, for diagnosing a bus that behaves unexpectedly.
    let mut trace: Vec<Value> = Vec::new();
    let mut on_our_address: Vec<Value> = Vec::new();
    while Instant::now() < deadline && t.bytes < MAX_BYTES {
        ctx.cancel.check()?;
        if !armed && Instant::now() >= arm_at {
            armed = true;
            station.arm();
            ctx.report(None, format!("Joining at address {}; waiting for a poll and the token", p.mac));
        }
        let n = port.read(&mut buf).map_err(|e| ToolError::io(&p.port, e))?;
        t.bytes += n;
        for f in rx.push(buf.get(..n).unwrap_or(&[])) {
            let reply = station.on_frame(&f);
            if !reply.is_empty() {
                port.write_all(&reply).map_err(|e| ToolError::io(&p.port, e))?;
            }
            let entry = || json!({"ms": start.elapsed().as_millis() as u64, "type": f.frame_type, "destination": f.destination, "source": f.source, "data_bytes": f.data.len(), "we_sent": reply.len()});
            if trace.len() < 40 {
                trace.push(entry());
            }
            if f.source == p.mac {
                if on_our_address.len() < 10 {
                    on_our_address.push(entry());
                }
            } else {
                t.add(&f);
            }
        }
    }

    let errors = rx.errors;
    let mut lims = Vec::new();
    t.wiring_limits(errors, &mut lims);
    let summary = if station.conflict {
        lims.push(Limitation::new(
            "address_in_use",
            format!(
                "Frames from another station on address {} arrived before we spoke (see frames_on_our_address); nothing was sent. Pick an address no one uses.",
                p.mac
            ),
        ));
        format!("Address {} is already in use on the bus, so nothing was sent.", p.mac)
    } else if !station.who_is_sent {
        lims.push(Limitation::new(
            "no_token",
            format!(
                "No master handed address {} the token ({} poll(s) answered). The master may not poll this address: pick one just above an existing master, and below its highest master address.",
                p.mac, station.polls_answered
            ),
        ));
        format!("Never got the token at address {}, so no Who-Is was sent; {} device(s) heard anyway.", p.mac, t.devices.len())
    } else {
        lims.push(Limitation::new(
            "silent_devices",
            "A device that is offline, set to another baud rate, or behind a router on another network does not answer here.",
        ));
        format!("Sent Who-Is from address {}; {} device(s) answered with I-Am.", p.mac, t.devices.len())
    };
    let mut result = t.result(errors);
    result["port"] = json!(p.port);
    result["baud"] = json!(p.baud);
    result["seconds"] = json!(p.seconds);
    result["mac"] = json!(p.mac);
    result["polls_answered"] = json!(station.polls_answered);
    result["tokens_received"] = json!(station.tokens);
    result["who_is_sent"] = json!(station.who_is_sent);
    result["address_in_use"] = json!(station.conflict);
    result["frames_on_our_address"] = json!(on_our_address);
    result["first_frames"] = json!(trace);
    let e = builder(ctx, "packets_mstp_who_is", port_subject(&p.port), params_json(&p))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(t.frames))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use serde_json::json;

    #[test]
    fn bad_settings_are_refused_before_opening_a_port() {
        let e = Engine::new(crate::testing::session());
        for bad in [
            json!({"port": "COM99", "baud": 12345}),
            json!({"port": "COM99", "baud": 38400, "seconds": 0}),
            json!({"port": "COM99", "baud": 38400, "seconds": 999}),
        ] {
            let err = e.call("packets_mstp_listen", bad.clone(), CallOptions::new(Caller::Mcp)).err();
            assert!(err.is_some_and(|e| !e.to_string().contains("COM99")), "{bad}");
        }
        for bad in [
            json!({"port": "COM99", "baud": 38400, "mac": 128}),
            json!({"port": "COM99", "baud": 38400, "mac": 3, "low": 5}),
            json!({"port": "COM99", "baud": 38400, "mac": 3, "seconds": 2}),
        ] {
            let err = e.call("packets_mstp_who_is", bad.clone(), CallOptions::new(Caller::Mcp)).err();
            assert!(err.is_some_and(|e| !e.to_string().contains("COM99")), "{bad}");
        }
    }
}
