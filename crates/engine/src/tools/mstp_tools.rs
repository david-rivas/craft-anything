//! BACnet MS/TP buses through a USB to RS-485 adapter. `packets_mstp_listen` never sends a byte.
//! `packets_mstp_who_is` joins the token ring at an address the person picks, broadcasts one
//! Who-Is and passes the token on; it reads and writes no controller property.

use super::native_common::{params_json, spec};
use super::static_input::builder;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_bacnet::mstp::{Client, Frame, FrameType, MAX_MASTER, Receiver, WhoIsStation};
use craft_anything_bacnet::{Message, decode_npdu};
use craft_anything_bacnet::{ObjectId, WILDCARD_DEVICE, object_type, property};
use craft_anything_evidence::{Authority, Confidence, Coverage, Limitation, Subject, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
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
        spec(
            "packets_mstp_points_read",
            "Read a BACnet MS/TP controller's points",
            "Join a BACnet MS/TP bus as a master at a free address (mac) through a serial port and read one controller (device_mac) with ReadProperty, one request per token: the device's name, vendor, model and software versions, its object list, and for each object (up to max_objects) its name, present value and, for analog objects, units. Listens 3 seconds first and sends nothing if mac is in use. Only reads: it writes no property. A request with no answer is retried once.",
            "List a building controller's points with their names and current values.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<PointsParams>,
            packets_mstp_points_read,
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

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PointsParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Bus speed: 9600, 19200, 38400, 57600, 76800 or 115200. Must match the controllers.
    pub baud: u32,
    /// Our MS/TP address, 0 to 127. Must be free on the bus.
    pub mac: u8,
    /// The controller's MS/TP address (see packets_mstp_who_is).
    pub device_mac: u8,
    /// The controller's device instance; when omitted the wildcard 4194303 is used, which most
    /// devices accept.
    #[serde(default)]
    pub device_instance: Option<u32>,
    /// Most objects to read, 1 to 500 (default 200).
    #[serde(default = "default_max_objects")]
    pub max_objects: u32,
    /// Longest time on the bus, 10 to 300 seconds (default 120). It stops sooner when done.
    #[serde(default = "default_points_seconds")]
    pub seconds: u32,
}

fn default_max_objects() -> u32 {
    200
}

fn default_points_seconds() -> u32 {
    120
}

#[derive(Debug, Clone, Copy)]
enum Ask {
    Device(u32),
    ListCount,
    ListItem(u32),
    Prop(ObjectId, u32),
}

fn has_present_value(t: u16) -> bool {
    matches!(t, 0..=5 | 13 | 14 | 19)
}

fn units_name(u: u64) -> Option<&'static str> {
    Some(match u {
        62 => "degrees-celsius",
        64 => "degrees-fahrenheit",
        84 => "cubic-feet-per-minute",
        95 => "no-units",
        98 => "percent",
        _ => return None,
    })
}

fn value_json(v: &craft_anything_bacnet::Value) -> Value {
    use craft_anything_bacnet::Value as V;
    match v {
        V::Null => Value::Null,
        V::Boolean(b) => json!(b),
        V::Unsigned(n) | V::Enumerated(n) => json!(n),
        V::Signed(n) => json!(n),
        V::Real(f) => json!(f),
        V::Double(f) => json!(f),
        V::CharacterString(s) => json!(s),
        V::OctetString(b) => json!(b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
        V::BitString { unused_bits, bytes } => json!({"unused_bits": unused_bits, "bytes": bytes}),
        V::Date(d) => json!(d),
        V::Time(t) => json!(t),
        V::ObjectId(o) => {
            json!({"type": object_type::name(o.object_type).map(str::to_string).unwrap_or_else(|| o.object_type.to_string()), "instance": o.instance})
        }
    }
}

fn property_key(prop: u32) -> &'static str {
    match prop {
        property::OBJECT_NAME => "name",
        property::PRESENT_VALUE => "present_value",
        property::UNITS => "units",
        property::DESCRIPTION => "description",
        property::VENDOR_NAME => "vendor_name",
        property::MODEL_NAME => "model_name",
        property::FIRMWARE_REVISION => "firmware_revision",
        property::APPLICATION_SOFTWARE_VERSION => "application_software_version",
        _ => "other",
    }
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
    let summary = if station.ring.conflict {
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
                p.mac, station.ring.polls_answered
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
    result["polls_answered"] = json!(station.ring.polls_answered);
    result["tokens_received"] = json!(station.ring.tokens);
    result["who_is_sent"] = json!(station.who_is_sent);
    result["address_in_use"] = json!(station.ring.conflict);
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

fn packets_mstp_points_read(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PointsParams = parse_params(params)?;
    check_baud(p.baud)?;
    if !(10..=300).contains(&p.seconds) {
        return Err(ToolError::invalid("seconds must be 10 to 300"));
    }
    if !(1..=500).contains(&p.max_objects) {
        return Err(ToolError::invalid("max_objects must be 1 to 500"));
    }
    if p.mac > MAX_MASTER || p.device_mac == p.mac || p.device_mac == 0xFF {
        return Err(ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}, and device_mac another station's address")));
    }
    let instance = p.device_instance.unwrap_or(WILDCARD_DEVICE);
    let device = ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    let mut client = Client::new(p.mac, p.device_mac).ok_or_else(|| ToolError::invalid("mac out of range"))?;
    let port = craft_anything_platform::serial::Port::open(&p.port, p.baud, Duration::from_millis(5)).map_err(|e| open_error(&p.port, e))?;
    ctx.report(None, format!("Listening on {} for 3 s before joining at address {}", p.port, p.mac));

    let mut work: VecDeque<(Ask, u8)> =
        [property::OBJECT_NAME, property::VENDOR_NAME, property::MODEL_NAME, property::FIRMWARE_REVISION, property::APPLICATION_SOFTWARE_VERSION]
            .into_iter()
            .map(|prop| (Ask::Device(prop), 0))
            .chain([(Ask::ListCount, 0)])
            .collect();
    let mut asked: Option<(u8, Ask, u8)> = None;
    let mut next_id: u8 = 0;
    let mut device_info = serde_json::Map::new();
    let mut objects: BTreeMap<(u16, u32), serde_json::Map<String, Value>> = BTreeMap::new();
    let mut list_count: Option<u64> = None;
    let mut no_answer = 0u64;
    let mut device_errors = 0u64;

    let mut rx = Receiver::new();
    let mut buf = [0u8; 512];
    let mut t = Tally::default();
    let start = Instant::now();
    let arm_at = start + Duration::from_secs(3);
    let deadline = start + Duration::from_secs(u64::from(p.seconds));
    let mut armed = false;
    while Instant::now() < deadline && t.bytes < MAX_BYTES && !client.ring.conflict {
        ctx.cancel.check()?;
        let now = start.elapsed().as_millis() as u64;
        if !armed && Instant::now() >= arm_at {
            armed = true;
            client.arm();
            ctx.report(None, format!("Joining at address {}; reading device {} at address {}", p.mac, instance, p.device_mac));
        }
        let out = client.on_tick(now);
        if !out.is_empty() {
            port.write_all(&out).map_err(|e| ToolError::io(&p.port, e))?;
        }
        let n = port.read(&mut buf).map_err(|e| ToolError::io(&p.port, e))?;
        t.bytes += n;
        for f in rx.push(buf.get(..n).unwrap_or(&[])) {
            let out = client.on_frame(&f, start.elapsed().as_millis() as u64);
            if !out.is_empty() {
                port.write_all(&out).map_err(|e| ToolError::io(&p.port, e))?;
            }
            if f.source != p.mac {
                t.add(&f);
            }
        }

        for id in client.take_timed_out() {
            if let Some((aid, ask, tries)) = asked
                && aid == id
            {
                asked = None;
                if tries < 1 {
                    work.push_front((ask, tries + 1));
                } else {
                    no_answer += 1;
                }
            }
        }
        for npdu in client.take_replies() {
            let msg = decode_npdu(&npdu);
            let (id, outcome) = match &msg {
                Ok(Message::ReadPropertyAck { invoke_id, values, .. }) => (*invoke_id, Ok(values.clone())),
                Ok(Message::Error { invoke_id, class, code, .. }) => (*invoke_id, Err(format!("error class {class} code {code}"))),
                Ok(Message::Reject { invoke_id, reason }) => (*invoke_id, Err(format!("rejected, reason {reason}"))),
                Ok(Message::Abort { invoke_id, reason }) => (*invoke_id, Err(format!("aborted, reason {reason}"))),
                _ => continue,
            };
            let Some((aid, ask, _)) = asked else { continue };
            if aid != id {
                continue;
            }
            asked = None;
            if outcome.is_err() {
                device_errors += 1;
            }
            let first = outcome.as_ref().ok().and_then(|v| v.first().cloned());
            match ask {
                Ask::Device(prop) => {
                    device_info.insert(property_key(prop).into(), first.as_ref().map(value_json).unwrap_or_else(|| json!({"error": outcome.as_ref().err()})));
                }
                Ask::ListCount => match first {
                    Some(craft_anything_bacnet::Value::Unsigned(n)) => {
                        list_count = Some(n);
                        let take = n.min(u64::from(p.max_objects)) as u32;
                        work.extend((1..=take).map(|i| (Ask::ListItem(i), 0)));
                    }
                    _ => {
                        device_info.insert("object_list".into(), json!({"error": outcome.err().unwrap_or_else(|| "unexpected answer".into())}));
                    }
                },
                Ask::ListItem(_) => {
                    if let Some(craft_anything_bacnet::Value::ObjectId(o)) = first
                        && o.object_type != object_type::DEVICE
                    {
                        let mut m = serde_json::Map::new();
                        m.insert("type".into(), json!(object_type::name(o.object_type).map(str::to_string).unwrap_or_else(|| o.object_type.to_string())));
                        m.insert("instance".into(), json!(o.instance));
                        objects.insert((o.object_type, o.instance), m);
                        work.push_back((Ask::Prop(o, property::OBJECT_NAME), 0));
                        if has_present_value(o.object_type) {
                            work.push_back((Ask::Prop(o, property::PRESENT_VALUE), 0));
                        }
                        if o.object_type <= object_type::ANALOG_VALUE {
                            work.push_back((Ask::Prop(o, property::UNITS), 0));
                        }
                    }
                }
                Ask::Prop(o, prop) => {
                    if let Some(m) = objects.get_mut(&(o.object_type, o.instance)) {
                        let v = match (&first, prop) {
                            (Some(craft_anything_bacnet::Value::Enumerated(u)), property::UNITS) => json!({"code": u, "name": units_name(*u)}),
                            (Some(craft_anything_bacnet::Value::Enumerated(b)), property::PRESENT_VALUE) if (3..=5).contains(&o.object_type) => {
                                json!(if *b == 0 { "inactive" } else { "active" })
                            }
                            (Some(v), _) => value_json(v),
                            (None, _) => json!({"error": outcome.as_ref().err()}),
                        };
                        m.insert(property_key(prop).into(), v);
                    }
                }
            }
        }
        if armed && asked.is_none() && client.pending() == 0 {
            match work.pop_front() {
                Some((ask, tries)) => {
                    let (obj, prop, index) = match ask {
                        Ask::Device(prop) => (device, prop, None),
                        Ask::ListCount => (device, property::OBJECT_LIST, Some(0)),
                        Ask::ListItem(i) => (device, property::OBJECT_LIST, Some(i)),
                        Ask::Prop(o, prop) => (o, prop, None),
                    };
                    next_id = next_id.wrapping_add(1);
                    client.queue(next_id, craft_anything_bacnet::read_property_npdu(next_id, obj, prop, index));
                    asked = Some((next_id, ask, tries));
                }
                None if list_count.is_some() || device_info.contains_key("object_list") => break,
                None => {}
            }
        }
    }

    let errors = rx.errors;
    let mut lims = Vec::new();
    t.wiring_limits(errors, &mut lims);
    let unfinished = work.len() + usize::from(asked.is_some());
    let summary = if client.ring.conflict {
        lims.push(Limitation::new("address_in_use", format!("Another station uses address {}; nothing was sent. Pick an address no one uses.", p.mac)));
        format!("Address {} is already in use on the bus, so nothing was sent.", p.mac)
    } else if client.requests_sent == 0 {
        lims.push(Limitation::new(
            "no_token",
            format!("No master handed address {} the token, so nothing was asked. Pick an address just above an existing master.", p.mac),
        ));
        format!("Never got the token at address {}, so the controller was not read.", p.mac)
    } else {
        if unfinished > 0 {
            lims.push(Limitation::new(
                "unfinished",
                format!("{unfinished} request(s) were left when time ran out; run again with more seconds or fewer max_objects."),
            ));
        }
        if list_count.is_some_and(|n| n > u64::from(p.max_objects)) {
            lims.push(Limitation::new(
                "max_objects",
                format!("The device has {} objects; only the first {} were read.", list_count.unwrap_or(0), p.max_objects),
            ));
        }
        if no_answer > 0 {
            lims.push(Limitation::new("no_answer", format!("{no_answer} request(s) got no answer after a retry.")));
        }
        format!(
            "Read {} object(s) of {} from device {} at address {}; {} request(s) sent, {} error answer(s), {} without an answer.",
            objects.len(),
            list_count.map(|n| n.to_string()).unwrap_or_else(|| "an unknown number".into()),
            instance,
            p.device_mac,
            client.requests_sent,
            device_errors,
            no_answer
        )
    };
    let mut result = t.result(errors);
    for k in ["frames_by_type", "data_senders", "devices", "undecoded_data_frames"] {
        if let Some(m) = result.as_object_mut() {
            m.remove(k);
        }
    }
    result["port"] = json!(p.port);
    result["baud"] = json!(p.baud);
    result["mac"] = json!(p.mac);
    result["device_mac"] = json!(p.device_mac);
    result["device_instance"] = json!(instance);
    result["device"] = Value::Object(device_info);
    result["object_count"] = json!(list_count);
    result["objects"] = json!(objects.into_values().collect::<Vec<_>>());
    result["requests_sent"] = json!(client.requests_sent);
    result["postponed_answers"] = json!(client.postponed);
    result["address_in_use"] = json!(client.ring.conflict);
    let e = builder(ctx, "packets_mstp_points_read", port_subject(&p.port), params_json(&p))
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
        for bad in [
            json!({"port": "COM99", "baud": 76800, "mac": 2, "device_mac": 2}),
            json!({"port": "COM99", "baud": 76800, "mac": 2, "device_mac": 3, "max_objects": 0}),
            json!({"port": "COM99", "baud": 76800, "mac": 2, "device_mac": 3, "device_instance": 4_194_304}),
        ] {
            let err = e.call("packets_mstp_points_read", bad.clone(), CallOptions::new(Caller::Mcp)).err();
            assert!(err.is_some_and(|e| !e.to_string().contains("COM99")), "{bad}");
        }
    }
}
