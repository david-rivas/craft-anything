//! BACnet MS/TP buses through a USB to RS-485 adapter. `packets_mstp_listen` never sends a byte.
//! `packets_mstp_who_is` joins the token ring at an address the person picks, broadcasts one
//! Who-Is and passes the token on; it reads and writes no controller property.

use super::native_common::{params_json, spec};
use super::static_input::builder;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_bacnet::mstp::{Client, Frame, FrameType, MAX_MASTER, Receiver, Request, WhoIsStation};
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
        spec(
            "packets_mstp_scan",
            "Scan a BACnet MS/TP bus",
            "Scan a BACnet MS/TP bus through a serial port in one go: find the speed (listening 4 seconds at each MS/TP speed, 38400 and 76800 first, unless baud is given), pick a free master address just above a master that was heard (unless mac is given), join the token ring, broadcast Who-Is to every network, then read every controller that answers as packets_mstp_points_read does (name, vendor, model, versions, and up to max_objects objects with name, present value and units). Sends nothing until it has heard a master; reads only and writes no property.",
            "Find every building controller on an RS-485 wire and list its points, without knowing its settings.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<ScanParams>,
            packets_mstp_scan,
        ),
        spec(
            "packets_mstp_files_backup",
            "Back up a BACnet MS/TP controller's files",
            "Join a BACnet MS/TP bus at a free address (mac) and copy every file object of one controller (device_mac) with AtomicReadFile (stream access, read only) into out_dir, one .bin per file, with its size and SHA-256. Files whose name contains a word in skip (default ROC) are left alone. The bytes are saved as they are, not decoded: a vendor's program file stays in the vendor's format. Listens 3 seconds first and sends nothing if mac is in use. Writes nothing to the controller.",
            "Save a copy of the files a building controller keeps, such as its program file.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK).union(Effects::WRITES_FILESYSTEM),
            Requires::Nothing,
            schema_of::<BackupParams>,
            packets_mstp_files_backup,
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

/// A BACnetDateTime (a Date then a Time) as text, `?` for fields the device left unspecified.
fn date_time_text(values: Option<&Vec<craft_anything_bacnet::Value>>) -> Option<String> {
    use craft_anything_bacnet::Value as V;
    let [V::Date([y, mo, d, _]), V::Time([h, mi, sec, _])] = values?.as_slice() else { return None };
    let f = |v: u8, w: usize| if v == 255 { "?".repeat(w) } else { format!("{v:0w$}") };
    let year = if *y == 255 { "????".to_string() } else { (1900 + u32::from(*y)).to_string() };
    Some(format!("{year}-{}-{} {}:{}:{}", f(*mo, 2), f(*d, 2), f(*h, 2), f(*mi, 2), f(*sec, 2)))
}

fn program_state_name(state: u64) -> Value {
    match state {
        0 => json!("idle"),
        1 => json!("loading"),
        2 => json!("running"),
        3 => json!("waiting"),
        4 => json!("halted"),
        5 => json!("unloading"),
        n => json!(n),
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
        property::FILE_TYPE => "file_type",
        property::FILE_SIZE => "file_size",
        property::MODIFICATION_DATE => "modification_date",
        property::INSTANCE_OF => "instance_of",
        property::PROGRAM_STATE => "program_state",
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
                    let mut d = json!({"device_instance": i.device.instance, "mstp_address": f.source, "vendor_id": i.vendor_id, "max_apdu": i.max_apdu});
                    // A device behind a router: the frame came from the router, the device is elsewhere.
                    if let Some((net, addr)) = craft_anything_bacnet::npdu_source(&f.data) {
                        d["routed"] =
                            json!({"via_mstp_address": f.source, "network": net, "address": addr.iter().map(|b| format!("{b:02x}")).collect::<String>()});
                    }
                    self.devices.insert(i.device.instance, d);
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

/// One session on a bus: a serial port, the frame reader, our client station and what was heard.
struct Bus {
    port: craft_anything_platform::serial::Port,
    name: String,
    rx: Receiver,
    client: Client,
    tally: Tally,
    start: Instant,
}

impl Bus {
    fn open(port: &str, baud: u32, mac: u8) -> Result<Self, ToolError> {
        let client = Client::new(mac).ok_or_else(|| ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}")))?;
        let p = craft_anything_platform::serial::Port::open(port, baud, Duration::from_millis(5)).map_err(|e| open_error(port, e))?;
        Ok(Self { port: p, name: port.to_string(), rx: Receiver::new(), client, tally: Tally::default(), start: Instant::now() })
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn send(&self, bytes: &[u8]) -> Result<(), ToolError> {
        if bytes.is_empty() { Ok(()) } else { self.port.write_all(bytes).map_err(|e| ToolError::io(&self.name, e)) }
    }

    /// One round: pass the token on if an answer is late, read what arrived, answer it.
    fn pump(&mut self, ctx: &Ctx<'_>) -> Result<(), ToolError> {
        ctx.cancel.check()?;
        let out = self.client.on_tick(self.now_ms());
        self.send(&out)?;
        let mut buf = [0u8; 512];
        let n = self.port.read(&mut buf).map_err(|e| ToolError::io(&self.name, e))?;
        self.tally.bytes += n;
        for f in self.rx.push(buf.get(..n).unwrap_or(&[])) {
            let out = self.client.on_frame(&f, self.now_ms());
            self.send(&out)?;
            if f.source != self.client.ring.mac {
                self.tally.add(&f);
            }
        }
        Ok(())
    }

    /// Listens for `secs` seconds, then lets the station answer polls and take the token.
    fn join(&mut self, ctx: &Ctx<'_>, secs: u64) -> Result<(), ToolError> {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until && !self.client.ring.conflict {
            self.pump(ctx)?;
        }
        self.client.arm();
        Ok(())
    }

    /// Sends one confirmed request to `dest` and waits for its answer, retrying once. `make`
    /// builds the NPDU for an invoke id. `None` when no answer came.
    fn request(&mut self, ctx: &Ctx<'_>, dest: u8, make: &dyn Fn(u8) -> Vec<u8>, deadline: Instant, next_id: &mut u8) -> Result<Option<Message>, ToolError> {
        for _ in 0..2 {
            *next_id = next_id.wrapping_add(1);
            let id = *next_id;
            self.client.queue(Request::Confirmed { invoke_id: id, destination: dest, npdu: make(id) });
            while self.usable(deadline) {
                self.pump(ctx)?;
                for (source, npdu) in self.client.take_replies() {
                    let Ok(m) = decode_npdu(&npdu) else { continue };
                    let mid = match &m {
                        Message::ReadPropertyAck { invoke_id, .. }
                        | Message::AtomicReadFileAck { invoke_id, .. }
                        | Message::Error { invoke_id, .. }
                        | Message::Reject { invoke_id, .. }
                        | Message::Abort { invoke_id, .. } => *invoke_id,
                        _ => continue,
                    };
                    if source == dest && mid == id {
                        return Ok(Some(m));
                    }
                }
                if self.client.take_timed_out().contains(&id) {
                    break;
                }
            }
            if !self.usable(deadline) {
                return Ok(None);
            }
        }
        Ok(None)
    }

    fn usable(&self, deadline: Instant) -> bool {
        Instant::now() < deadline && self.tally.bytes < MAX_BYTES && !self.client.ring.conflict
    }
}

/// What reading one device found.
struct DeviceRead {
    info: serde_json::Map<String, Value>,
    objects: BTreeMap<(u16, u32), serde_json::Map<String, Value>>,
    list_count: Option<u64>,
    error_answers: u64,
    no_answer: u64,
    unfinished: usize,
}

impl DeviceRead {
    fn to_json(&self, device_mac: u8, instance: u32) -> Value {
        json!({
            "device_mac": device_mac,
            "device_instance": instance,
            "device": self.info,
            "object_count": self.list_count,
            "objects": self.objects.values().collect::<Vec<_>>(),
            "error_answers": self.error_answers,
            "no_answer": self.no_answer,
            "unfinished_requests": self.unfinished,
        })
    }
}

/// Reads one device with ReadProperty, one request per token, until done or `deadline`.
fn read_device(ctx: &Ctx<'_>, bus: &mut Bus, device_mac: u8, instance: u32, max_objects: u32, deadline: Instant) -> Result<DeviceRead, ToolError> {
    let device = ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    let mut work: VecDeque<(Ask, u8)> =
        [property::OBJECT_NAME, property::VENDOR_NAME, property::MODEL_NAME, property::FIRMWARE_REVISION, property::APPLICATION_SOFTWARE_VERSION]
            .into_iter()
            .map(|prop| (Ask::Device(prop), 0))
            .chain([(Ask::ListCount, 0)])
            .collect();
    let mut asked: Option<(u8, Ask, u8)> = None;
    let mut next_id: u8 = 0;
    let mut r = DeviceRead { info: serde_json::Map::new(), objects: BTreeMap::new(), list_count: None, error_answers: 0, no_answer: 0, unfinished: 0 };
    while bus.usable(deadline) {
        bus.pump(ctx)?;
        for id in bus.client.take_timed_out() {
            if let Some((aid, ask, tries)) = asked
                && aid == id
            {
                asked = None;
                if tries < 1 {
                    work.push_front((ask, tries + 1));
                } else {
                    r.no_answer += 1;
                }
            }
        }
        for (source, npdu) in bus.client.take_replies() {
            if source != device_mac {
                continue;
            }
            let (id, outcome) = match decode_npdu(&npdu) {
                Ok(Message::ReadPropertyAck { invoke_id, values, .. }) => (invoke_id, Ok(values)),
                Ok(Message::Error { invoke_id, class, code, .. }) => (invoke_id, Err(format!("error class {class} code {code}"))),
                Ok(Message::Reject { invoke_id, reason }) => (invoke_id, Err(format!("rejected, reason {reason}"))),
                Ok(Message::Abort { invoke_id, reason }) => (invoke_id, Err(format!("aborted, reason {reason}"))),
                _ => continue,
            };
            let Some((aid, ask, _)) = asked else { continue };
            if aid != id {
                continue;
            }
            asked = None;
            if outcome.is_err() {
                r.error_answers += 1;
            }
            let first = outcome.as_ref().ok().and_then(|v| v.first().cloned());
            let all = outcome.as_ref().ok().filter(|v| v.len() > 1).map(|v| Value::Array(v.iter().map(value_json).collect()));
            let err = || json!({"error": outcome.as_ref().err()});
            match ask {
                Ask::Device(prop) => {
                    r.info.insert(property_key(prop).into(), first.as_ref().map(value_json).unwrap_or_else(err));
                }
                Ask::ListCount => match first {
                    Some(craft_anything_bacnet::Value::Unsigned(n)) => {
                        r.list_count = Some(n);
                        let take = n.min(u64::from(max_objects)) as u32;
                        work.extend((1..=take).map(|i| (Ask::ListItem(i), 0)));
                    }
                    _ => {
                        r.info.insert("object_list".into(), json!({"error": outcome.as_ref().err().cloned().unwrap_or_else(|| "unexpected answer".into())}));
                    }
                },
                Ask::ListItem(_) => {
                    if let Some(craft_anything_bacnet::Value::ObjectId(o)) = first
                        && o.object_type != object_type::DEVICE
                    {
                        let mut m = serde_json::Map::new();
                        m.insert("type".into(), json!(object_type::name(o.object_type).map(str::to_string).unwrap_or_else(|| o.object_type.to_string())));
                        m.insert("instance".into(), json!(o.instance));
                        r.objects.insert((o.object_type, o.instance), m);
                        work.push_back((Ask::Prop(o, property::OBJECT_NAME), 0));
                        if has_present_value(o.object_type) {
                            work.push_back((Ask::Prop(o, property::PRESENT_VALUE), 0));
                        }
                        if o.object_type <= object_type::ANALOG_VALUE {
                            work.push_back((Ask::Prop(o, property::UNITS), 0));
                        }
                        // Files and programs: what is loaded, for example a controller's DDC file name.
                        let extra: &[u32] = match o.object_type {
                            object_type::FILE => &[property::DESCRIPTION, property::FILE_TYPE, property::FILE_SIZE, property::MODIFICATION_DATE],
                            object_type::PROGRAM => &[property::DESCRIPTION, property::INSTANCE_OF, property::PROGRAM_STATE],
                            _ => &[],
                        };
                        work.extend(extra.iter().map(|prop| (Ask::Prop(o, *prop), 0)));
                    }
                }
                Ask::Prop(o, prop) => {
                    if let Some(m) = r.objects.get_mut(&(o.object_type, o.instance)) {
                        let v = match (&first, prop) {
                            (Some(craft_anything_bacnet::Value::Enumerated(u)), property::UNITS) => json!({"code": u, "name": units_name(*u)}),
                            (Some(craft_anything_bacnet::Value::Enumerated(b)), property::PRESENT_VALUE) if (3..=5).contains(&o.object_type) => {
                                json!(if *b == 0 { "inactive" } else { "active" })
                            }
                            (Some(craft_anything_bacnet::Value::Enumerated(st)), property::PROGRAM_STATE) => json!(program_state_name(*st)),
                            (_, property::MODIFICATION_DATE) if date_time_text(outcome.as_ref().ok()).is_some() => json!(date_time_text(outcome.as_ref().ok())),
                            (Some(v), _) => all.clone().unwrap_or_else(|| value_json(v)),
                            (None, _) => err(),
                        };
                        m.insert(property_key(prop).into(), v);
                    }
                }
            }
        }
        if asked.is_none() && bus.client.pending() == 0 {
            let Some((ask, tries)) = work.pop_front() else { break };
            let (obj, prop, index) = match ask {
                Ask::Device(prop) => (device, prop, None),
                Ask::ListCount => (device, property::OBJECT_LIST, Some(0)),
                Ask::ListItem(i) => (device, property::OBJECT_LIST, Some(i)),
                Ask::Prop(o, prop) => (o, prop, None),
            };
            next_id = next_id.wrapping_add(1);
            let npdu = craft_anything_bacnet::read_property_npdu(next_id, obj, prop, index);
            bus.client.queue(Request::Confirmed { invoke_id: next_id, destination: device_mac, npdu });
            asked = Some((next_id, ask, tries));
        }
    }
    r.unfinished = work.len() + usize::from(asked.is_some());
    Ok(r)
}

/// Limitations and a summary line for a device read.
fn device_limits(r: &DeviceRead, max_objects: u32, lims: &mut Vec<Limitation>) {
    if r.unfinished > 0 {
        lims.push(Limitation::new(
            "unfinished",
            format!("{} request(s) were left when time ran out; run again with more seconds or fewer max_objects.", r.unfinished),
        ));
    }
    if r.list_count.is_some_and(|n| n > u64::from(max_objects)) {
        lims.push(Limitation::new("max_objects", format!("The device has {} objects; only the first {max_objects} were read.", r.list_count.unwrap_or(0))));
    }
    if r.no_answer > 0 {
        lims.push(Limitation::new("no_answer", format!("{} request(s) got no answer after a retry.", r.no_answer)));
    }
}

fn ring_limits(bus: &Bus, mac: u8, lims: &mut Vec<Limitation>) -> Option<String> {
    if bus.client.ring.conflict {
        lims.push(Limitation::new("address_in_use", format!("Another station uses address {mac}; nothing was sent. Pick an address no one uses.")));
        Some(format!("Address {mac} is already in use on the bus, so nothing was sent."))
    } else if bus.client.ring.tokens == 0 {
        lims.push(Limitation::new(
            "no_token",
            format!("No master handed address {mac} the token, so nothing was asked. Pick an address just above an existing master."),
        ));
        Some(format!("Never got the token at address {mac}, so nothing was asked."))
    } else {
        None
    }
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
    if instance > WILDCARD_DEVICE {
        return Err(ToolError::invalid("device_instance must be 0 to 4194303"));
    }
    let mut bus = Bus::open(&p.port, p.baud, p.mac)?;
    let deadline = bus.start + Duration::from_secs(u64::from(p.seconds));
    ctx.report(None, format!("Listening on {} for 3 s before joining at address {}", p.port, p.mac));
    bus.join(ctx, 3)?;
    ctx.report(None, format!("Joined at address {}; reading device {instance} at address {}", p.mac, p.device_mac));
    let r = read_device(ctx, &mut bus, p.device_mac, instance, p.max_objects, deadline)?;

    let errors = bus.rx.errors;
    let mut lims = Vec::new();
    bus.tally.wiring_limits(errors, &mut lims);
    let summary = match ring_limits(&bus, p.mac, &mut lims) {
        Some(s) => s,
        None => {
            device_limits(&r, p.max_objects, &mut lims);
            format!(
                "Read {} object(s) of {} from device {instance} at address {}; {} request(s) sent, {} error answer(s), {} without an answer.",
                r.objects.len(),
                r.list_count.map(|n| n.to_string()).unwrap_or_else(|| "an unknown number".into()),
                p.device_mac,
                bus.client.requests_sent,
                r.error_answers,
                r.no_answer
            )
        }
    };
    let mut result = r.to_json(p.device_mac, instance);
    result["port"] = json!(p.port);
    result["baud"] = json!(p.baud);
    result["mac"] = json!(p.mac);
    result["requests_sent"] = json!(bus.client.requests_sent);
    result["postponed_answers"] = json!(bus.client.postponed);
    result["address_in_use"] = json!(bus.client.ring.conflict);
    result["bus_errors"] = json!(errors);
    let e = builder(ctx, "packets_mstp_points_read", port_subject(&p.port), params_json(&p))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(bus.tally.frames))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Bus speed; when omitted each MS/TP speed is tried (38400 and 76800 first).
    #[serde(default)]
    pub baud: Option<u32>,
    /// Our MS/TP address; when omitted the first free address just above a master heard is used.
    #[serde(default)]
    pub mac: Option<u8>,
    /// Most objects to read per controller, 1 to 500 (default 100).
    #[serde(default = "default_scan_objects")]
    pub max_objects: u32,
    /// Longest time for the whole scan, 30 to 900 seconds (default 300). It stops sooner when done.
    #[serde(default = "default_scan_seconds")]
    pub seconds: u32,
}

fn default_scan_objects() -> u32 {
    100
}

fn default_scan_seconds() -> u32 {
    300
}

/// The order speeds are tried in: the common building-automation speeds first.
const SCAN_ORDER: [u32; 6] = [38400, 76800, 9600, 19200, 57600, 115_200];

/// A free master address just above a master that was heard, so that master polls it.
fn pick_mac(masters: &BTreeSet<u8>, used: &BTreeSet<u8>) -> Option<u8> {
    masters.iter().filter_map(|m| m.checked_add(1)).find(|c| *c <= MAX_MASTER && !masters.contains(c) && !used.contains(c))
}

fn packets_mstp_scan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ScanParams = parse_params(params)?;
    if let Some(b) = p.baud {
        check_baud(b)?;
    }
    if p.mac.is_some_and(|m| m > MAX_MASTER) {
        return Err(ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}")));
    }
    if !(1..=500).contains(&p.max_objects) {
        return Err(ToolError::invalid("max_objects must be 1 to 500"));
    }
    if !(30..=900).contains(&p.seconds) {
        return Err(ToolError::invalid("seconds must be 30 to 900"));
    }
    let deadline = Instant::now() + Duration::from_secs(u64::from(p.seconds));
    let mut lims = Vec::new();

    // 1. The speed: the first that gives good frames.
    let speeds: Vec<u32> = p.baud.map(|b| vec![b]).unwrap_or_else(|| SCAN_ORDER.to_vec());
    let mut tried = Vec::new();
    let mut found: Option<(u32, Tally)> = None;
    for baud in speeds {
        ctx.report(None, format!("Listening on {} at {baud} baud", p.port));
        let l = craft_anything_platform::serial::Listener::open(&p.port, baud, Duration::from_millis(100)).map_err(|e| open_error(&p.port, e))?;
        let mut rx = Receiver::new();
        let mut t = Tally::default();
        let mut buf = [0u8; 512];
        let until = Instant::now() + Duration::from_secs(4);
        while Instant::now() < until {
            ctx.cancel.check()?;
            let n = l.read(&mut buf).map_err(|e| ToolError::io(&p.port, e))?;
            t.bytes += n;
            for f in rx.push(buf.get(..n).unwrap_or(&[])) {
                t.add(&f);
            }
        }
        let bad = rx.errors.header_crc + rx.errors.data_crc;
        tried.push(json!({"baud": baud, "bytes": t.bytes, "frames": t.frames, "crc_errors": bad}));
        if t.frames >= 3 && bad * 10 <= t.frames {
            found = Some((baud, t));
            break;
        }
    }
    let Some((baud, heard)) = found else {
        lims.push(Limitation::new(
            "no_speed",
            "No speed gave clean frames. Check the wiring (A/B), the adapter's 2-wire and echo-off settings, and that the bus is powered and has a master.",
        ));
        let e = builder(ctx, "packets_mstp_scan", port_subject(&p.port), params_json(&p))
            .result(json!({"port": p.port, "speeds_tried": tried}))
            .summary("Found no MS/TP traffic at any speed, so nothing was sent.")
            .confidence(Confidence::Observed)
            .authority(Authority::OurRun)
            .limitations(lims)
            .coverage(Coverage::complete(0))
            .build()?;
        return Ok(ToolOutput::evidence(e));
    };

    // 2. Our address.
    let used: BTreeSet<u8> = heard.masters.iter().chain(heard.senders.iter()).copied().collect();
    let mac = match p.mac {
        Some(m) => m,
        None => pick_mac(&heard.masters, &used)
            .ok_or_else(|| ToolError::unavailable("no free master address next to a master that was heard").with_remediation("Pass mac yourself."))?,
    };

    // 3. Who-Is, then 4. read each device that answered.
    let mut bus = Bus::open(&p.port, baud, mac)?;
    ctx.report(None, format!("Joining at address {mac} at {baud} baud"));
    bus.join(ctx, 3)?;
    let who_is = craft_anything_bacnet::who_is_npdu_global(None).map_err(|e| ToolError::invalid(e.to_string()))?;
    bus.client.queue(Request::Broadcast { npdu: who_is });
    let until = (Instant::now() + Duration::from_secs(12)).min(deadline);
    while bus.usable(until) {
        bus.pump(ctx)?;
    }
    let devices: Vec<(u8, u32)> = bus
        .tally
        .devices
        .values()
        .filter(|d| d.get("routed").is_none())
        .filter_map(|d| Some((u8::try_from(d["mstp_address"].as_u64()?).ok()?, u32::try_from(d["device_instance"].as_u64()?).ok()?)))
        .collect();
    let mut reads = Vec::new();
    for (i, (dmac, inst)) in devices.iter().enumerate() {
        if !bus.usable(deadline) {
            break;
        }
        ctx.report(None, format!("Reading device {inst} at address {dmac} ({} of {})", i + 1, devices.len()));
        let r = read_device(ctx, &mut bus, *dmac, *inst, p.max_objects, deadline)?;
        device_limits(&r, p.max_objects, &mut lims);
        reads.push(r.to_json(*dmac, *inst));
    }

    let errors = bus.rx.errors;
    bus.tally.wiring_limits(errors, &mut lims);
    let summary = match ring_limits(&bus, mac, &mut lims) {
        Some(s) => s,
        None => {
            if reads.len() < devices.len() {
                lims.push(Limitation::new(
                    "time",
                    format!("Time ran out after {} of {} controller(s); run again with more seconds.", reads.len(), devices.len()),
                ));
            }
            let routed = bus.tally.devices.values().filter(|d| d.get("routed").is_some()).count();
            if routed > 0 {
                lims.push(Limitation::new(
                    "routed_devices",
                    format!("{routed} device(s) answered from behind a router (see devices_found); reading those through the router is not built yet."),
                ));
            }
            if devices.is_empty() && routed == 0 && bus.client.broadcasts_sent > 0 {
                lims.push(Limitation::new(
                    "no_answer",
                    "Who-Is went out but no device answered. The master heard may be polling for other stations without being a BACnet device on this port (for example a port set up to read third-party devices).",
                ));
            }
            let points: usize = reads.iter().filter_map(|r| r["objects"].as_array().map(Vec::len)).sum();
            format!(
                "At {baud} baud from address {mac}: {} controller(s) answered Who-Is; read {} of them, {points} point(s) in all.",
                devices.len(),
                reads.len()
            )
        }
    };
    let e = builder(ctx, "packets_mstp_scan", port_subject(&p.port), params_json(&p))
        .result(json!({
            "port": p.port,
            "baud": baud,
            "mac": mac,
            "speeds_tried": tried,
            "masters": bus.tally.masters,
            "devices_found": bus.tally.devices.values().collect::<Vec<_>>(),
            "controllers": reads,
            "requests_sent": bus.client.requests_sent,
            "tokens_received": bus.client.ring.tokens,
            "polls_answered": bus.client.ring.polls_answered,
            "who_is_sent": bus.client.broadcasts_sent > 0,
            "frames_by_type": bus.tally.by_type,
            "data_senders": bus.tally.senders,
            "address_in_use": bus.client.ring.conflict,
            "bus_errors": errors,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(bus.tally.frames))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Bus speed: 9600, 19200, 38400, 57600, 76800 or 115200.
    pub baud: u32,
    /// Our MS/TP address, 0 to 127. Must be free on the bus.
    pub mac: u8,
    /// The controller's MS/TP address.
    pub device_mac: u8,
    /// The controller's device instance; the wildcard 4194303 when omitted.
    #[serde(default)]
    pub device_instance: Option<u32>,
    /// Absolute folder to save the files in; created when missing.
    pub out_dir: String,
    /// Files whose name contains any of these words (any case) are skipped; default ["ROC"].
    #[serde(default = "default_backup_skip")]
    pub skip: Vec<String>,
    /// Largest file to copy, in bytes (default 4 MiB, at most 16 MiB).
    #[serde(default = "default_backup_max")]
    pub max_file_bytes: u32,
    /// Longest time on the bus, 10 to 900 seconds (default 600). It stops sooner when done.
    #[serde(default = "default_backup_seconds")]
    pub seconds: u32,
}

fn default_backup_skip() -> Vec<String> {
    vec!["ROC".into()]
}

fn default_backup_max() -> u32 {
    4 << 20
}

fn default_backup_seconds() -> u32 {
    600
}

/// Octets asked for per AtomicReadFile; the answer must fit a 480-octet APDU.
const FILE_CHUNK: u32 = 400;

fn safe_name(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    t.chars().take(48).collect()
}

fn packets_mstp_files_backup(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BackupParams = parse_params(params)?;
    check_baud(p.baud)?;
    if !(10..=900).contains(&p.seconds) {
        return Err(ToolError::invalid("seconds must be 10 to 900"));
    }
    if p.max_file_bytes == 0 || p.max_file_bytes > (16 << 20) {
        return Err(ToolError::invalid("max_file_bytes must be 1 to 16777216"));
    }
    if p.mac > MAX_MASTER || p.device_mac == p.mac || p.device_mac == 0xFF {
        return Err(ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}, and device_mac another station's address")));
    }
    let out = std::path::PathBuf::from(&p.out_dir);
    if !out.is_absolute() {
        return Err(ToolError::invalid(format!("{:?} is not an absolute folder", p.out_dir)));
    }
    let instance = p.device_instance.unwrap_or(WILDCARD_DEVICE);
    let device = ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    std::fs::create_dir_all(&out).map_err(|e| ToolError::io(&p.out_dir, e))?;

    let mut bus = Bus::open(&p.port, p.baud, p.mac)?;
    let deadline = bus.start + Duration::from_secs(u64::from(p.seconds));
    ctx.report(None, format!("Listening on {} for 3 s before joining at address {}", p.port, p.mac));
    bus.join(ctx, 3)?;
    let mut id = 0u8;
    let first = |m: Option<Message>| match m {
        Some(Message::ReadPropertyAck { values, .. }) => values.into_iter().next(),
        _ => None,
    };

    // The file objects, from the object list.
    let mut lims = Vec::new();
    let count = match first(bus.request(
        ctx,
        p.device_mac,
        &|i| craft_anything_bacnet::read_property_npdu(i, device, property::OBJECT_LIST, Some(0)),
        deadline,
        &mut id,
    )?) {
        Some(craft_anything_bacnet::Value::Unsigned(n)) => n,
        _ => 0,
    };
    let mut files = Vec::new();
    for i in 1..=count.min(2000) as u32 {
        if !bus.usable(deadline) {
            break;
        }
        if let Some(craft_anything_bacnet::Value::ObjectId(o)) = first(bus.request(
            ctx,
            p.device_mac,
            &|n| craft_anything_bacnet::read_property_npdu(n, device, property::OBJECT_LIST, Some(i)),
            deadline,
            &mut id,
        )?) && o.object_type == object_type::FILE
        {
            files.push(o);
        }
    }
    ctx.report(None, format!("Found {} file object(s) in {count} object(s)", files.len()));

    let mut saved = Vec::new();
    for f in &files {
        if !bus.usable(deadline) {
            break;
        }
        let name = match first(bus.request(
            ctx,
            p.device_mac,
            &|n| craft_anything_bacnet::read_property_npdu(n, *f, property::OBJECT_NAME, None),
            deadline,
            &mut id,
        )?) {
            Some(craft_anything_bacnet::Value::CharacterString(s)) => s,
            _ => format!("file{}", f.instance),
        };
        let lower = name.to_lowercase();
        if p.skip.iter().any(|w| !w.is_empty() && lower.contains(&w.to_lowercase())) {
            saved.push(json!({"file_instance": f.instance, "name": name, "skipped": true}));
            continue;
        }
        let size =
            match first(bus.request(ctx, p.device_mac, &|n| craft_anything_bacnet::read_property_npdu(n, *f, property::FILE_SIZE, None), deadline, &mut id)?) {
                Some(craft_anything_bacnet::Value::Unsigned(n)) => Some(n),
                _ => None,
            };
        ctx.report(None, format!("Copying {name} ({} bytes)", size.map(|s| s.to_string()).unwrap_or_else(|| "size unknown".into())));
        let mut data: Vec<u8> = Vec::new();
        let mut problem: Option<String> = None;
        let mut complete = false;
        while bus.usable(deadline) {
            if data.len() >= p.max_file_bytes as usize {
                problem = Some(format!("stopped at the {} byte limit", p.max_file_bytes));
                break;
            }
            let start = data.len() as u32;
            match bus.request(ctx, p.device_mac, &|n| craft_anything_bacnet::atomic_read_file_npdu(n, *f, start, FILE_CHUNK), deadline, &mut id)? {
                Some(Message::AtomicReadFileAck { end_of_file, start: at, data: chunk, .. }) => {
                    if at != i64::from(start) {
                        problem = Some(format!("asked for offset {start}, got {at}"));
                        break;
                    }
                    data.extend_from_slice(&chunk);
                    if end_of_file || chunk.is_empty() {
                        complete = end_of_file;
                        if !end_of_file {
                            problem = Some("the device sent no more data without saying the file ended".into());
                        }
                        break;
                    }
                }
                Some(Message::Error { class, code, .. }) => {
                    problem = Some(format!("the device refused: error class {class} code {code}"));
                    break;
                }
                Some(Message::Reject { reason, .. }) => {
                    problem = Some(format!("the device rejected the request (reason {reason}); it may support only record access"));
                    break;
                }
                Some(Message::Abort { reason, .. }) => {
                    problem = Some(format!("the device aborted the request (reason {reason})"));
                    break;
                }
                _ => {
                    problem = Some("no answer".into());
                    break;
                }
            }
        }
        if !complete && problem.is_none() {
            problem = Some("time ran out".into());
        }
        let file_name = format!("device{instance}-file{}-{}.bin", f.instance, safe_name(&name));
        let path = out.join(&file_name);
        if !data.is_empty() {
            std::fs::write(&path, &data).map_err(|e| ToolError::io(path.display(), e))?;
        }
        if let Some(pr) = &problem {
            lims.push(Limitation::new("file_incomplete", format!("{name}: {pr}; {} byte(s) saved.", data.len())));
        }
        saved.push(json!({
            "file_instance": f.instance,
            "name": name,
            "reported_size": size,
            "bytes_saved": data.len(),
            "complete": complete,
            "size_matches": size.map(|s| s == data.len() as u64),
            "sha256": (!data.is_empty()).then(|| craft_anything_evidence::sha256_hex(&data)),
            "path": (!data.is_empty()).then(|| path.display().to_string()),
            "problem": problem,
        }));
    }

    let errors = bus.rx.errors;
    bus.tally.wiring_limits(errors, &mut lims);
    lims.push(Limitation::new(
        "raw_bytes",
        "Files are saved exactly as the controller sent them. A vendor's program file stays in its own format: open it with the vendor's tools.",
    ));
    let summary = match ring_limits(&bus, p.mac, &mut lims) {
        Some(s) => s,
        None if count == 0 => {
            lims.push(Limitation::new("no_object_list", "The controller did not give its object list, so no files were found."));
            format!("Device {instance} at address {} did not give its object list; nothing was copied.", p.device_mac)
        }
        None => {
            let ok = saved.iter().filter(|s| s["complete"] == true).count();
            let skipped = saved.iter().filter(|s| s["skipped"] == true).count();
            format!("Found {} file(s) on device {instance}; skipped {skipped}; copied {ok} completely into {}.", files.len(), out.display())
        }
    };
    let e = builder(ctx, "packets_mstp_files_backup", port_subject(&p.port), params_json(&p))
        .result(json!({
            "port": p.port, "baud": p.baud, "mac": p.mac, "device_mac": p.device_mac, "device_instance": instance,
            "out_dir": out.display().to_string(), "object_count": count, "files": saved,
            "requests_sent": bus.client.requests_sent, "address_in_use": bus.client.ring.conflict, "bus_errors": errors,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(bus.tally.frames))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use serde_json::json;

    #[test]
    fn backup_refuses_a_relative_folder() {
        let e = Engine::new(crate::testing::session());
        let bad = json!({"port": "COM99", "baud": 76800, "mac": 2, "device_mac": 3, "out_dir": "backups"});
        let err = e.call("packets_mstp_files_backup", bad, CallOptions::new(Caller::Mcp)).err();
        assert!(err.is_some_and(|e| !e.to_string().contains("COM99")));
    }

    #[test]
    fn file_dates_read_as_text() {
        use craft_anything_bacnet::Value as V;
        let v = vec![V::Date([124, 12, 19, 4]), V::Time([14, 3, 0, 0])];
        assert_eq!(super::date_time_text(Some(&v)).as_deref(), Some("2024-12-19 14:03:00"));
        assert_eq!(super::date_time_text(Some(&vec![V::Real(1.0)])), None);
    }

    #[test]
    fn scan_picks_a_free_address_next_to_a_master() {
        let set = |v: &[u8]| v.iter().copied().collect::<std::collections::BTreeSet<u8>>();
        assert_eq!(super::pick_mac(&set(&[3]), &set(&[3])), Some(4));
        assert_eq!(super::pick_mac(&set(&[1, 2, 5]), &set(&[1, 2, 5, 3])), Some(6));
        assert_eq!(super::pick_mac(&set(&[127]), &set(&[127])), None);
    }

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
