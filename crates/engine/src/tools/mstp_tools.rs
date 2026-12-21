//! BACnet MS/TP buses through a USB to RS-485 adapter, and BACnet/IP networks
//! (`packets_bacnet_ip_scan`). `packets_mstp_listen` never sends a byte.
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
            "packets_mstp_probe",
            "Probe a silent RS-485 port for BACnet MS/TP stations",
            "For a wire where nothing talks until a computer speaks first, such as a controller's local service port: listen 2 seconds and stop without sending if anything is heard (use packets_mstp_scan then). Otherwise, from address mac, send Poll-For-Master to every master address (0 to 127) and a ReadProperty of the device's name (wildcard device) to every address, waiting briefly for each answer. Reports which addresses answered and how (master poll reply, data answer), the device instance and name when given, and the first raw bytes received, so a wire that speaks something other than MS/TP is visible too. Only reads: it writes no property.",
            "Find a controller on a service port that stays quiet until asked.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<ProbeParams>,
            packets_mstp_probe,
        ),
        spec(
            "packets_bacnet_ptp_probe",
            "Probe a serial port for a BACnet Point-To-Point link",
            "Try to open a BACnet Point-To-Point (PTP, ASHRAE 135 clause 10) session on a serial port, the BACnet standard for a direct cable to one device: send the PTP trigger, answer or send a connect request, then broadcast one Who-Is and, if a device answers with I-Am, read its name. Disconnects at the end. Reports whether a session opened, every PTP frame type received, the device found and the first raw bytes received, so a port that speaks something else is visible too. Only reads: it writes no property.",
            "Check whether a controller's serial service port speaks BACnet point-to-point, and who is on it.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<PtpProbeParams>,
            packets_bacnet_ptp_probe,
        ),
        spec(
            "packets_bacnet_ip_files_backup",
            "Back up a BACnet/IP controller's files",
            "Copy every file object of one BACnet/IP device (target, its IP address) to a folder with AtomicReadFile, saving each exactly as sent with its size and SHA-256, so the controller's setup can be kept before it is changed. Files whose name contains a word in skip (default ROC and MAIN, the vendor firmware) are left alone. Only reads: it writes nothing to the device. Vendor files stay in the vendor's own format; this tool does not decode them.",
            "Keep a copy of a network controller's files before changing it.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<IpBackupParams>,
            packets_bacnet_ip_files_backup,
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
        spec(
            "packets_bacnet_ip_scan",
            "Scan a BACnet/IP network",
            "Find and read BACnet/IP devices on the local network: ask every router which networks it reaches (Who-Is-Router-To-Network, listed under routers), broadcast a Who-Is to every network (and send it to target when given), list the devices that answer with their IP address and, for devices behind a router (for example controllers on an ARCNET or MS/TP network under a BACnet/IP router), their network and address. Then read each device as packets_mstp_points_read does (name, vendor, model, versions, and up to max_objects objects with name, present value and units), routing requests through the router when needed. Reads only and writes no property. Uses UDP port 47808; the computer's firewall must let answers in.",
            "Find every building controller on an Ethernet network, including ones wired behind it, and list its points.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::ACCESSES_NETWORK),
            Requires::Nothing,
            schema_of::<IpScanParams>,
            packets_bacnet_ip_scan,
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
pub struct ProbeParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Wire speed: 9600, 19200, 38400, 57600, 76800 or 115200 (default 115200).
    #[serde(default = "default_probe_baud")]
    pub baud: u32,
    /// Our MS/TP address, 0 to 127 (default 0). It is skipped in the sweep.
    #[serde(default)]
    pub mac: u8,
    /// Wait for each answer, 10 to 300 milliseconds (default 60).
    #[serde(default = "default_probe_wait")]
    pub wait_ms: u64,
}

fn default_probe_baud() -> u32 {
    115200
}

fn default_probe_wait() -> u64 {
    60
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PtpProbeParams {
    /// Serial port, for example COM3 or /dev/ttyUSB0.
    pub port: String,
    /// Line speed: 9600, 19200, 38400, 57600, 76800 or 115200 (default 115200).
    #[serde(default = "default_probe_baud")]
    pub baud: u32,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpBackupParams {
    /// The device's IP address, for example 192.168.10.229.
    pub target: String,
    /// This computer's address on that network, to pick the network card (default: any).
    #[serde(default)]
    pub local_ip: Option<String>,
    /// BACnet/IP UDP port (default 47808).
    #[serde(default = "default_bacnet_port")]
    pub udp_port: u16,
    /// The device's instance; the wildcard 4194303 when omitted.
    #[serde(default)]
    pub device_instance: Option<u32>,
    /// Absolute folder to save the files in; created when missing.
    pub out_dir: String,
    /// Files whose name contains any of these words (any case) are skipped; default ["ROC", "MAIN"].
    #[serde(default = "default_ip_backup_skip")]
    pub skip: Vec<String>,
    /// Largest file to copy, in bytes (default 4 MiB, at most 16 MiB).
    #[serde(default = "default_backup_max")]
    pub max_file_bytes: u32,
    /// Longest time, 10 to 900 seconds (default 300). It stops sooner when done.
    #[serde(default = "default_scan_seconds")]
    pub seconds: u32,
}

fn default_ip_backup_skip() -> Vec<String> {
    vec!["ROC".into(), "MAIN".into()]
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
        V::BitString { unused_bits, bytes } => {
            let total = (bytes.len() * 8).saturating_sub(usize::from(*unused_bits));
            let set: Vec<usize> = (0..total).filter(|i| bytes.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0)).collect();
            json!({"set_bits": set, "bits": total})
        }
        V::Date(d) => json!(date_text(*d)),
        V::Time(t) => json!(time_text(*t)),
        V::Context { tag, data } => json!({"context": tag, "hex": data.iter().map(|x| format!("{x:02x}")).collect::<String>()}),
        V::Open(n) => json!({"open": n}),
        V::Close(n) => json!({"close": n}),
        V::ObjectId(o) => {
            json!({"type": object_type::name(o.object_type).map(str::to_string).unwrap_or_else(|| o.object_type.to_string()), "instance": o.instance})
        }
    }
}

fn two(v: u8) -> String {
    if v == 255 { "??".into() } else { format!("{v:02}") }
}

/// A BACnet Date as text, `?` for fields the device left unspecified (any year, month or day).
fn date_text([y, mo, d, _]: [u8; 4]) -> String {
    let year = if y == 255 { "????".to_string() } else { (1900 + u32::from(y)).to_string() };
    format!("{year}-{}-{}", two(mo), two(d))
}

fn time_text([h, mi, s, _]: [u8; 4]) -> String {
    format!("{}:{}:{}", two(h), two(mi), two(s))
}

/// A calendar's date list: single dates, date ranges and month/week/day patterns.
fn date_list_json(values: &[craft_anything_bacnet::Value]) -> Value {
    use craft_anything_bacnet::Value as V;
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(v) = values.get(i) {
        match v {
            V::Date(d) => out.push(json!({"date": date_text(*d)})),
            V::Context { tag: 0, data } if data.len() == 4 => out.push(json!({"date": date_text([data[0], data[1], data[2], data[3]])})),
            V::Open(1) => {
                if let (Some(V::Date(a)), Some(V::Date(b))) = (values.get(i + 1), values.get(i + 2)) {
                    out.push(json!({"from": date_text(*a), "to": date_text(*b)}));
                    i += 3;
                } else {
                    out.push(json!({"unreadable": "date range"}));
                }
            }
            V::Context { tag: 2, data } if data.len() == 3 => {
                let f = |b: u8| if b == 255 { json!("any") } else { json!(b) };
                out.push(json!({"month": f(data[0]), "week_of_month": f(data[1]), "day_of_week": f(data[2])}));
            }
            V::Close(_) => {}
            other => out.push(value_json(other)),
        }
        i += 1;
    }
    json!(out)
}

fn system_status_name(s: u64) -> Value {
    match s {
        0 => json!("operational"),
        1 => json!("operational-read-only"),
        2 => json!("download-required"),
        3 => json!("download-in-progress"),
        4 => json!("non-operational"),
        5 => json!("backup-in-progress"),
        n => json!(n),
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
        property::SYSTEM_STATUS => "system_status",
        property::LOCAL_DATE => "local_date",
        property::LOCAL_TIME => "local_time",
        property::LOCATION => "location",
        property::DATABASE_REVISION => "database_revision",
        property::PROTOCOL_REVISION => "protocol_revision",
        property::APDU_TIMEOUT => "apdu_timeout_ms",
        property::PROTOCOL_SERVICES_SUPPORTED => "services_supported_bits",
        property::PROTOCOL_OBJECT_TYPES_SUPPORTED => "object_types_supported_bits",
        property::DATE_LIST => "date_list",
        property::PRIORITY => "priority",
        property::ACK_REQUIRED => "ack_required_bits",
        property::RECIPIENT_LIST => "recipient_list",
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

/// Raw bytes kept from a probe, for a wire that speaks something other than MS/TP.
const PROBE_RAW: usize = 256;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct ProbeLink<'a> {
    port: &'a craft_anything_platform::serial::Port,
    name: &'a str,
    rx: Receiver,
    raw: Vec<u8>,
    bytes: usize,
}

impl ProbeLink<'_> {
    /// Reads for `ms` milliseconds and returns the frames that arrived.
    fn read_for(&mut self, ms: u64) -> Result<Vec<Frame>, ToolError> {
        let until = Instant::now() + Duration::from_millis(ms);
        let mut buf = [0u8; 512];
        let mut out = Vec::new();
        while Instant::now() < until {
            let n = self.port.read(&mut buf).map_err(|e| ToolError::io(self.name, e))?;
            let got = buf.get(..n).unwrap_or(&[]);
            self.bytes += n;
            let room = PROBE_RAW.saturating_sub(self.raw.len());
            self.raw.extend(got.iter().take(room));
            out.extend(self.rx.push(got));
        }
        Ok(out)
    }

    fn send(&mut self, frame_type: FrameType, destination: u8, source: u8, data: Vec<u8>) -> Result<(), ToolError> {
        let bytes =
            craft_anything_bacnet::mstp::encode(&Frame { frame_type, destination, source, data }).ok_or_else(|| ToolError::invalid("frame too long"))?;
        self.port.write_all(&bytes).map_err(|e| ToolError::io(self.name, e))
    }
}

fn packets_mstp_probe(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProbeParams = parse_params(params)?;
    check_baud(p.baud)?;
    if p.mac > MAX_MASTER {
        return Err(ToolError::invalid(format!("mac must be 0 to {MAX_MASTER}")));
    }
    if !(10..=300).contains(&p.wait_ms) {
        return Err(ToolError::invalid("wait_ms must be 10 to 300"));
    }
    let port = craft_anything_platform::serial::Port::open(&p.port, p.baud, Duration::from_millis(5)).map_err(|e| open_error(&p.port, e))?;
    let mut link = ProbeLink { port: &port, name: &p.port, rx: Receiver::new(), raw: Vec::new(), bytes: 0 };
    ctx.report(None, format!("Listening on {} for 2 s before probing", p.port));
    let heard = link.read_for(2000)?;
    let mut lims = Vec::new();
    let mut answers: BTreeMap<u8, Value> = BTreeMap::new();
    let mut trace: Vec<Value> = Vec::new();
    let quiet = heard.is_empty() && link.bytes == 0;
    if quiet {
        ctx.report(None, "Sending Poll-For-Master to every master address".to_string());
        for addr in 0..=MAX_MASTER {
            ctx.cancel.check()?;
            if addr == p.mac {
                continue;
            }
            link.send(FrameType::PollForMaster, addr, p.mac, Vec::new())?;
            for f in link.read_for(p.wait_ms)? {
                if trace.len() < 40 {
                    trace.push(json!({"type": f.frame_type, "destination": f.destination, "source": f.source, "data_bytes": f.data.len()}));
                }
                if f.frame_type == FrameType::ReplyToPollForMaster && f.destination == p.mac {
                    answers.entry(f.source).or_insert_with(|| json!({"mstp_address": f.source}))["master"] = json!(true);
                }
            }
        }
        ctx.report(None, "Asking every address for its device name".to_string());
        let wildcard = ObjectId { object_type: object_type::DEVICE, instance: WILDCARD_DEVICE };
        for addr in 0..=u8::MAX {
            ctx.cancel.check()?;
            if addr == p.mac || addr == 0xFF {
                continue;
            }
            let npdu = craft_anything_bacnet::read_property_npdu(addr, wildcard, property::OBJECT_NAME, None);
            link.send(FrameType::DataExpectingReply, addr, p.mac, npdu)?;
            for f in link.read_for(p.wait_ms)? {
                if trace.len() < 40 {
                    trace.push(json!({"type": f.frame_type, "destination": f.destination, "source": f.source, "data_bytes": f.data.len()}));
                }
                if f.destination != p.mac {
                    continue;
                }
                let entry = answers.entry(f.source).or_insert_with(|| json!({"mstp_address": f.source}));
                match f.frame_type {
                    FrameType::ReplyPostponed => entry["postponed"] = json!(true),
                    t if t.carries_npdu() => match decode_npdu(&f.data) {
                        Ok(Message::ReadPropertyAck { object, values, .. }) => {
                            entry["device_instance"] = json!(object.instance);
                            entry["name"] = values.first().map(value_json).unwrap_or(Value::Null);
                        }
                        Ok(Message::Error { class, code, .. }) => entry["error"] = json!(format!("error class {class} code {code}")),
                        Ok(Message::Reject { reason, .. }) => entry["reject"] = json!(reason),
                        Ok(Message::Abort { reason, .. }) => entry["abort"] = json!(reason),
                        Ok(_) => entry["answered"] = json!(true),
                        Err(e) => entry["undecoded"] = json!(e.to_string()),
                    },
                    _ => {}
                }
            }
        }
    } else {
        lims.push(Limitation::new(
            "not_silent",
            format!(
                "{} byte(s) and {} frame(s) arrived before probing, so nothing was sent. A talking MS/TP bus is read with packets_mstp_scan.",
                link.bytes,
                heard.len()
            ),
        ));
    }
    let errors = link.rx.errors;
    if quiet && answers.is_empty() {
        lims.push(Limitation::new(
            "no_answer",
            if link.bytes > 0 {
                "Bytes came back but no MS/TP answer: the wire may use another protocol or speed (see raw_hex), or A and B are swapped."
            } else {
                "Nothing answered at this speed. Check wiring (A/B and ground), that the adapter is in RS-485 2-wire mode with echo off, and try another baud."
            },
        ));
    }
    let summary = if quiet {
        format!("Probed addresses 0 to 254 at {} baud from address {}: {} station(s) answered; {} byte(s) received.", p.baud, p.mac, answers.len(), link.bytes)
    } else {
        "The wire was already talking, so nothing was sent.".to_string()
    };
    let e = builder(ctx, "packets_mstp_probe", port_subject(&p.port), params_json(&p))
        .result(json!({
            "port": p.port,
            "baud": p.baud,
            "mac": p.mac,
            "probed": quiet,
            "answers": answers.values().collect::<Vec<_>>(),
            "bytes": link.bytes,
            "raw_hex": hex(&link.raw),
            "errors": {"header_crc": errors.header_crc, "data_crc": errors.data_crc},
            "first_frames": trace,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(answers.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

struct PtpLink<'a> {
    port: &'a craft_anything_platform::serial::Port,
    name: &'a str,
    rx: craft_anything_bacnet::ptp::Receiver,
    raw: Vec<u8>,
    bytes: usize,
    seen: Vec<Value>,
    start: Instant,
}

impl PtpLink<'_> {
    fn read_for(&mut self, ms: u64) -> Result<Vec<craft_anything_bacnet::ptp::Frame>, ToolError> {
        let until = Instant::now() + Duration::from_millis(ms);
        let mut buf = [0u8; 512];
        let mut out = Vec::new();
        while Instant::now() < until {
            let n = self.port.read(&mut buf).map_err(|e| ToolError::io(self.name, e))?;
            let got = buf.get(..n).unwrap_or(&[]);
            self.bytes += n;
            let room = PROBE_RAW.saturating_sub(self.raw.len());
            self.raw.extend(got.iter().take(room));
            for f in self.rx.push(got) {
                if self.seen.len() < 40 {
                    self.seen.push(json!({"ms": self.start.elapsed().as_millis() as u64, "type": craft_anything_bacnet::ptp::frame_type::name(f.frame_type), "data_bytes": f.data.len()}));
                }
                out.push(f);
            }
        }
        Ok(out)
    }

    fn write(&self, bytes: &[u8]) -> Result<(), ToolError> {
        self.port.write_all(bytes).map_err(|e| ToolError::io(self.name, e))
    }

    fn send(&self, frame_type: u8, data: &[u8]) -> Result<(), ToolError> {
        let bytes = craft_anything_bacnet::ptp::encode(frame_type, data).ok_or_else(|| ToolError::invalid("frame too long"))?;
        self.write(&bytes)
    }

    /// Acknowledges the peer's data frames and returns their NPDUs.
    fn data_in(&self, frames: &[craft_anything_bacnet::ptp::Frame]) -> Result<Vec<Vec<u8>>, ToolError> {
        use craft_anything_bacnet::ptp::frame_type as ft;
        let mut out = Vec::new();
        for f in frames {
            let ack = match f.frame_type {
                ft::DATA_0 => ft::DATA_ACK_0_XON,
                ft::DATA_1 => ft::DATA_ACK_1_XON,
                _ => continue,
            };
            self.send(ack, &[])?;
            out.push(f.data.clone());
        }
        Ok(out)
    }
}

fn packets_bacnet_ptp_probe(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use craft_anything_bacnet::ptp::{TRIGGER, frame_type as ft};
    let p: PtpProbeParams = parse_params(params)?;
    check_baud(p.baud)?;
    let port = craft_anything_platform::serial::Port::open(&p.port, p.baud, Duration::from_millis(5)).map_err(|e| open_error(&p.port, e))?;
    let mut link = PtpLink {
        port: &port,
        name: &p.port,
        rx: craft_anything_bacnet::ptp::Receiver::new(),
        raw: Vec::new(),
        bytes: 0,
        seen: Vec::new(),
        start: Instant::now(),
    };
    ctx.report(None, format!("Listening on {} for 1 s", p.port));
    let before = link.read_for(1000)?;
    let bytes_before = link.bytes;
    let mut steps: Vec<String> = Vec::new();
    let mut opened_by: Option<&str> = None;
    let mut pending = before;
    // 1. Trigger, and wait for the device to ask to connect.
    for attempt in 1..=2 {
        ctx.cancel.check()?;
        if pending.iter().any(|f| f.frame_type == ft::CONNECT_REQUEST) {
            break;
        }
        ctx.report(None, format!("Sending the PTP trigger (try {attempt})"));
        link.write(TRIGGER)?;
        steps.push(format!("sent trigger (try {attempt})"));
        pending = link.read_for(3000)?;
    }
    if pending.iter().any(|f| f.frame_type == ft::CONNECT_REQUEST) {
        link.send(ft::CONNECT_RESPONSE, &[])?;
        steps.push("device asked to connect; sent connect response".into());
        opened_by = Some("device");
    } else {
        // 2. Ask to connect ourselves.
        ctx.report(None, "Sending a PTP connect request".to_string());
        link.send(ft::CONNECT_REQUEST, &[])?;
        steps.push("sent connect request".into());
        let got = link.read_for(3000)?;
        if got.iter().any(|f| f.frame_type == ft::CONNECT_RESPONSE) {
            steps.push("device answered with connect response".into());
            opened_by = Some("us");
        } else if got.iter().any(|f| f.frame_type == ft::CONNECT_REQUEST) {
            link.send(ft::CONNECT_RESPONSE, &[])?;
            steps.push("device asked to connect; sent connect response".into());
            opened_by = Some("device");
        }
    }

    let mut devices: Vec<Value> = Vec::new();
    let mut npdus_seen = 0usize;
    if opened_by.is_some() {
        ctx.report(None, "Connected; sending Who-Is".to_string());
        let who_is = craft_anything_bacnet::who_is_npdu(None).map_err(|e| ToolError::invalid(e.to_string()))?;
        link.send(ft::DATA_0, &who_is)?;
        steps.push("sent Who-Is".into());
        let mut found: Option<ObjectId> = None;
        let until = Instant::now() + Duration::from_secs(4);
        while Instant::now() < until && found.is_none() {
            ctx.cancel.check()?;
            let frames = link.read_for(200)?;
            for npdu in link.data_in(&frames)? {
                npdus_seen += 1;
                if let Ok(Message::IAm(i)) = decode_npdu(&npdu) {
                    devices.push(json!({"device_instance": i.device.instance, "vendor_id": i.vendor_id, "max_apdu": i.max_apdu}));
                    found = Some(i.device);
                }
            }
        }
        if let Some(dev) = found {
            let req = craft_anything_bacnet::read_property_npdu(1, dev, property::OBJECT_NAME, None);
            link.send(ft::DATA_1, &req)?;
            steps.push("sent ReadProperty object-name".into());
            let until = Instant::now() + Duration::from_secs(3);
            'wait: while Instant::now() < until {
                ctx.cancel.check()?;
                let frames = link.read_for(200)?;
                for npdu in link.data_in(&frames)? {
                    npdus_seen += 1;
                    if let Ok(Message::ReadPropertyAck { values, .. }) = decode_npdu(&npdu) {
                        if let Some(d) = devices.first_mut() {
                            d["name"] = values.first().map(value_json).unwrap_or(Value::Null);
                        }
                        break 'wait;
                    }
                }
            }
        }
        link.send(ft::DISCONNECT_REQUEST, &[])?;
        steps.push("sent disconnect request".into());
        link.read_for(1000)?;
    }

    let mut lims = Vec::new();
    if opened_by.is_none() {
        lims.push(Limitation::new(
            "no_session",
            if link.bytes > 0 {
                "No PTP session opened, but bytes came back (see raw_hex): the port may speak another protocol or run at another speed."
            } else {
                "Nothing came back at all. Check wiring and polarity, the adapter mode (RS-485 2-wire, echo off, or RS-232 for an EIA-232 port), the speed, and that the port is set to PTP."
            },
        ));
    } else if devices.is_empty() {
        lims.push(Limitation::new("no_i_am", "A PTP session opened but no device answered Who-Is."));
    }
    let summary = match (opened_by, devices.first()) {
        (None, _) => format!("No BACnet PTP session opened at {} baud; {} byte(s) received.", p.baud, link.bytes),
        (Some(_), None) => format!("A BACnet PTP session opened at {} baud, but no device answered Who-Is.", p.baud),
        (Some(_), Some(d)) => format!("BACnet PTP works at {} baud: device {} answered.", p.baud, d["device_instance"]),
    };
    let e = builder(ctx, "packets_bacnet_ptp_probe", port_subject(&p.port), params_json(&p))
        .result(json!({
            "port": p.port,
            "baud": p.baud,
            "session_opened": opened_by.is_some(),
            "opened_by": opened_by,
            "steps": steps,
            "devices": devices,
            "data_frames_received": npdus_seen,
            "frames_received": link.seen,
            "bytes": link.bytes,
            "bytes_before_trigger": bytes_before,
            "crc_errors": link.rx.crc_errors,
            "stray_bytes": link.rx.stray_bytes,
            "raw_hex": hex(&link.raw),
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(devices.len() as u64))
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

/// Something that can put one ReadProperty to one device and wait for its answer.
trait Asker {
    /// The answer, or `None` when none came after a retry.
    fn ask(&mut self, ctx: &Ctx<'_>, object: ObjectId, property: u32, index: Option<u32>) -> Result<Option<Message>, ToolError>;
    /// Sends any confirmed request, built from an invoke id, and returns the answer (retried once).
    fn request(&mut self, ctx: &Ctx<'_>, build: &dyn Fn(u8) -> Vec<u8>) -> Result<Option<Message>, ToolError>;
    /// False once time is up or the link can no longer be used.
    fn alive(&self) -> bool;
}

/// One MS/TP station, asked through our place in the token ring.
struct MstpAsker<'a> {
    bus: &'a mut Bus,
    dest: u8,
    deadline: Instant,
    next_id: u8,
}

impl Asker for MstpAsker<'_> {
    fn ask(&mut self, ctx: &Ctx<'_>, object: ObjectId, property: u32, index: Option<u32>) -> Result<Option<Message>, ToolError> {
        self.bus.request(ctx, self.dest, &|id| craft_anything_bacnet::read_property_npdu(id, object, property, index), self.deadline, &mut self.next_id)
    }

    fn request(&mut self, ctx: &Ctx<'_>, build: &dyn Fn(u8) -> Vec<u8>) -> Result<Option<Message>, ToolError> {
        self.bus.request(ctx, self.dest, build, self.deadline, &mut self.next_id)
    }

    fn alive(&self) -> bool {
        self.bus.usable(self.deadline)
    }
}

/// Reads one device with ReadProperty, one request at a time, until done or the asker gives up.
fn read_device(ctx: &Ctx<'_>, asker: &mut dyn Asker, instance: u32, max_objects: u32) -> Result<DeviceRead, ToolError> {
    let device = ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    let mut work: VecDeque<Ask> = [
        property::OBJECT_NAME,
        property::VENDOR_NAME,
        property::MODEL_NAME,
        property::FIRMWARE_REVISION,
        property::APPLICATION_SOFTWARE_VERSION,
        property::SYSTEM_STATUS,
        property::LOCATION,
        property::LOCAL_DATE,
        property::LOCAL_TIME,
        property::DATABASE_REVISION,
        property::PROTOCOL_REVISION,
        property::APDU_TIMEOUT,
        property::PROTOCOL_SERVICES_SUPPORTED,
        property::PROTOCOL_OBJECT_TYPES_SUPPORTED,
    ]
    .into_iter()
    .map(Ask::Device)
    .chain([Ask::ListCount])
    .collect();
    let mut r = DeviceRead { info: serde_json::Map::new(), objects: BTreeMap::new(), list_count: None, error_answers: 0, no_answer: 0, unfinished: 0 };
    while asker.alive() {
        let Some(ask) = work.pop_front() else { break };
        let (obj, prop, index) = match ask {
            Ask::Device(prop) => (device, prop, None),
            Ask::ListCount => (device, property::OBJECT_LIST, Some(0)),
            Ask::ListItem(i) => (device, property::OBJECT_LIST, Some(i)),
            Ask::Prop(o, prop) => (o, prop, None),
        };
        let outcome = match asker.ask(ctx, obj, prop, index)? {
            Some(Message::ReadPropertyAck { values, object, .. }) => {
                // A device asked through the wildcard instance names its real one in the answer.
                if object.object_type == object_type::DEVICE && object.instance != WILDCARD_DEVICE && !r.info.contains_key("device_instance_reported") {
                    r.info.insert("device_instance_reported".into(), json!(object.instance));
                }
                Ok(values)
            }
            Some(Message::Error { class, code, .. }) => Err(format!("error class {class} code {code}")),
            Some(Message::Reject { reason, .. }) => Err(format!("rejected, reason {reason}")),
            Some(Message::Abort { reason, .. }) => Err(format!("aborted, reason {reason}")),
            Some(_) => Err("unexpected answer".to_string()),
            None => {
                if asker.alive() {
                    r.no_answer += 1;
                } else {
                    work.push_front(ask);
                }
                continue;
            }
        };
        if outcome.is_err() {
            r.error_answers += 1;
        }
        let first = outcome.as_ref().ok().and_then(|v| v.first().cloned());
        let all = outcome.as_ref().ok().filter(|v| v.len() > 1).map(|v| Value::Array(v.iter().map(value_json).collect()));
        let err = || json!({"error": outcome.as_ref().err()});
        match ask {
            Ask::Device(prop) => {
                let v = match (&first, prop) {
                    (Some(craft_anything_bacnet::Value::Enumerated(st)), property::SYSTEM_STATUS) => system_status_name(*st),
                    (Some(v), _) => value_json(v),
                    (None, _) => err(),
                };
                r.info.insert(property_key(prop).into(), v);
            }
            Ask::ListCount => match first {
                Some(craft_anything_bacnet::Value::Unsigned(n)) => {
                    r.list_count = Some(n);
                    let take = n.min(u64::from(max_objects)) as u32;
                    work.extend((1..=take).map(Ask::ListItem));
                }
                _ => {
                    r.info.insert("object_list".into(), json!({"error": outcome.as_ref().err().cloned().unwrap_or_else(|| "unexpected answer".into())}));
                }
            },
            Ask::ListItem(_) => {
                if let Some(craft_anything_bacnet::Value::ObjectId(o)) = first
                    && o.object_type == object_type::DEVICE
                {
                    // The device's own entry in its object list carries its real instance.
                    r.info.insert("device_instance_in_object_list".into(), json!(o.instance));
                } else if let Some(craft_anything_bacnet::Value::ObjectId(o)) = first {
                    let mut m = serde_json::Map::new();
                    m.insert("type".into(), json!(object_type::name(o.object_type).map(str::to_string).unwrap_or_else(|| o.object_type.to_string())));
                    m.insert("instance".into(), json!(o.instance));
                    r.objects.insert((o.object_type, o.instance), m);
                    work.push_back(Ask::Prop(o, property::OBJECT_NAME));
                    if has_present_value(o.object_type) {
                        work.push_back(Ask::Prop(o, property::PRESENT_VALUE));
                    }
                    if o.object_type <= object_type::ANALOG_VALUE {
                        work.push_back(Ask::Prop(o, property::UNITS));
                    }
                    // Files and programs: what is loaded, for example a controller's DDC file name.
                    let extra: &[u32] = match o.object_type {
                        object_type::FILE => &[property::DESCRIPTION, property::FILE_TYPE, property::FILE_SIZE, property::MODIFICATION_DATE],
                        object_type::PROGRAM => &[property::DESCRIPTION, property::INSTANCE_OF, property::PROGRAM_STATE],
                        object_type::CALENDAR => &[property::DATE_LIST],
                        object_type::NOTIFICATION_CLASS => &[property::PRIORITY, property::ACK_REQUIRED, property::RECIPIENT_LIST],
                        _ => &[],
                    };
                    work.extend(extra.iter().map(|prop| Ask::Prop(o, *prop)));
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
                        (_, property::DATE_LIST) if outcome.is_ok() => outcome.as_ref().map(|v| date_list_json(v)).unwrap_or_else(|_| err()),
                        (_, property::RECIPIENT_LIST) if outcome.is_ok() => {
                            outcome.as_ref().map(|v| json!(v.iter().map(value_json).collect::<Vec<_>>())).unwrap_or_else(|_| err())
                        }
                        (_, property::MODIFICATION_DATE) if date_time_text(outcome.as_ref().ok()).is_some() => json!(date_time_text(outcome.as_ref().ok())),
                        (Some(v), _) => all.clone().unwrap_or_else(|| value_json(v)),
                        (None, _) => err(),
                    };
                    m.insert(property_key(prop).into(), v);
                }
            }
        }
    }
    r.unfinished = work.len();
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
    let r = read_device(ctx, &mut MstpAsker { bus: &mut bus, dest: p.device_mac, deadline, next_id: 0 }, instance, p.max_objects)?;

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
        let r = read_device(ctx, &mut MstpAsker { bus: &mut bus, dest: *dmac, deadline, next_id: 0 }, *inst, p.max_objects)?;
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

struct BackupOpts<'a> {
    instance: u32,
    out: &'a std::path::Path,
    skip: &'a [String],
    max_file_bytes: u32,
}

/// Copies a device's file objects with AtomicReadFile (stream access), saving each as-is.
/// Returns the object count, the number of file objects found, and one record per file.
fn backup_files(ctx: &Ctx<'_>, asker: &mut dyn Asker, opts: &BackupOpts<'_>, lims: &mut Vec<Limitation>) -> Result<(u64, usize, Vec<Value>), ToolError> {
    let device = ObjectId::new(object_type::DEVICE, opts.instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    let first = |m: Option<Message>| match m {
        Some(Message::ReadPropertyAck { values, .. }) => values.into_iter().next(),
        _ => None,
    };

    // The file objects, from the object list.
    let count = match first(asker.request(ctx, &|i| craft_anything_bacnet::read_property_npdu(i, device, property::OBJECT_LIST, Some(0)))?) {
        Some(craft_anything_bacnet::Value::Unsigned(n)) => n,
        _ => 0,
    };
    let mut files = Vec::new();
    for i in 1..=count.min(2000) as u32 {
        if !asker.alive() {
            break;
        }
        if let Some(craft_anything_bacnet::Value::ObjectId(o)) =
            first(asker.request(ctx, &|n| craft_anything_bacnet::read_property_npdu(n, device, property::OBJECT_LIST, Some(i)))?)
            && o.object_type == object_type::FILE
        {
            files.push(o);
        }
    }
    ctx.report(None, format!("Found {} file object(s) in {count} object(s)", files.len()));

    let mut saved = Vec::new();
    for f in &files {
        if !asker.alive() {
            break;
        }
        let name = match first(asker.request(ctx, &|n| craft_anything_bacnet::read_property_npdu(n, *f, property::OBJECT_NAME, None))?) {
            Some(craft_anything_bacnet::Value::CharacterString(s)) => s,
            _ => format!("file{}", f.instance),
        };
        let lower = name.to_lowercase();
        if opts.skip.iter().any(|w| !w.is_empty() && lower.contains(&w.to_lowercase())) {
            saved.push(json!({"file_instance": f.instance, "name": name, "skipped": true}));
            continue;
        }
        let size = match first(asker.request(ctx, &|n| craft_anything_bacnet::read_property_npdu(n, *f, property::FILE_SIZE, None))?) {
            Some(craft_anything_bacnet::Value::Unsigned(n)) => Some(n),
            _ => None,
        };
        ctx.report(None, format!("Copying {name} ({} bytes)", size.map(|s| s.to_string()).unwrap_or_else(|| "size unknown".into())));
        let mut data: Vec<u8> = Vec::new();
        let mut problem: Option<String> = None;
        let mut complete = false;
        while asker.alive() {
            if data.len() >= opts.max_file_bytes as usize {
                problem = Some(format!("stopped at the {} byte limit", opts.max_file_bytes));
                break;
            }
            let start = data.len() as u32;
            match asker.request(ctx, &|n| craft_anything_bacnet::atomic_read_file_npdu(n, *f, start, FILE_CHUNK))? {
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
        let file_name = format!("device{}-file{}-{}.bin", opts.instance, f.instance, safe_name(&name));
        let path = opts.out.join(&file_name);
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

    Ok((count, files.len(), saved))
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
    ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    std::fs::create_dir_all(&out).map_err(|e| ToolError::io(&p.out_dir, e))?;

    let mut bus = Bus::open(&p.port, p.baud, p.mac)?;
    let deadline = bus.start + Duration::from_secs(u64::from(p.seconds));
    ctx.report(None, format!("Listening on {} for 3 s before joining at address {}", p.port, p.mac));
    bus.join(ctx, 3)?;
    let mut lims = Vec::new();
    let opts = BackupOpts { instance, out: &out, skip: &p.skip, max_file_bytes: p.max_file_bytes };
    let (count, files_found, saved) = {
        let mut asker = MstpAsker { bus: &mut bus, dest: p.device_mac, deadline, next_id: 0 };
        backup_files(ctx, &mut asker, &opts, &mut lims)?
    };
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
            format!("Found {files_found} file(s) on device {instance}; skipped {skipped}; copied {ok} completely into {}.", out.display())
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

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpScanParams {
    /// Broadcast address for Who-Is, for example 192.168.10.255 (default 255.255.255.255).
    #[serde(default)]
    pub broadcast: Option<String>,
    /// A device's IP address to also send Who-Is to directly, for example 192.168.10.229.
    #[serde(default)]
    pub target: Option<String>,
    /// This computer's address on that network, to pick the network card (default: any).
    #[serde(default)]
    pub local_ip: Option<String>,
    /// BACnet/IP UDP port (default 47808).
    #[serde(default = "default_bacnet_port")]
    pub udp_port: u16,
    /// Seconds to wait for I-Am answers, 2 to 30 (default 6).
    #[serde(default = "default_ip_wait")]
    pub wait: u32,
    /// Most objects to read per device, 1 to 500 (default 100).
    #[serde(default = "default_scan_objects")]
    pub max_objects: u32,
    /// Longest time for the whole scan, 10 to 900 seconds (default 300).
    #[serde(default = "default_scan_seconds")]
    pub seconds: u32,
    /// Devices to read through the router at target even if they never answer Who-Is, as
    /// "network:mac" (for example "2001:2" for MS/TP address 2 on network 2001).
    #[serde(default)]
    pub also_read: Vec<String>,
}

fn parse_route(s: &str) -> Result<craft_anything_bacnet::Route, ToolError> {
    let bad = || ToolError::invalid(format!("also_read {s:?} must be network:mac, for example 2001:2"));
    let (net, mac) = s.trim().split_once(':').ok_or_else(bad)?;
    let network: u16 = net.trim().parse().map_err(|_| bad())?;
    let mac: u8 = mac.trim().parse().map_err(|_| bad())?;
    if network == 0 || network == 0xFFFF {
        return Err(bad());
    }
    Ok(craft_anything_bacnet::Route { network, address: vec![mac] })
}

fn default_bacnet_port() -> u16 {
    craft_anything_bacnet::DEFAULT_PORT
}

fn default_ip_wait() -> u32 {
    6
}

/// One BACnet/IP device, asked directly or through a router.
struct IpAsker<'a> {
    sock: &'a std::net::UdpSocket,
    to: std::net::SocketAddr,
    route: Option<craft_anything_bacnet::Route>,
    deadline: Instant,
    next_id: u8,
}

/// How long to wait for one answer over IP.
const IP_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

impl Asker for IpAsker<'_> {
    fn ask(&mut self, ctx: &Ctx<'_>, object: ObjectId, property: u32, index: Option<u32>) -> Result<Option<Message>, ToolError> {
        let route = self.route.clone();
        self.request(ctx, &|id| craft_anything_bacnet::read_property_npdu_routed(id, object, property, index, route.as_ref()))
    }

    fn request(&mut self, ctx: &Ctx<'_>, build: &dyn Fn(u8) -> Vec<u8>) -> Result<Option<Message>, ToolError> {
        for _ in 0..2 {
            self.next_id = self.next_id.wrapping_add(1);
            let id = self.next_id;
            let npdu = build(id);
            let dgram = craft_anything_bacnet::bvlc_wrap(&npdu, false).map_err(|e| ToolError::invalid(e.to_string()))?;
            self.sock.send_to(&dgram, self.to).map_err(|e| ToolError::io(self.to, e))?;
            let until = (Instant::now() + IP_REPLY_TIMEOUT).min(self.deadline);
            let mut buf = [0u8; 1600];
            while Instant::now() < until {
                ctx.cancel.check()?;
                let (n, from) = match self.sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                    // Windows reports an ICMP "port unreachable" from an earlier send this way.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(ToolError::io("BACnet/IP socket", e)),
                };
                if from.ip() != self.to.ip() {
                    continue;
                }
                let Ok((npdu, _)) = craft_anything_bacnet::bvlc_unwrap(buf.get(..n).unwrap_or(&[])) else { continue };
                let Ok(m) = decode_npdu(npdu) else { continue };
                let mid = match &m {
                    Message::ReadPropertyAck { invoke_id, .. }
                    | Message::AtomicReadFileAck { invoke_id, .. }
                    | Message::Error { invoke_id, .. }
                    | Message::Reject { invoke_id, .. }
                    | Message::Abort { invoke_id, .. } => *invoke_id,
                    _ => continue,
                };
                if mid == id {
                    return Ok(Some(m));
                }
            }
            if Instant::now() >= self.deadline {
                return Ok(None);
            }
        }
        Ok(None)
    }

    fn alive(&self) -> bool {
        Instant::now() < self.deadline
    }
}

fn parse_ip(s: &str, what: &str) -> Result<std::net::Ipv4Addr, ToolError> {
    s.trim().parse().map_err(|_| ToolError::invalid(format!("{what} {s:?} is not an IPv4 address like 192.168.10.229")))
}

fn packets_bacnet_ip_files_backup(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    let p: IpBackupParams = parse_params(params)?;
    if !(10..=900).contains(&p.seconds) {
        return Err(ToolError::invalid("seconds must be 10 to 900"));
    }
    if p.max_file_bytes == 0 || p.max_file_bytes > (16 << 20) {
        return Err(ToolError::invalid("max_file_bytes must be 1 to 16777216"));
    }
    let target = parse_ip(&p.target, "target")?;
    let local = p.local_ip.as_deref().map(|l| parse_ip(l, "local_ip")).transpose()?.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let out = std::path::PathBuf::from(&p.out_dir);
    if !out.is_absolute() {
        return Err(ToolError::invalid(format!("{:?} is not an absolute folder", p.out_dir)));
    }
    let instance = p.device_instance.unwrap_or(WILDCARD_DEVICE);
    ObjectId::new(object_type::DEVICE, instance).ok_or_else(|| ToolError::invalid("device_instance must be 0 to 4194303"))?;
    std::fs::create_dir_all(&out).map_err(|e| ToolError::io(&p.out_dir, e))?;
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), 0)).map_err(|e| ToolError::io("BACnet/IP socket", e))?;
    sock.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| ToolError::io("BACnet/IP socket", e))?;
    let deadline = Instant::now() + Duration::from_secs(u64::from(p.seconds));
    let to = SocketAddr::new(IpAddr::V4(target), p.udp_port);
    let mut asker = IpAsker { sock: &sock, to, route: None, deadline, next_id: 0 };
    let mut lims = Vec::new();
    let opts = BackupOpts { instance, out: &out, skip: &p.skip, max_file_bytes: p.max_file_bytes };
    ctx.report(None, format!("Listing files on {to}"));
    let (count, files_found, saved) = backup_files(ctx, &mut asker, &opts, &mut lims)?;
    lims.push(Limitation::new(
        "raw_bytes",
        "Files are saved exactly as the controller sent them. A vendor's file stays in its own format: open it with the vendor's tools.",
    ));
    let summary = if count == 0 {
        lims.push(Limitation::new("no_object_list", "The device did not give its object list (no answer or refused), so no files were found."));
        format!("Device at {to} did not give its object list; nothing was copied.")
    } else {
        let ok = saved.iter().filter(|s| s["complete"] == true).count();
        let skipped = saved.iter().filter(|s| s["skipped"] == true).count();
        format!("Found {files_found} file(s) on the device at {to}; skipped {skipped}; copied {ok} completely into {}.", out.display())
    };
    let subject = Subject { kind: "network".into(), sha256: None, name: Some(to.to_string()) };
    let e = builder(ctx, "packets_bacnet_ip_files_backup", subject, params_json(&p))
        .result(json!({"target": to.to_string(), "device_instance": instance, "out_dir": out.display().to_string(), "object_count": count, "files": saved}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(files_found as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn packets_bacnet_ip_scan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    let p: IpScanParams = parse_params(params)?;
    if !(2..=30).contains(&p.wait) {
        return Err(ToolError::invalid("wait must be 2 to 30"));
    }
    if !(1..=500).contains(&p.max_objects) {
        return Err(ToolError::invalid("max_objects must be 1 to 500"));
    }
    if !(10..=900).contains(&p.seconds) {
        return Err(ToolError::invalid("seconds must be 10 to 900"));
    }
    let broadcast = match &p.broadcast {
        Some(b) => parse_ip(b, "broadcast")?,
        None => Ipv4Addr::BROADCAST,
    };
    let target = p.target.as_deref().map(|t| parse_ip(t, "target")).transpose()?;
    let extra_routes = p.also_read.iter().map(|r| parse_route(r)).collect::<Result<Vec<_>, _>>()?;
    if !extra_routes.is_empty() && target.is_none() {
        return Err(ToolError::invalid("also_read needs target: the router's IP address"));
    }
    let local = p.local_ip.as_deref().map(|l| parse_ip(l, "local_ip")).transpose()?.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let deadline = Instant::now() + Duration::from_secs(u64::from(p.seconds));
    let mut lims = Vec::new();

    // Answers to a broadcast Who-Is are often broadcast to the BACnet port, so listen on it when free.
    let (sock, on_bacnet_port) = match UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), p.udp_port)) {
        Ok(s) => (s, true),
        Err(_) => (UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), 0)).map_err(|e| ToolError::io("BACnet/IP socket", e))?, false),
    };
    if !on_bacnet_port {
        lims.push(Limitation::new(
            "port_busy",
            format!("UDP port {} is in use by another program (WebCTRL or another BACnet tool?), so a spare port was used; devices that answer only by broadcast to {} will be missed. Close the other program and run again.", p.udp_port, p.udp_port),
        ));
    }
    sock.set_broadcast(true).map_err(|e| ToolError::io("BACnet/IP socket", e))?;
    sock.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| ToolError::io("BACnet/IP socket", e))?;

    let who_is = craft_anything_bacnet::who_is_npdu_global(None).map_err(|e| ToolError::invalid(e.to_string()))?;
    let dgram = craft_anything_bacnet::bvlc_wrap(&who_is, true).map_err(|e| ToolError::invalid(e.to_string()))?;
    let who_router = craft_anything_bacnet::bvlc_wrap(&craft_anything_bacnet::who_is_router_npdu(), true).map_err(|e| ToolError::invalid(e.to_string()))?;
    ctx.report(None, format!("Sending Who-Is and Who-Is-Router-To-Network to {broadcast}{}", target.map(|t| format!(" and {t}")).unwrap_or_default()));
    let mut sent_to = Vec::new();
    for to in std::iter::once(broadcast).chain(target) {
        let addr = SocketAddr::new(IpAddr::V4(to), p.udp_port);
        match sock.send_to(&who_router, addr).and_then(|_| sock.send_to(&dgram, addr)) {
            Ok(_) => sent_to.push(to.to_string()),
            Err(e) => lims.push(Limitation::new("send_failed", format!("Couldn't send to {to}: {e}"))),
        }
    }
    // Routers that answered: (IP) -> networks they reach.
    let mut routers: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    let mut network_rejects = 0u64;

    // Collect I-Am answers: (instance) -> (reply address, route, json).
    let mut found: BTreeMap<u32, (SocketAddr, Option<craft_anything_bacnet::Route>, Value)> = BTreeMap::new();
    let until = (Instant::now() + Duration::from_secs(u64::from(p.wait))).min(deadline);
    let mut buf = [0u8; 1600];
    let mut datagrams = 0u64;
    while Instant::now() < until {
        ctx.cancel.check()?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::ConnectionReset) => continue,
            Err(e) => return Err(ToolError::io("BACnet/IP socket", e)),
        };
        datagrams += 1;
        let Ok((npdu, forwarded)) = craft_anything_bacnet::bvlc_unwrap(buf.get(..n).unwrap_or(&[])) else { continue };
        let reply_to = match forwarded {
            Some((ip, port)) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
            None => from,
        };
        let i = match decode_npdu(npdu) {
            Ok(Message::IAm(i)) => i,
            Ok(Message::IAmRouter { networks }) => {
                let list = routers.entry(reply_to.to_string()).or_default();
                for n in networks {
                    if !list.contains(&n) {
                        list.push(n);
                    }
                }
                continue;
            }
            Ok(Message::NetworkMessage { message_type: 3 }) => {
                network_rejects += 1;
                continue;
            }
            _ => continue,
        };
        let route = craft_anything_bacnet::npdu_source(npdu).map(|(network, address)| craft_anything_bacnet::Route { network, address });
        let mut d = json!({"device_instance": i.device.instance, "ip": reply_to.to_string(), "vendor_id": i.vendor_id, "max_apdu": i.max_apdu});
        if let Some(r) = &route {
            d["routed"] = json!({"network": r.network, "address": r.address.iter().map(|b| format!("{b:02x}")).collect::<String>()});
        }
        found.insert(i.device.instance, (reply_to, route, d));
    }
    ctx.report(None, format!("{} device(s) answered", found.len()));

    let mut reads = Vec::new();
    for (i, (inst, (to, route, _))) in found.iter().enumerate() {
        if Instant::now() >= deadline {
            break;
        }
        ctx.report(None, format!("Reading device {inst} ({} of {})", i + 1, found.len()));
        let mut asker = IpAsker { sock: &sock, to: *to, route: route.clone(), deadline, next_id: 0 };
        let r = read_device(ctx, &mut asker, *inst, p.max_objects)?;
        device_limits(&r, p.max_objects, &mut lims);
        let mut j = r.to_json(0, *inst);
        if let Some(m) = j.as_object_mut() {
            m.remove("device_mac");
            m.insert("ip".into(), json!(to.to_string()));
            if let Some(rt) = route {
                m.insert("routed".into(), json!({"network": rt.network, "address": rt.address.iter().map(|b| format!("{b:02x}")).collect::<String>()}));
            }
        }
        reads.push(j);
    }
    for rt in &extra_routes {
        let Some(router) = target else { break };
        if Instant::now() >= deadline {
            break;
        }
        if found.values().any(|(_, r, _)| r.as_ref() == Some(rt)) {
            continue;
        }
        ctx.report(None, format!("Reading network {} address {} through {router}", rt.network, rt.address.first().copied().unwrap_or(0)));
        let to = SocketAddr::new(IpAddr::V4(router), p.udp_port);
        let mut asker = IpAsker { sock: &sock, to, route: Some(rt.clone()), deadline, next_id: 0 };
        let r = read_device(ctx, &mut asker, WILDCARD_DEVICE, p.max_objects)?;
        device_limits(&r, p.max_objects, &mut lims);
        let mut j = r.to_json(0, WILDCARD_DEVICE);
        if let Some(m) = j.as_object_mut() {
            m.remove("device_mac");
            m.insert("ip".into(), json!(to.to_string()));
            m.insert("routed".into(), json!({"network": rt.network, "address": hex(&rt.address), "asked_without_i_am": true}));
        }
        reads.push(j);
    }
    if found.is_empty() && reads.is_empty() {
        lims.push(Limitation::new(
            "no_answer",
            "No device answered. Check that this computer has an address on the controllers' network (for example 192.168.10.x), that the firewall allows UDP 47808 in, and try target with a controller's IP.",
        ));
    } else if reads.len() < found.len() {
        lims.push(Limitation::new("time", format!("Time ran out after {} of {} device(s); run again with more seconds.", reads.len(), found.len())));
    }
    let points: usize = reads.iter().filter_map(|r| r["objects"].as_array().map(Vec::len)).sum();
    let routed = found.values().filter(|(_, r, _)| r.is_some()).count();
    if !found.is_empty() && routers.is_empty() {
        lims.push(Limitation::new(
            "no_router",
            "No device answered Who-Is-Router-To-Network, so nothing here routes to another BACnet network. A controller with a second network port (ARCNET or MS/TP) passes on traffic only once that port is set up as a routed network with its own network number.",
        ));
    } else if routed == 0 && !routers.is_empty() {
        lims.push(Limitation::new(
            "router_empty",
            "A router lists other networks, but no device on them answered Who-Is. Check wiring, addresses and baud rate on those networks.",
        ));
    }
    let router_text = if routers.is_empty() {
        "no router answered".to_string()
    } else {
        routers
            .iter()
            .map(|(ip, nets)| format!("{ip} routes to network(s) {}", nets.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let summary = format!(
        "{} device(s) answered Who-Is ({routed} behind a router); read {} device(s), {points} point(s) in all. Routers: {router_text}.",
        found.len(),
        reads.len()
    );
    let subject = Subject { kind: "network".into(), sha256: None, name: Some(broadcast.to_string()) };
    let e = builder(ctx, "packets_bacnet_ip_scan", subject, params_json(&p))
        .result(json!({
            "who_is_sent_to": sent_to,
            "listening_on_bacnet_port": on_bacnet_port,
            "datagrams_received": datagrams,
            "routers": routers.iter().map(|(ip, nets)| json!({"ip": ip, "networks": nets})).collect::<Vec<_>>(),
            "reject_message_to_network": network_rejects,
            "devices_found": found.values().map(|(_, _, d)| d.clone()).collect::<Vec<_>>(),
            "devices": reads,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(found.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use serde_json::json;

    #[test]
    fn ip_scan_refuses_bad_addresses_before_sending() {
        let e = Engine::new(crate::testing::session());
        for bad in [json!({"target": "192.168.10"}), json!({"broadcast": "nowhere"}), json!({"wait": 0})] {
            assert!(e.call("packets_bacnet_ip_scan", bad.clone(), CallOptions::new(Caller::Mcp)).is_err(), "{bad}");
        }
    }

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
