//! BACnet MS/TP buses heard through a USB to RS-485 adapter. The tools only listen: they never
//! send a byte, so they never take the token, answer a poll or change a controller.

use super::native_common::{params_json, spec};
use super::static_input::builder;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_bacnet::mstp::{FrameType, Receiver};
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
    if !BAUD_RATES.contains(&p.baud) {
        return Err(ToolError::invalid(format!("{} is not an MS/TP baud rate", p.baud)).with_remediation("Use 9600, 19200, 38400, 57600, 76800 or 115200."));
    }
    if !(1..=MAX_SECONDS).contains(&p.seconds) {
        return Err(ToolError::invalid(format!("seconds must be 1 to {MAX_SECONDS}")));
    }
    let port = craft_anything_platform::serial::Listener::open(&p.port, p.baud, Duration::from_millis(200))
        .map_err(|e| ToolError::io(&p.port, e).with_remediation("Check the port name with packets_serial_ports_list and that no other program has it open."))?;
    ctx.report(None, format!("Listening on {} at {} baud for {} s", p.port, p.baud, p.seconds));

    let mut rx = Receiver::new();
    let mut buf = [0u8; 512];
    let mut total = 0usize;
    let mut frames = 0u64;
    let mut by_type: BTreeMap<String, u64> = BTreeMap::new();
    let mut masters = BTreeSet::new();
    let mut senders = BTreeSet::new();
    let mut devices: BTreeMap<u32, Value> = BTreeMap::new();
    let mut undecoded = 0u64;
    let deadline = Instant::now() + Duration::from_secs(u64::from(p.seconds));
    while Instant::now() < deadline && total < MAX_BYTES {
        ctx.cancel.check()?;
        let n = port.read(&mut buf).map_err(|e| ToolError::io(&p.port, e))?;
        total += n;
        for f in rx.push(buf.get(..n).unwrap_or(&[])) {
            frames += 1;
            let kind = serde_json::to_value(f.frame_type).ok().map(|v| v.to_string().trim_matches('"').to_string()).unwrap_or_default();
            *by_type.entry(kind).or_default() += 1;
            if matches!(f.frame_type, FrameType::Token | FrameType::PollForMaster) {
                masters.insert(f.source);
            }
            if f.frame_type.carries_npdu() {
                senders.insert(f.source);
                match decode_npdu(&f.data) {
                    Ok(Message::IAm(i)) => {
                        devices.insert(
                            i.device.instance,
                            json!({"device_instance": i.device.instance, "mstp_address": f.source, "vendor_id": i.vendor_id, "max_apdu": i.max_apdu}),
                        );
                    }
                    Ok(_) => {}
                    Err(_) => undecoded += 1,
                }
            }
        }
    }

    let errors = rx.errors;
    let crc_errors = errors.header_crc + errors.data_crc;
    let mut lims = vec![Limitation::new(
        "listen_only",
        "Nothing was sent, so only devices that spoke while listening appear; a device announces itself (I-Am) only when another station asks or it restarts.",
    )];
    if total == 0 {
        lims.push(Limitation::new(
            "no_bytes",
            "No bytes arrived. Check the wiring, that the adapter is set to RS-485 2-wire with echo off, and that the bus is powered.",
        ));
    } else if frames == 0 || crc_errors > frames {
        lims.push(Limitation::new(
            "likely_wrong_settings",
            "Bytes arrived but few or no good frames: the baud rate is probably wrong, or the A and B wires are swapped.",
        ));
    }
    if total >= MAX_BYTES {
        lims.push(Limitation::new("byte_cap", "Stopped early at the 4 MiB limit."));
    }
    if errors.too_long > 0 {
        lims.push(Limitation::new(
            "oversized_frames",
            "Some frames were longer than standard MS/TP allows and were skipped (extended frames are not read yet).",
        ));
    }
    let summary = format!(
        "Heard {frames} frame(s) from {} master(s) in {} s at {} baud; {} device(s) announced themselves; {crc_errors} CRC error(s).",
        masters.len(),
        p.seconds,
        p.baud,
        devices.len()
    );
    let e = builder(ctx, "packets_mstp_listen", port_subject(&p.port), params_json(&p))
        .result(json!({
            "port": p.port,
            "baud": p.baud,
            "seconds": p.seconds,
            "bytes": total,
            "frames": frames,
            "frames_by_type": by_type,
            "masters": masters,
            "data_senders": senders,
            "devices": devices.into_values().collect::<Vec<_>>(),
            "undecoded_data_frames": undecoded,
            "errors": errors,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(frames))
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
    }
}
