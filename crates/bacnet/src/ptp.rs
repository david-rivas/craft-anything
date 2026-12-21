//! BACnet Point-To-Point (ASHRAE 135 clause 10) framing, for a direct serial link to one device.
//!
//! A frame is the preamble `55 FF`, a frame type, a two-octet length (high first), a header CRC,
//! then the data and a two-octet data CRC (low first) when the length is not zero. The CRCs are
//! the MS/TP ones. After the preamble, the octets 10, 11 and 13 (hex) are sent as 10 followed by
//! the octet with its top bit set, so they never look like flow control.

use crate::mstp::{data_crc_step, header_crc_step};

/// Sent by the caller before any frame, to wake the other side's PTP layer.
pub const TRIGGER: &[u8] = b"BACnet\r";

const PREAMBLE_1: u8 = 0x55;
const PREAMBLE_2: u8 = 0xFF;
const DLE: u8 = 0x10;
/// Longest data a frame carries.
pub const MAX_DATA: usize = 501;

/// PTP frame types.
pub mod frame_type {
    pub const HEARTBEAT_XOFF: u8 = 0x00;
    pub const HEARTBEAT_XON: u8 = 0x01;
    pub const DATA_0: u8 = 0x02;
    pub const DATA_1: u8 = 0x03;
    pub const DATA_ACK_0_XON: u8 = 0x06;
    pub const DATA_ACK_1_XON: u8 = 0x07;
    pub const CONNECT_REQUEST: u8 = 0x0C;
    pub const CONNECT_RESPONSE: u8 = 0x0D;
    pub const DISCONNECT_REQUEST: u8 = 0x0E;
    pub const DISCONNECT_RESPONSE: u8 = 0x0F;

    /// A short name for a frame type, for reports.
    pub fn name(t: u8) -> &'static str {
        match t {
            0x00 => "heartbeat-xoff",
            0x01 => "heartbeat-xon",
            0x02 => "data-0",
            0x03 => "data-1",
            0x04 => "data-ack-0-xoff",
            0x05 => "data-ack-1-xoff",
            0x06 => "data-ack-0-xon",
            0x07 => "data-ack-1-xon",
            0x08 => "data-nak-0-xoff",
            0x09 => "data-nak-1-xoff",
            0x0A => "data-nak-0-xon",
            0x0B => "data-nak-1-xon",
            0x0C => "connect-request",
            0x0D => "connect-response",
            0x0E => "disconnect-request",
            0x0F => "disconnect-response",
            0x14 => "test-request",
            0x15 => "test-response",
            _ => "other",
        }
    }
}

/// One PTP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: u8,
    pub data: Vec<u8>,
}

fn escape_into(out: &mut Vec<u8>, b: u8) {
    if matches!(b, 0x10 | 0x11 | 0x13) {
        out.push(DLE);
        out.push(b | 0x80);
    } else {
        out.push(b);
    }
}

/// Builds a frame's bytes as sent on the wire, or None when the data is too long.
pub fn encode(frame_type: u8, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > MAX_DATA {
        return None;
    }
    let len = u16::try_from(data.len()).ok()?.to_be_bytes();
    let header = [frame_type, len[0], len[1]];
    let hcrc = !header.iter().fold(0xFF, |c, b| header_crc_step(*b, c));
    let mut out = vec![PREAMBLE_1, PREAMBLE_2];
    for b in header.iter().chain(std::iter::once(&hcrc)) {
        escape_into(&mut out, *b);
    }
    if !data.is_empty() {
        let dcrc = !data.iter().fold(0xFFFF, |c, b| data_crc_step(*b, c));
        for b in data.iter().chain(dcrc.to_le_bytes().iter()) {
            escape_into(&mut out, *b);
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Preamble,
    Body,
}

/// Pulls PTP frames out of a byte stream, skipping noise and frames with bad CRCs.
#[derive(Debug, Clone)]
pub struct Receiver {
    state: State,
    escaped: bool,
    body: Vec<u8>,
    /// Frames dropped for a bad header or data CRC.
    pub crc_errors: u64,
    /// Bytes seen outside any frame (for example a modem or another protocol).
    pub stray_bytes: u64,
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Receiver {
    pub fn new() -> Self {
        Self { state: State::Idle, escaped: false, body: Vec::new(), crc_errors: 0, stray_bytes: 0 }
    }

    /// Feeds bytes in and returns the complete frames they finish.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        for &b in bytes {
            if let Some(f) = self.step(b) {
                out.push(f);
            }
        }
        out
    }

    fn step(&mut self, b: u8) -> Option<Frame> {
        match self.state {
            State::Idle => {
                if b == PREAMBLE_1 {
                    self.state = State::Preamble;
                } else {
                    self.stray_bytes += 1;
                }
                None
            }
            State::Preamble => {
                if b == PREAMBLE_2 {
                    self.state = State::Body;
                    self.body.clear();
                    self.escaped = false;
                } else if b != PREAMBLE_1 {
                    self.stray_bytes += 2;
                    self.state = State::Idle;
                }
                None
            }
            State::Body => {
                if self.escaped {
                    self.escaped = false;
                    self.body.push(b & 0x7F);
                } else if b == DLE {
                    self.escaped = true;
                    return None;
                } else {
                    self.body.push(b);
                }
                self.finish()
            }
        }
    }

    fn finish(&mut self) -> Option<Frame> {
        let header = self.body.get(..4)?;
        let (t, len_hi, len_lo, hcrc) = (header[0], header[1], header[2], header[3]);
        if !header.iter().take(3).fold(0xFF, |c, x| header_crc_step(*x, c)) != hcrc {
            self.crc_errors += 1;
            self.state = State::Idle;
            return None;
        }
        let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if len > MAX_DATA {
            self.crc_errors += 1;
            self.state = State::Idle;
            return None;
        }
        if len == 0 {
            self.state = State::Idle;
            return Some(Frame { frame_type: t, data: Vec::new() });
        }
        if self.body.len() < 4 + len + 2 {
            return None;
        }
        self.state = State::Idle;
        let rest = self.body.get(4..4 + len + 2)?;
        if rest.iter().fold(0xFFFF, |c, x| data_crc_step(*x, c)) != 0xF0B8 {
            self.crc_errors += 1;
            return None;
        }
        Some(Frame { frame_type: t, data: rest.get(..len)?.to_vec() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_through_escapes_and_noise() {
        // Data holding every escaped octet, so both the data and (often) the CRC need escapes.
        let data = vec![0x01, 0x10, 0x11, 0x13, 0x55, 0xFF, 0x90];
        let wire = encode(frame_type::DATA_0, &data).unwrap();
        assert!(wire.len() > 2 + 4 + data.len() + 2, "escapes lengthen the frame");
        let mut stream = vec![0x00, 0x42, 0x55];
        stream.extend(encode(frame_type::CONNECT_REQUEST, &[]).unwrap());
        stream.extend(&wire);
        let mut rx = Receiver::new();
        let frames = rx.push(&stream);
        assert_eq!(frames, vec![Frame { frame_type: frame_type::CONNECT_REQUEST, data: vec![] }, Frame { frame_type: frame_type::DATA_0, data }]);
        assert_eq!(rx.crc_errors, 0);
    }

    #[test]
    fn a_damaged_frame_is_dropped() {
        let mut wire = encode(frame_type::DATA_1, &[1, 2, 3]).unwrap();
        if let Some(b) = wire.get_mut(7) {
            *b ^= 0x01;
        }
        let mut rx = Receiver::new();
        assert!(rx.push(&wire).is_empty());
        assert!(rx.crc_errors > 0);
    }
}
