//! BACnet MS/TP framing (ASHRAE 135 clause 9) for listening on an RS-485 bus.
//!
//! [`Receiver`] turns bytes read from a serial port into frames and checks both CRCs. It only
//! reads: nothing here builds a token or answers a poll, so a listener never joins the ring.

use serde::Serialize;

const PREAMBLE_1: u8 = 0x55;
const PREAMBLE_2: u8 = 0xFF;
/// Largest data field of a standard (non-extended) frame.
pub const MAX_DATA: usize = 501;
/// What the header CRC register holds after a good header and its CRC octet.
const HEADER_RESIDUE: u8 = 0x55;
/// What the data CRC register holds after good data and its two CRC octets.
const DATA_RESIDUE: u16 = 0xF0B8;

/// MS/TP frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameType {
    Token,
    PollForMaster,
    ReplyToPollForMaster,
    TestRequest,
    TestResponse,
    DataExpectingReply,
    DataNotExpectingReply,
    ReplyPostponed,
    /// 8 to 31 are reserved; 32 and up are extended (COBS) or proprietary frames.
    Other(u8),
}

impl FrameType {
    pub fn from_u8(b: u8) -> Self {
        match b {
            0 => Self::Token,
            1 => Self::PollForMaster,
            2 => Self::ReplyToPollForMaster,
            3 => Self::TestRequest,
            4 => Self::TestResponse,
            5 => Self::DataExpectingReply,
            6 => Self::DataNotExpectingReply,
            7 => Self::ReplyPostponed,
            n => Self::Other(n),
        }
    }

    /// Frames whose data is a BACnet NPDU.
    pub fn carries_npdu(self) -> bool {
        matches!(self, Self::DataExpectingReply | Self::DataNotExpectingReply)
    }
}

/// One frame read from the bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Frame {
    pub frame_type: FrameType,
    pub destination: u8,
    pub source: u8,
    pub data: Vec<u8>,
}

/// One step of the header CRC (polynomial x^8 + x^7 + 1), as given in ASHRAE 135 Annex G.1.
pub fn header_crc_step(data: u8, crc: u8) -> u8 {
    let mut c = u16::from(crc ^ data);
    c = c ^ (c << 1) ^ (c << 2) ^ (c << 3) ^ (c << 4) ^ (c << 5) ^ (c << 6) ^ (c << 7);
    ((c & 0xFE) ^ ((c >> 8) & 1)) as u8
}

/// One step of the data CRC (CRC-CCITT, x^16 + x^12 + x^5 + 1), as given in ASHRAE 135 Annex G.2.
pub fn data_crc_step(data: u8, crc: u16) -> u16 {
    let low = u32::from((crc & 0xFF) as u8 ^ data);
    let c = u32::from(crc >> 8) ^ (low << 8) ^ (low << 3) ^ (low << 12) ^ (low >> 4) ^ (low & 0x0F) ^ ((low & 0x0F) << 7);
    (c & 0xFFFF) as u16
}

/// Builds a frame's bytes. Used by tests and by future sending code; the listener never sends.
pub fn encode(frame: &Frame) -> Option<Vec<u8>> {
    if frame.data.len() > MAX_DATA {
        return None;
    }
    let ft = match frame.frame_type {
        FrameType::Token => 0,
        FrameType::PollForMaster => 1,
        FrameType::ReplyToPollForMaster => 2,
        FrameType::TestRequest => 3,
        FrameType::TestResponse => 4,
        FrameType::DataExpectingReply => 5,
        FrameType::DataNotExpectingReply => 6,
        FrameType::ReplyPostponed => 7,
        FrameType::Other(n) => n,
    };
    let len = u16::try_from(frame.data.len()).ok()?.to_be_bytes();
    let header = [ft, frame.destination, frame.source, len[0], len[1]];
    let mut out = vec![PREAMBLE_1, PREAMBLE_2];
    out.extend_from_slice(&header);
    out.push(!header.iter().fold(0xFF, |c, b| header_crc_step(*b, c)));
    if !frame.data.is_empty() {
        out.extend_from_slice(&frame.data);
        let crc = !frame.data.iter().fold(0xFFFF, |c, b| data_crc_step(*b, c));
        out.extend_from_slice(&crc.to_le_bytes());
    }
    Some(out)
}

/// Counts of what the receiver threw away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Errors {
    pub header_crc: u64,
    pub data_crc: u64,
    /// Frames longer than a standard frame allows; usually a wrong baud rate.
    pub too_long: u64,
    /// Bytes outside any frame (line noise, or another protocol on the wire).
    pub stray_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Idle,
    Preamble,
    Header,
    Data { len: usize },
}

/// Turns a byte stream into frames, resynchronising on the preamble after any error.
#[derive(Debug, Clone)]
pub struct Receiver {
    state: State,
    buf: Vec<u8>,
    pub errors: Errors,
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Receiver {
    pub fn new() -> Self {
        Self { state: State::Idle, buf: Vec::with_capacity(MAX_DATA + 8), errors: Errors::default() }
    }

    /// Feeds bytes and returns the frames they complete.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Frame> {
        let mut frames = Vec::new();
        for &b in bytes {
            if let Some(f) = self.step(b) {
                frames.push(f);
            }
        }
        frames
    }

    fn step(&mut self, b: u8) -> Option<Frame> {
        match self.state {
            State::Idle => {
                if b == PREAMBLE_1 {
                    self.state = State::Preamble;
                } else if b != PREAMBLE_2 {
                    // 0xFF is the optional pad after a frame, not noise.
                    self.errors.stray_bytes += 1;
                }
                None
            }
            State::Preamble => {
                self.state = match b {
                    PREAMBLE_2 => {
                        self.buf.clear();
                        State::Header
                    }
                    PREAMBLE_1 => State::Preamble,
                    _ => {
                        self.errors.stray_bytes += 2;
                        State::Idle
                    }
                };
                None
            }
            State::Header => {
                self.buf.push(b);
                if self.buf.len() < 6 {
                    return None;
                }
                let header = std::mem::take(&mut self.buf);
                self.state = State::Idle;
                if header.iter().fold(0xFF, |c, b| header_crc_step(*b, c)) != HEADER_RESIDUE {
                    self.errors.header_crc += 1;
                    return None;
                }
                let (&[ft, dst, src, hi, lo], _) = header.split_first_chunk::<5>()?;
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                let frame_type = FrameType::from_u8(ft);
                if len == 0 {
                    return Some(Frame { frame_type, destination: dst, source: src, data: Vec::new() });
                }
                if len > MAX_DATA {
                    self.errors.too_long += 1;
                    return None;
                }
                self.buf = vec![ft, dst, src];
                self.state = State::Data { len };
                None
            }
            State::Data { len } => {
                self.buf.push(b);
                // 3 header octets kept, then the data, then 2 CRC octets.
                if self.buf.len() < 3 + len + 2 {
                    return None;
                }
                self.state = State::Idle;
                let all = std::mem::take(&mut self.buf);
                let body = all.get(3..)?;
                if body.iter().fold(0xFFFF, |c, b| data_crc_step(*b, c)) != DATA_RESIDUE {
                    self.errors.data_crc += 1;
                    return None;
                }
                let (&[ft, dst, src], _) = all.split_first_chunk::<3>()?;
                Some(Frame { frame_type: FrameType::from_u8(ft), destination: dst, source: src, data: body.get(..len)?.to_vec() })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_crc_is_crc16_x25() {
        // CRC-16/X-25's published check value for "123456789".
        let crc = !b"123456789".iter().fold(0xFFFF, |c, b| data_crc_step(*b, c));
        assert_eq!(crc, 0x906E);
    }

    #[test]
    fn header_crc_matches_a_bitwise_crc8() {
        // The same polynomial computed bit by bit, LSB first, as a cross-check of Annex G.1's form.
        fn bitwise(data: &[u8]) -> u8 {
            let mut crc = 0xFFu8;
            for b in data {
                crc ^= b;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { (crc >> 1) ^ 0x81 } else { crc >> 1 };
                }
            }
            crc
        }
        for header in [[0u8, 0x10, 0x05, 0, 0], [6, 0xFF, 0x7F, 0x01, 0xF5], [1, 2, 3, 4, 5]] {
            assert_eq!(header.iter().fold(0xFF, |c, b| header_crc_step(*b, c)), bitwise(&header));
        }
    }

    #[test]
    fn frames_survive_noise_and_bad_crcs() {
        let token = Frame { frame_type: FrameType::Token, destination: 0x10, source: 0x05, data: vec![] };
        let data = Frame { frame_type: FrameType::DataNotExpectingReply, destination: 0xFF, source: 0x07, data: vec![1, 0, 0x10, 0x08] };
        let mut corrupt = encode(&data).unwrap();
        if let Some(last) = corrupt.last_mut() {
            *last ^= 1;
        }
        let mut stream = vec![0x00, 0x13, 0x55];
        stream.extend(encode(&token).unwrap());
        stream.push(0xFF);
        stream.extend(corrupt);
        stream.extend(encode(&data).unwrap());
        let mut rx = Receiver::new();
        // Fed one byte at a time, as a serial port may deliver them.
        let got: Vec<Frame> = stream.chunks(1).flat_map(|c| rx.push(c)).collect();
        assert_eq!(got, vec![token, data]);
        assert_eq!(rx.errors.data_crc, 1);
        assert!(rx.errors.stray_bytes > 0);
    }

    #[test]
    fn data_frames_carry_npdus() {
        // An I-Am NPDU as a broadcast MS/TP data frame decodes through the shared NPDU reader.
        let npdu = vec![0x01, 0x00, 0x10, 0x00, 0xC4, 0x02, 0x00, 0x00, 0x2A, 0x22, 0x01, 0xE0, 0x91, 0x03, 0x21, 0x18];
        let f = Frame { frame_type: FrameType::DataNotExpectingReply, destination: 0xFF, source: 3, data: npdu };
        let got = Receiver::new().push(&encode(&f).unwrap());
        assert!(got[0].frame_type.carries_npdu());
        assert!(matches!(crate::decode_npdu(&got[0].data), Ok(crate::Message::IAm(_))));
    }
}
