//! BACnet MS/TP framing (ASHRAE 135 clause 9) for listening on an RS-485 bus.
//!
//! [`Receiver`] turns bytes read from a serial port into frames and checks both CRCs.
//! [`WhoIsStation`] is the smallest master that can ask who is on the bus: it answers a poll for
//! its own address, and when handed the token sends one Who-Is and passes the token on.
//! [`Client`] sends confirmed requests (such as ReadProperty) to one device, one per token.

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

/// Highest master address MS/TP allows.
pub const MAX_MASTER: u8 = 127;

/// What a short-lived master knows about the token ring, shared by [`WhoIsStation`] and
/// [`Client`].
///
/// It stays quiet until [`Ring::arm`], so the caller can first listen and learn which addresses
/// are in use, and refuses to speak if another station uses its address. On a token it passes the
/// token to the next master it has heard, as clause 9 asks, so the ring keeps every station.
#[derive(Debug, Clone)]
pub struct Ring {
    pub mac: u8,
    armed: bool,
    pub masters: std::collections::BTreeSet<u8>,
    /// Frames from another station on our address. One could be line noise that passed the
    /// 8-bit header CRC, so two are needed before [`Ring::conflict`] is set.
    pub address_hits: u64,
    pub conflict: bool,
    pub polls_answered: u64,
    pub tokens: u64,
}

impl Ring {
    pub fn new(mac: u8) -> Option<Self> {
        (mac <= MAX_MASTER).then(|| Self { mac, armed: false, masters: Default::default(), address_hits: 0, conflict: false, polls_answered: 0, tokens: 0 })
    }

    /// Lets the station answer polls and take the token from now on.
    pub fn arm(&mut self) {
        self.armed = true;
    }

    /// The master after ours in address order, wrapping; the sender when it is the only one heard.
    pub fn next_station(&self, from: u8) -> u8 {
        self.masters.range(self.mac.saturating_add(1)..).next().or_else(|| self.masters.iter().next()).copied().unwrap_or(from)
    }

    pub fn frame(&self, frame_type: FrameType, destination: u8, data: Vec<u8>) -> Vec<u8> {
        encode(&Frame { frame_type, destination, source: self.mac, data }).unwrap_or_default()
    }

    /// Learns from one frame. Returns true when the frame is addressed to us and we may act on it.
    fn observe(&mut self, f: &Frame) -> bool {
        if f.source == self.mac {
            // Our own frames come back only when the adapter echoes; before we spoke it is
            // another station on our address.
            if self.polls_answered == 0 && self.tokens == 0 {
                self.address_hits += 1;
                self.conflict |= self.address_hits >= 2;
            }
            return false;
        }
        if matches!(f.frame_type, FrameType::Token | FrameType::PollForMaster) && f.source <= MAX_MASTER {
            self.masters.insert(f.source);
        }
        if f.frame_type == FrameType::Token && f.destination <= MAX_MASTER && f.destination != self.mac {
            self.masters.insert(f.destination);
        }
        self.armed && !self.conflict && f.destination == self.mac
    }

    fn poll_reply(&mut self, f: &Frame) -> Vec<u8> {
        self.polls_answered += 1;
        self.frame(FrameType::ReplyToPollForMaster, f.source, Vec::new())
    }
}

/// A short-lived master that joins the token ring only to broadcast one Who-Is. It sends nothing
/// but poll replies, the one Who-Is and token passes.
#[derive(Debug, Clone)]
pub struct WhoIsStation {
    pub ring: Ring,
    who_is: Vec<u8>,
    pub who_is_sent: bool,
}

impl WhoIsStation {
    /// `mac` must be a master address (0 to 127); `who_is` is the NPDU to broadcast.
    pub fn new(mac: u8, who_is: Vec<u8>) -> Option<Self> {
        (who_is.len() <= MAX_DATA).then_some(())?;
        Some(Self { ring: Ring::new(mac)?, who_is, who_is_sent: false })
    }

    pub fn arm(&mut self) {
        self.ring.arm();
    }

    /// Looks at one frame from the bus and returns the bytes to send now (often none).
    pub fn on_frame(&mut self, f: &Frame) -> Vec<u8> {
        if !self.ring.observe(f) {
            return Vec::new();
        }
        match f.frame_type {
            FrameType::PollForMaster => self.ring.poll_reply(f),
            FrameType::Token => {
                self.ring.tokens += 1;
                let mut out = Vec::new();
                if !self.who_is_sent {
                    self.who_is_sent = true;
                    out = self.ring.frame(FrameType::DataNotExpectingReply, 0xFF, self.who_is.clone());
                }
                out.extend(self.ring.frame(FrameType::Token, self.ring.next_station(f.source), Vec::new()));
                out
            }
            _ => Vec::new(),
        }
    }
}

/// Longest wait for a device to answer a request before passing the token on. Clause 9 gives a
/// device 250 ms to start its reply; the extra covers a USB adapter's delay.
pub const REPLY_TIMEOUT_MS: u64 = 300;

/// A request a [`Client`] sends when it holds the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A confirmed request to one station; the client keeps the token until it is answered.
    Confirmed { invoke_id: u8, destination: u8, npdu: Vec<u8> },
    /// An unconfirmed broadcast (such as Who-Is); the token is passed straight after it.
    Broadcast { npdu: Vec<u8> },
}

/// A short-lived master that sends queued requests, one per token.
///
/// On each token the client sends the next request. After a confirmed request it keeps the token
/// until the device answers, says it will answer later, or [`REPLY_TIMEOUT_MS`] passes, then
/// passes the token on. Answers addressed to us, including postponed ones, are collected for
/// [`Client::take_replies`].
#[derive(Debug, Clone)]
pub struct Client {
    pub ring: Ring,
    queue: std::collections::VecDeque<Request>,
    /// The confirmed request sent while we hold the token: invoke id, its destination, the
    /// token's sender and the deadline.
    waiting: Option<(u8, u8, u8, u64)>,
    replies: Vec<(u8, Vec<u8>)>,
    timed_out: Vec<u8>,
    pub requests_sent: u64,
    pub broadcasts_sent: u64,
    pub postponed: u64,
}

impl Client {
    pub fn new(mac: u8) -> Option<Self> {
        Some(Self {
            ring: Ring::new(mac)?,
            queue: Default::default(),
            waiting: None,
            replies: Vec::new(),
            timed_out: Vec::new(),
            requests_sent: 0,
            broadcasts_sent: 0,
            postponed: 0,
        })
    }

    pub fn arm(&mut self) {
        self.ring.arm();
    }

    /// Adds a request to send on a later token. Requests too long for a frame, or to our own or
    /// the broadcast address, are dropped and `false` is returned.
    pub fn queue(&mut self, request: Request) -> bool {
        let ok = match &request {
            Request::Confirmed { destination, npdu, .. } => *destination != self.ring.mac && *destination != 0xFF && npdu.len() <= MAX_DATA,
            Request::Broadcast { npdu } => npdu.len() <= MAX_DATA,
        };
        if ok {
            self.queue.push_back(request);
        }
        ok
    }

    /// Requests not yet sent, plus one waiting for its answer.
    pub fn pending(&self) -> usize {
        self.queue.len() + usize::from(self.waiting.is_some())
    }

    /// NPDUs addressed to us since the last call, with the address of the station that sent each.
    pub fn take_replies(&mut self) -> Vec<(u8, Vec<u8>)> {
        std::mem::take(&mut self.replies)
    }

    /// Invoke ids of confirmed requests that got no answer in time, since the last call.
    pub fn take_timed_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.timed_out)
    }

    fn pass_token(&mut self, from: u8) -> Vec<u8> {
        self.waiting = None;
        self.ring.frame(FrameType::Token, self.ring.next_station(from), Vec::new())
    }

    /// Looks at one frame from the bus at `now_ms` and returns the bytes to send now.
    pub fn on_frame(&mut self, f: &Frame, now_ms: u64) -> Vec<u8> {
        if !self.ring.observe(f) {
            return Vec::new();
        }
        match f.frame_type {
            FrameType::PollForMaster => self.ring.poll_reply(f),
            FrameType::Token => {
                self.ring.tokens += 1;
                // A token while waiting means the ring moved on without us; start afresh.
                if let Some((id, ..)) = self.waiting.take() {
                    self.timed_out.push(id);
                }
                match self.queue.pop_front() {
                    Some(Request::Confirmed { invoke_id, destination, npdu }) => {
                        self.requests_sent += 1;
                        self.waiting = Some((invoke_id, destination, f.source, now_ms + REPLY_TIMEOUT_MS));
                        self.ring.frame(FrameType::DataExpectingReply, destination, npdu)
                    }
                    Some(Request::Broadcast { npdu }) => {
                        self.broadcasts_sent += 1;
                        let mut out = self.ring.frame(FrameType::DataNotExpectingReply, 0xFF, npdu);
                        out.extend(self.pass_token(f.source));
                        out
                    }
                    None => self.pass_token(f.source),
                }
            }
            FrameType::DataNotExpectingReply => {
                self.replies.push((f.source, f.data.clone()));
                match self.waiting {
                    Some((_, dest, from, _)) if dest == f.source => self.pass_token(from),
                    _ => Vec::new(),
                }
            }
            FrameType::ReplyPostponed => match self.waiting {
                Some((_, dest, from, _)) if dest == f.source => {
                    self.postponed += 1;
                    self.pass_token(from)
                }
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// Call often: passes the token on when the device has not answered in time.
    pub fn on_tick(&mut self, now_ms: u64) -> Vec<u8> {
        match self.waiting {
            Some((id, _, from, deadline)) if now_ms >= deadline => {
                self.timed_out.push(id);
                self.pass_token(from)
            }
            _ => Vec::new(),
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

    fn decode_all(bytes: &[u8]) -> Vec<Frame> {
        Receiver::new().push(bytes)
    }

    fn token(src: u8, dst: u8) -> Frame {
        Frame { frame_type: FrameType::Token, destination: dst, source: src, data: vec![] }
    }

    #[test]
    fn station_answers_a_poll_then_sends_who_is_once_and_keeps_the_ring() {
        let who_is = crate::who_is_npdu(None).unwrap();
        let mut st = WhoIsStation::new(3, who_is.clone()).unwrap();
        // Before arming it learns the ring (masters 1 and 5) and stays silent.
        assert!(st.on_frame(&token(1, 5)).is_empty());
        assert!(st.on_frame(&Frame { frame_type: FrameType::PollForMaster, destination: 3, source: 1, data: vec![] }).is_empty());
        st.arm();
        let reply = decode_all(&st.on_frame(&Frame { frame_type: FrameType::PollForMaster, destination: 3, source: 1, data: vec![] }));
        assert_eq!(reply, vec![Frame { frame_type: FrameType::ReplyToPollForMaster, destination: 1, source: 3, data: vec![] }]);
        let first = decode_all(&st.on_frame(&token(1, 3)));
        assert_eq!(first[0], Frame { frame_type: FrameType::DataNotExpectingReply, destination: 0xFF, source: 3, data: who_is });
        // The token goes on to 5, not back to 1, so station 5 stays in the ring.
        assert_eq!(first[1], token(3, 5));
        assert_eq!(decode_all(&st.on_frame(&token(1, 3))), vec![token(3, 5)]);
    }

    #[test]
    fn station_stays_silent_when_its_address_is_taken() {
        let mut st = WhoIsStation::new(1, crate::who_is_npdu(None).unwrap()).unwrap();
        let poll = Frame { frame_type: FrameType::PollForMaster, destination: 2, source: 1, data: vec![] };
        // One stray frame on our address is not enough to give up; a second is.
        st.on_frame(&poll);
        st.arm();
        assert!(!st.ring.conflict);
        st.on_frame(&poll);
        assert!(st.ring.conflict);
        assert!(st.on_frame(&token(9, 1)).is_empty());
    }

    #[test]
    fn client_sends_one_request_per_token_and_passes_the_token_after_the_answer() {
        let mut c = Client::new(2).unwrap();
        c.arm();
        c.queue(Request::Confirmed { invoke_id: 1, destination: 3, npdu: vec![0xAA] });
        c.queue(Request::Confirmed { invoke_id: 2, destination: 3, npdu: vec![0xBB] });
        let sent = decode_all(&c.on_frame(&token(3, 2), 0));
        assert_eq!(sent, vec![Frame { frame_type: FrameType::DataExpectingReply, destination: 3, source: 2, data: vec![0xAA] }]);
        // Holding the token while the device answers: nothing more goes out until it does.
        assert!(c.on_tick(100).is_empty());
        let answer = Frame { frame_type: FrameType::DataNotExpectingReply, destination: 2, source: 3, data: vec![0x01] };
        assert_eq!(decode_all(&c.on_frame(&answer, 120)), vec![token(2, 3)]);
        assert_eq!(c.take_replies(), vec![(3, vec![0x01])]);
        // The next request waits for the next token; with no answer the token moves on in time.
        decode_all(&c.on_frame(&token(3, 2), 200));
        assert!(c.on_tick(200 + REPLY_TIMEOUT_MS - 1).is_empty());
        assert_eq!(decode_all(&c.on_tick(200 + REPLY_TIMEOUT_MS)), vec![token(2, 3)]);
        assert_eq!(c.take_timed_out(), vec![2]);
        assert_eq!(c.pending(), 0);
    }

    #[test]
    fn client_accepts_a_postponed_answer_later() {
        let mut c = Client::new(2).unwrap();
        c.arm();
        assert!(!c.queue(Request::Confirmed { invoke_id: 1, destination: 2, npdu: vec![0xAA] }));
        c.queue(Request::Confirmed { invoke_id: 7, destination: 3, npdu: vec![0xAA] });
        c.on_frame(&token(3, 2), 0);
        let later = Frame { frame_type: FrameType::ReplyPostponed, destination: 2, source: 3, data: vec![] };
        assert_eq!(decode_all(&c.on_frame(&later, 10)), vec![token(2, 3)]);
        // The answer comes when the device holds the token; we must not pass a token we lack.
        let answer = Frame { frame_type: FrameType::DataNotExpectingReply, destination: 2, source: 3, data: vec![0x02] };
        assert!(c.on_frame(&answer, 60).is_empty());
        assert_eq!(c.take_replies(), vec![(3, vec![0x02])]);
        // A broadcast goes out with the token pass right behind it.
        c.queue(Request::Broadcast { npdu: vec![0xCC] });
        let sent = decode_all(&c.on_frame(&token(3, 2), 100));
        assert_eq!(sent, vec![Frame { frame_type: FrameType::DataNotExpectingReply, destination: 0xFF, source: 2, data: vec![0xCC] }, token(2, 3)]);
    }
}
