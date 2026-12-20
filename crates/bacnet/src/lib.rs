//! Read-only BACnet/IP codec, written from the open ASHRAE 135 standard.
//!
//! This crate only builds and parses frames; it opens no sockets. It covers what a reader needs
//! to find controllers and read their objects: Who-Is, I-Am, ReadProperty and its answers.
//! It has no write services on purpose: writing changes live building equipment.

use serde::Serialize;

pub mod mstp;
pub mod ptp;

/// UDP port BACnet/IP uses unless a site changes it (0xBAC0).
pub const DEFAULT_PORT: u16 = 47808;

/// Largest frame we accept; a BACnet/IP datagram cannot carry more.
const MAX_FRAME: usize = 1497;

const BVLC_TYPE: u8 = 0x81;
const BVLC_UNICAST: u8 = 0x0A;
const BVLC_BROADCAST: u8 = 0x0B;
const NPDU_VERSION: u8 = 0x01;
const NPDU_EXPECTING_REPLY: u8 = 0x04;

const PDU_CONFIRMED: u8 = 0x0;
const PDU_UNCONFIRMED: u8 = 0x1;
const PDU_COMPLEX_ACK: u8 = 0x3;
const PDU_ERROR: u8 = 0x5;
const PDU_REJECT: u8 = 0x6;
const PDU_ABORT: u8 = 0x7;

const SERVICE_I_AM: u8 = 0x00;
const NETWORK_WHO_IS_ROUTER: u8 = 0x00;
const NETWORK_I_AM_ROUTER: u8 = 0x01;
const SERVICE_WHO_IS: u8 = 0x08;
const SERVICE_READ_PROPERTY: u8 = 0x0C;
const SERVICE_ATOMIC_READ_FILE: u8 = 0x06;

/// Common object types (ASHRAE 135 clause 21, BACnetObjectType).
pub mod object_type {
    pub const ANALOG_INPUT: u16 = 0;
    pub const ANALOG_OUTPUT: u16 = 1;
    pub const ANALOG_VALUE: u16 = 2;
    pub const BINARY_INPUT: u16 = 3;
    pub const BINARY_OUTPUT: u16 = 4;
    pub const BINARY_VALUE: u16 = 5;
    pub const CALENDAR: u16 = 6;
    pub const DEVICE: u16 = 8;
    pub const FILE: u16 = 10;
    pub const MULTI_STATE_INPUT: u16 = 13;
    pub const NOTIFICATION_CLASS: u16 = 15;
    pub const PROGRAM: u16 = 16;
    pub const SCHEDULE: u16 = 17;
    pub const MULTI_STATE_VALUE: u16 = 19;
    pub const TREND_LOG: u16 = 20;

    /// The standard name of an object type, or `None` for one this table doesn't list.
    pub fn name(object_type: u16) -> Option<&'static str> {
        Some(match object_type {
            0 => "analog-input",
            1 => "analog-output",
            2 => "analog-value",
            3 => "binary-input",
            4 => "binary-output",
            5 => "binary-value",
            6 => "calendar",
            7 => "command",
            8 => "device",
            9 => "event-enrollment",
            10 => "file",
            11 => "group",
            12 => "loop",
            13 => "multi-state-input",
            14 => "multi-state-output",
            15 => "notification-class",
            16 => "program",
            17 => "schedule",
            18 => "averaging",
            19 => "multi-state-value",
            20 => "trend-log",
            _ => return None,
        })
    }
}

/// The wildcard device instance: a device answers a request for it as if its own number was used.
pub const WILDCARD_DEVICE: u32 = 4_194_303;

/// Common property ids (ASHRAE 135 clause 21, BACnetPropertyIdentifier).
pub mod property {
    pub const APPLICATION_SOFTWARE_VERSION: u32 = 12;
    pub const DESCRIPTION: u32 = 28;
    pub const FILE_SIZE: u32 = 42;
    pub const FILE_TYPE: u32 = 43;
    pub const FIRMWARE_REVISION: u32 = 44;
    pub const INSTANCE_OF: u32 = 48;
    pub const PROGRAM_STATE: u32 = 92;
    pub const MODIFICATION_DATE: u32 = 149;
    pub const MODEL_NAME: u32 = 70;
    pub const VENDOR_NAME: u32 = 121;
    pub const OBJECT_LIST: u32 = 76;
    pub const OBJECT_NAME: u32 = 77;
    pub const PRESENT_VALUE: u32 = 85;
    pub const UNITS: u32 = 117;
    pub const ACK_REQUIRED: u32 = 1;
    pub const APDU_TIMEOUT: u32 = 11;
    pub const DATE_LIST: u32 = 23;
    pub const LOCAL_DATE: u32 = 56;
    pub const LOCAL_TIME: u32 = 57;
    pub const LOCATION: u32 = 58;
    pub const PRIORITY: u32 = 86;
    pub const PROTOCOL_OBJECT_TYPES_SUPPORTED: u32 = 96;
    pub const PROTOCOL_SERVICES_SUPPORTED: u32 = 97;
    pub const RECIPIENT_LIST: u32 = 102;
    pub const SYSTEM_STATUS: u32 = 112;
    pub const PROTOCOL_REVISION: u32 = 139;
    pub const DATABASE_REVISION: u32 = 155;
}

/// Why a frame could not be built or read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("frame ends early")]
    Truncated,
    #[error("frame is larger than BACnet/IP allows")]
    TooLarge,
    #[error("not a BACnet/IP frame")]
    NotBacnetIp,
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    #[error("malformed: {0}")]
    Malformed(&'static str),
}

/// An object's type and instance number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ObjectId {
    pub object_type: u16,
    pub instance: u32,
}

impl ObjectId {
    const INSTANCE_MASK: u32 = 0x003F_FFFF;

    /// Builds an id; `None` when the type or instance does not fit in 32 bits.
    pub fn new(object_type: u16, instance: u32) -> Option<Self> {
        (object_type < 1024 && instance <= Self::INSTANCE_MASK).then_some(Self { object_type, instance })
    }

    fn to_u32(self) -> u32 {
        (u32::from(self.object_type) << 22) | self.instance
    }

    fn from_u32(raw: u32) -> Self {
        // The type is the top 10 bits, so it always fits in u16.
        let object_type = u16::try_from(raw >> 22).unwrap_or(u16::MAX);
        Self { object_type, instance: raw & Self::INSTANCE_MASK }
    }
}

/// A decoded application-tagged value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Value {
    Null,
    Boolean(bool),
    Unsigned(u64),
    Signed(i64),
    Real(f32),
    Double(f64),
    OctetString(Vec<u8>),
    CharacterString(String),
    BitString {
        unused_bits: u8,
        bytes: Vec<u8>,
    },
    Enumerated(u64),
    Date([u8; 4]),
    Time([u8; 4]),
    ObjectId(ObjectId),
    /// A context-tagged primitive inside a constructed value: its tag number and raw content.
    Context {
        tag: u8,
        data: Vec<u8>,
    },
    /// The start of a constructed part, with its context tag number.
    Open(u8),
    /// The end of a constructed part, with its context tag number.
    Close(u8),
}

/// A device's answer to Who-Is.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IAm {
    pub device: ObjectId,
    pub max_apdu: u64,
    pub segmentation: u64,
    pub vendor_id: u64,
}

/// What a device sent back.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Message {
    IAm(IAm),
    /// A stream-access AtomicReadFile answer: `data` starts at `start` in the file.
    AtomicReadFileAck {
        invoke_id: u8,
        end_of_file: bool,
        start: i64,
        data: Vec<u8>,
    },
    ReadPropertyAck {
        invoke_id: u8,
        object: ObjectId,
        property: u32,
        array_index: Option<u32>,
        values: Vec<Value>,
    },
    Error {
        invoke_id: u8,
        service: u8,
        class: u64,
        code: u64,
    },
    Reject {
        invoke_id: u8,
        reason: u8,
    },
    Abort {
        invoke_id: u8,
        reason: u8,
    },
    /// A router's I-Am-Router-To-Network: the networks it can reach.
    IAmRouter {
        networks: Vec<u16>,
    },
    /// A network layer message of another type (for example Reject-Message-To-Network).
    NetworkMessage {
        message_type: u8,
    },
    /// A valid frame of a kind this reader does not use.
    Other {
        pdu_type: u8,
    },
}

// ---- encoding ----

fn push_unsigned_bytes(out: &mut Vec<u8>, value: u32) -> usize {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take(3).take_while(|b| **b == 0).count();
    let kept = bytes.get(skip..).unwrap_or(&bytes);
    out.extend_from_slice(kept);
    kept.len()
}

fn push_context_unsigned(out: &mut Vec<u8>, tag: u8, value: u32) {
    let at = out.len();
    out.push(0);
    let len = push_unsigned_bytes(out, value);
    // len is 1..=4, so it fits the 3-bit length field.
    if let Some(b) = out.get_mut(at) {
        *b = (tag << 4) | 0x08 | len as u8;
    }
}

fn frame(function: u8, npdu_control: u8, apdu: &[u8]) -> Result<Vec<u8>, Error> {
    let total = 4 + 2 + apdu.len();
    let len = u16::try_from(total).map_err(|_| Error::TooLarge)?;
    if total > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[BVLC_TYPE, function]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[NPDU_VERSION, npdu_control]);
    out.extend_from_slice(apdu);
    Ok(out)
}

/// A local broadcast Who-Is over BACnet/IP, optionally limited to a device instance range.
pub fn encode_who_is(range: Option<(u32, u32)>) -> Result<Vec<u8>, Error> {
    let npdu = who_is_npdu(range)?;
    frame(BVLC_BROADCAST, 0x00, npdu.get(2..).unwrap_or(&[]))
}

/// A Who-Is NPDU sent to every network (DNET 0xFFFF), so routers pass it on and devices on
/// other networks answer too.
pub fn who_is_npdu_global(range: Option<(u32, u32)>) -> Result<Vec<u8>, Error> {
    let local = who_is_npdu(range)?;
    let mut npdu = vec![NPDU_VERSION, 0x20, 0xFF, 0xFF, 0x00, 0xFF];
    npdu.extend_from_slice(local.get(2..).unwrap_or(&[]));
    Ok(npdu)
}

/// A Who-Is-Router-To-Network NPDU asking every router to list the networks it reaches.
pub fn who_is_router_npdu() -> Vec<u8> {
    vec![NPDU_VERSION, 0x80, NETWORK_WHO_IS_ROUTER]
}

/// The network and address an NPDU says it came from, when a router passed it on.
pub fn npdu_source(npdu: &[u8]) -> Option<(u16, Vec<u8>)> {
    let mut r = Reader { buf: npdu, pos: 0 };
    if r.byte().ok()? != NPDU_VERSION {
        return None;
    }
    let control = r.byte().ok()?;
    if control & 0x20 != 0 {
        r.take(2).ok()?;
        let dlen = r.byte().ok()?;
        r.take(usize::from(dlen)).ok()?;
    }
    if control & 0x08 == 0 {
        return None;
    }
    let net = u16::from_be_bytes(r.array::<2>().ok()?);
    let slen = r.byte().ok()?;
    Some((net, r.take(usize::from(slen)).ok()?.to_vec()))
}

/// A Who-Is NPDU with no BACnet/IP header, for an MS/TP data frame.
pub fn who_is_npdu(range: Option<(u32, u32)>) -> Result<Vec<u8>, Error> {
    let mut apdu = vec![NPDU_VERSION, 0x00, PDU_UNCONFIRMED << 4, SERVICE_WHO_IS];
    if let Some((low, high)) = range {
        if low > high || high > ObjectId::INSTANCE_MASK {
            return Err(Error::Malformed("device range"));
        }
        push_context_unsigned(&mut apdu, 0, low);
        push_context_unsigned(&mut apdu, 1, high);
    }
    Ok(apdu)
}

/// A unicast ReadProperty request over BACnet/IP. Asks for answers of up to 1476 octets, unsegmented.
pub fn encode_read_property(invoke_id: u8, object: ObjectId, property: u32, array_index: Option<u32>) -> Result<Vec<u8>, Error> {
    let apdu = read_property_apdu(0x05, invoke_id, object, property, array_index);
    frame(BVLC_UNICAST, NPDU_EXPECTING_REPLY, &apdu)
}

/// A ReadProperty NPDU for an MS/TP data frame. Asks for answers of up to 480 octets, the most
/// an MS/TP frame carries, unsegmented.
pub fn read_property_npdu(invoke_id: u8, object: ObjectId, property: u32, array_index: Option<u32>) -> Vec<u8> {
    let mut npdu = vec![NPDU_VERSION, NPDU_EXPECTING_REPLY];
    npdu.extend(read_property_apdu(0x03, invoke_id, object, property, array_index));
    npdu
}

/// Where a request goes beyond the local network: the destination network and the station's
/// address on it, as an I-Am passed on by a router reported them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    pub network: u16,
    pub address: Vec<u8>,
}

/// A ReadProperty NPDU, optionally routed to a station on another network, accepting answers
/// of up to 1476 octets (for BACnet/IP).
pub fn read_property_npdu_routed(invoke_id: u8, object: ObjectId, property: u32, array_index: Option<u32>, route: Option<&Route>) -> Vec<u8> {
    let mut npdu = npdu_header(route);
    npdu.extend(read_property_apdu(0x05, invoke_id, object, property, array_index));
    npdu
}

/// The NPDU header of a confirmed request: expecting a reply, and routed when `route` is given.
fn npdu_header(route: Option<&Route>) -> Vec<u8> {
    match route {
        None => vec![NPDU_VERSION, NPDU_EXPECTING_REPLY],
        Some(r) => {
            let mut h = vec![NPDU_VERSION, NPDU_EXPECTING_REPLY | 0x20];
            h.extend_from_slice(&r.network.to_be_bytes());
            h.push(u8::try_from(r.address.len()).unwrap_or(0));
            h.extend_from_slice(r.address.get(..usize::from(u8::try_from(r.address.len()).unwrap_or(0))).unwrap_or(&[]));
            h.push(0xFF);
            h
        }
    }
}

/// Wraps an NPDU for BACnet/IP: Original-Unicast-NPDU, or Original-Broadcast-NPDU.
pub fn bvlc_wrap(npdu: &[u8], broadcast: bool) -> Result<Vec<u8>, Error> {
    let total = 4 + npdu.len();
    if total > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let len = u16::try_from(total).map_err(|_| Error::TooLarge)?;
    let mut out = vec![BVLC_TYPE, if broadcast { BVLC_BROADCAST } else { BVLC_UNICAST }];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(npdu);
    Ok(out)
}

/// An IPv4 address and UDP port, as a Forwarded-NPDU carries its original sender.
pub type IpSource = ([u8; 4], u16);

/// The NPDU inside a BACnet/IP datagram, and for a Forwarded-NPDU the original sender's IPv4
/// address and port.
pub fn bvlc_unwrap(datagram: &[u8]) -> Result<(&[u8], Option<IpSource>), Error> {
    let mut r = Reader { buf: datagram, pos: 0 };
    if r.byte()? != BVLC_TYPE {
        return Err(Error::NotBacnetIp);
    }
    let function = r.byte()?;
    if usize::from(u16::from_be_bytes(r.array::<2>()?)) != datagram.len() {
        return Err(Error::Malformed("BVLC length"));
    }
    let from = match function {
        BVLC_UNICAST | BVLC_BROADCAST => None,
        0x04 => {
            let ip = r.array::<4>()?;
            let port = u16::from_be_bytes(r.array::<2>()?);
            Some((ip, port))
        }
        _ => return Err(Error::Unsupported("BVLC function")),
    };
    Ok((datagram.get(r.pos..).unwrap_or(&[]), from))
}

/// A stream-access AtomicReadFile NPDU for an MS/TP data frame: `count` octets of `file` from
/// `start`. Answers of up to 480 octets are accepted, unsegmented, so keep `count` near 400.
pub fn atomic_read_file_npdu(invoke_id: u8, file: ObjectId, start: u32, count: u32) -> Vec<u8> {
    let mut npdu = vec![NPDU_VERSION, NPDU_EXPECTING_REPLY, PDU_CONFIRMED << 4, 0x03, invoke_id, SERVICE_ATOMIC_READ_FILE, 0xC4];
    npdu.extend_from_slice(&file.to_u32().to_be_bytes());
    npdu.push(0x0E);
    // fileStartPosition is a signed INTEGER: a leading zero octet keeps a high bit from reading
    // as negative.
    let at = npdu.len();
    npdu.push(0);
    let mut len = push_unsigned_bytes(&mut npdu, start);
    if npdu.get(at + 1).is_some_and(|b| b & 0x80 != 0) {
        npdu.insert(at + 1, 0);
        len += 1;
    }
    if let Some(b) = npdu.get_mut(at) {
        *b = 0x30 | len as u8;
    }
    let at = npdu.len();
    npdu.push(0);
    let len = push_unsigned_bytes(&mut npdu, count);
    if let Some(b) = npdu.get_mut(at) {
        *b = 0x20 | len as u8;
    }
    npdu.push(0x0F);
    npdu
}

fn atomic_read_file_ack(r: &mut Reader<'_>, invoke_id: u8) -> Result<Message, Error> {
    let end_of_file = match expect_application(r)? {
        Value::Boolean(b) => b,
        _ => return Err(Error::Malformed("end of file flag")),
    };
    let tag = r.tag()?;
    if tag.kind != TagKind::Opening || tag.number != 0 {
        return Err(Error::Unsupported("record-access file answer"));
    }
    let start = match expect_application(r)? {
        Value::Signed(v) => v,
        Value::Unsigned(v) => i64::try_from(v).map_err(|_| Error::Malformed("file position"))?,
        _ => return Err(Error::Malformed("file position")),
    };
    let data = match expect_application(r)? {
        Value::OctetString(d) => d,
        _ => return Err(Error::Malformed("file data")),
    };
    let tag = r.tag()?;
    if tag.kind != TagKind::Closing || tag.number != 0 {
        return Err(Error::Malformed("file answer end"));
    }
    Ok(Message::AtomicReadFileAck { invoke_id, end_of_file, start, data })
}

/// `max_apdu` is the clause 20.1.2.5 code for the largest answer we accept (3 = 480, 5 = 1476).
fn read_property_apdu(max_apdu: u8, invoke_id: u8, object: ObjectId, property: u32, array_index: Option<u32>) -> Vec<u8> {
    let mut apdu = vec![PDU_CONFIRMED << 4, max_apdu, invoke_id, SERVICE_READ_PROPERTY];
    apdu.push(0x0C);
    apdu.extend_from_slice(&object.to_u32().to_be_bytes());
    push_context_unsigned(&mut apdu, 1, property);
    if let Some(index) = array_index {
        push_context_unsigned(&mut apdu, 2, index);
    }
    apdu
}

// ---- decoding ----

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagKind {
    Application,
    Context,
    Opening,
    Closing,
}

struct Tag {
    number: u8,
    kind: TagKind,
    /// Content length, or for application boolean the value itself.
    len: u32,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let b = *self.buf.get(self.pos).ok_or(Error::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn tag(&mut self) -> Result<Tag, Error> {
        let first = self.byte()?;
        let mut number = first >> 4;
        if number == 0x0F {
            number = self.byte()?;
        }
        let context = first & 0x08 != 0;
        let lvt = first & 0x07;
        if context && lvt == 6 {
            return Ok(Tag { number, kind: TagKind::Opening, len: 0 });
        }
        if context && lvt == 7 {
            return Ok(Tag { number, kind: TagKind::Closing, len: 0 });
        }
        let len = if lvt == 5 {
            match self.byte()? {
                254 => u32::from(u16::from_be_bytes(self.array::<2>()?)),
                255 => u32::from_be_bytes(self.array::<4>()?),
                n => u32::from(n),
            }
        } else {
            u32::from(lvt)
        };
        Ok(Tag { number, kind: if context { TagKind::Context } else { TagKind::Application }, len })
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Truncated)
    }

    fn content(&mut self, len: u32) -> Result<&'a [u8], Error> {
        self.take(usize::try_from(len).map_err(|_| Error::Truncated)?)
    }
}

fn be_unsigned(bytes: &[u8]) -> Result<u64, Error> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(Error::Malformed("unsigned length"));
    }
    Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

fn be_signed(bytes: &[u8]) -> Result<i64, Error> {
    let raw = be_unsigned(bytes)?;
    let shift = 64 - 8 * bytes.len() as u32;
    Ok(((raw << shift) as i64) >> shift)
}

fn application_value(r: &mut Reader<'_>, tag: &Tag) -> Result<Value, Error> {
    if tag.number == 1 {
        return Ok(Value::Boolean(tag.len != 0));
    }
    let bytes = r.content(tag.len)?;
    let four = || -> Result<[u8; 4], Error> { bytes.try_into().map_err(|_| Error::Malformed("4-octet value")) };
    Ok(match tag.number {
        0 => Value::Null,
        2 => Value::Unsigned(be_unsigned(bytes)?),
        3 => Value::Signed(be_signed(bytes)?),
        4 => Value::Real(f32::from_be_bytes(four()?)),
        5 => Value::Double(f64::from_be_bytes(bytes.try_into().map_err(|_| Error::Malformed("double"))?)),
        6 => Value::OctetString(bytes.to_vec()),
        7 => {
            let (charset, text) = bytes.split_first().ok_or(Error::Malformed("character string"))?;
            Value::CharacterString(match charset {
                0 => String::from_utf8_lossy(text).into_owned(),
                // UCS-2, big-endian.
                4 => char::decode_utf16(text.chunks(2).map(|c| u16::from_be_bytes([c.first().copied().unwrap_or(0), c.get(1).copied().unwrap_or(0)])))
                    .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect(),
                // ISO 8859-1: every octet is the code point of the same number.
                5 => text.iter().map(|b| char::from(*b)).collect(),
                _ => return Err(Error::Unsupported("character set")),
            })
        }
        8 => {
            let (unused, rest) = bytes.split_first().ok_or(Error::Malformed("bit string"))?;
            Value::BitString { unused_bits: *unused, bytes: rest.to_vec() }
        }
        9 => Value::Enumerated(be_unsigned(bytes)?),
        10 => Value::Date(four()?),
        11 => Value::Time(four()?),
        12 => Value::ObjectId(ObjectId::from_u32(u32::from_be_bytes(four()?))),
        _ => return Err(Error::Unsupported("application tag")),
    })
}

fn expect_context_unsigned(r: &mut Reader<'_>, number: u8) -> Result<u64, Error> {
    let tag = r.tag()?;
    if tag.kind != TagKind::Context || tag.number != number {
        return Err(Error::Malformed("context tag"));
    }
    be_unsigned(r.content(tag.len)?)
}

fn expect_application(r: &mut Reader<'_>) -> Result<Value, Error> {
    let tag = r.tag()?;
    if tag.kind != TagKind::Application {
        return Err(Error::Malformed("expected application tag"));
    }
    application_value(r, &tag)
}

fn as_unsigned(value: Value) -> Result<u64, Error> {
    match value {
        Value::Unsigned(v) | Value::Enumerated(v) => Ok(v),
        _ => Err(Error::Malformed("expected unsigned")),
    }
}

fn read_property_ack(r: &mut Reader<'_>, invoke_id: u8) -> Result<Message, Error> {
    let tag = r.tag()?;
    if tag.kind != TagKind::Context || tag.number != 0 || tag.len != 4 {
        return Err(Error::Malformed("object identifier"));
    }
    let object = ObjectId::from_u32(u32::from_be_bytes(r.array::<4>()?));
    let property = u32::try_from(expect_context_unsigned(r, 1)?).map_err(|_| Error::Malformed("property id"))?;
    let mut array_index = None;
    let mut tag = r.tag()?;
    if tag.kind == TagKind::Context && tag.number == 2 {
        let idx = be_unsigned(r.content(tag.len)?)?;
        array_index = Some(u32::try_from(idx).map_err(|_| Error::Malformed("array index"))?);
        tag = r.tag()?;
    }
    if tag.kind != TagKind::Opening || tag.number != 3 {
        return Err(Error::Malformed("property value"));
    }
    let mut values = Vec::new();
    // Constructed values (lists of records) come through as Open, Context and Close items.
    let mut depth = 0usize;
    loop {
        let tag = r.tag()?;
        match tag.kind {
            TagKind::Closing if depth == 0 && tag.number == 3 => break,
            TagKind::Closing => {
                depth = depth.checked_sub(1).ok_or(Error::Malformed("closing tag"))?;
                values.push(Value::Close(tag.number));
            }
            TagKind::Opening => {
                depth += 1;
                values.push(Value::Open(tag.number));
            }
            TagKind::Context => values.push(Value::Context { tag: tag.number, data: r.content(tag.len)?.to_vec() }),
            TagKind::Application => values.push(application_value(r, &tag)?),
        }
    }
    Ok(Message::ReadPropertyAck { invoke_id, object, property, array_index, values })
}

fn network_message(r: &mut Reader<'_>) -> Result<Message, Error> {
    let message_type = r.byte()?;
    if message_type != NETWORK_I_AM_ROUTER {
        return Ok(Message::NetworkMessage { message_type });
    }
    let mut networks = Vec::new();
    while r.pos < r.buf.len() {
        networks.push(u16::from_be_bytes(r.array::<2>()?));
    }
    Ok(Message::IAmRouter { networks })
}

/// Parses one BACnet/IP datagram. Frames routed through other networks are read too.
pub fn decode(datagram: &[u8]) -> Result<Message, Error> {
    if datagram.len() > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let mut r = Reader { buf: datagram, pos: 0 };
    if r.byte()? != BVLC_TYPE {
        return Err(Error::NotBacnetIp);
    }
    let function = r.byte()?;
    let declared = usize::from(u16::from_be_bytes(r.array::<2>()?));
    if declared != datagram.len() {
        return Err(Error::Malformed("BVLC length"));
    }
    match function {
        BVLC_UNICAST | BVLC_BROADCAST => {}
        // Forwarded-NPDU carries the original sender's 6-octet address first.
        0x04 => {
            r.take(6)?;
        }
        _ => return Err(Error::Unsupported("BVLC function")),
    }
    decode_npdu_from(&mut r)
}

/// Parses one NPDU without a BACnet/IP header, as carried in an MS/TP data frame.
pub fn decode_npdu(npdu: &[u8]) -> Result<Message, Error> {
    decode_npdu_from(&mut Reader { buf: npdu, pos: 0 })
}

fn decode_npdu_from(r: &mut Reader<'_>) -> Result<Message, Error> {
    if r.byte()? != NPDU_VERSION {
        return Err(Error::Malformed("NPDU version"));
    }
    let control = r.byte()?;
    if control & 0x20 != 0 {
        r.take(2)?;
        let dlen = r.byte()?;
        r.take(usize::from(dlen))?;
    }
    if control & 0x08 != 0 {
        r.take(2)?;
        let slen = r.byte()?;
        r.take(usize::from(slen))?;
    }
    if control & 0x20 != 0 {
        r.byte()?; // hop count
    }
    if control & 0x80 != 0 {
        return network_message(r);
    }
    let first = r.byte()?;
    match first >> 4 {
        PDU_UNCONFIRMED => {
            if r.byte()? != SERVICE_I_AM {
                return Ok(Message::Other { pdu_type: PDU_UNCONFIRMED });
            }
            let device = match expect_application(r)? {
                Value::ObjectId(id) => id,
                _ => return Err(Error::Malformed("I-Am device id")),
            };
            let max_apdu = as_unsigned(expect_application(r)?)?;
            let segmentation = as_unsigned(expect_application(r)?)?;
            let vendor_id = as_unsigned(expect_application(r)?)?;
            Ok(Message::IAm(IAm { device, max_apdu, segmentation, vendor_id }))
        }
        PDU_COMPLEX_ACK => {
            if first & 0x08 != 0 {
                return Err(Error::Unsupported("segmented answer"));
            }
            let invoke_id = r.byte()?;
            match r.byte()? {
                SERVICE_READ_PROPERTY => read_property_ack(r, invoke_id),
                SERVICE_ATOMIC_READ_FILE => atomic_read_file_ack(r, invoke_id),
                _ => Ok(Message::Other { pdu_type: PDU_COMPLEX_ACK }),
            }
        }
        PDU_ERROR => {
            let invoke_id = r.byte()?;
            let service = r.byte()?;
            let class = as_unsigned(expect_application(r)?)?;
            let code = as_unsigned(expect_application(r)?)?;
            Ok(Message::Error { invoke_id, service, class, code })
        }
        PDU_REJECT => Ok(Message::Reject { invoke_id: r.byte()?, reason: r.byte()? }),
        PDU_ABORT => Ok(Message::Abort { invoke_id: r.byte()?, reason: r.byte()? }),
        other => Ok(Message::Other { pdu_type: other }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_header(function: u8, body: &[u8]) -> Vec<u8> {
        let len = (body.len() + 4) as u16;
        let mut out = vec![BVLC_TYPE, function];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn i_am_reads_back_the_device() {
        // NPDU, unconfirmed I-Am, device 260001, max APDU 1476, no segmentation (3), vendor 24.
        let body = [0x01, 0x00, 0x10, 0x00, 0xC4, 0x02, 0x03, 0xF7, 0xA1, 0x22, 0x05, 0xC4, 0x91, 0x03, 0x21, 0x18];
        let Message::IAm(iam) = decode(&with_header(BVLC_BROADCAST, &body)).unwrap() else { panic!("not I-Am") };
        assert_eq!(iam.device, ObjectId::new(object_type::DEVICE, 260_001).unwrap());
        assert_eq!(iam.vendor_id, 24);
    }

    #[test]
    fn read_property_ack_returns_the_value() {
        // Answer for analog-input 3, present-value, REAL 72.5.
        let mut body = vec![0x01, 0x00, 0x30, 0x07, 0x0C, 0x0C, 0x00, 0x00, 0x00, 0x03, 0x19, 0x55, 0x3E, 0x44];
        body.extend_from_slice(&72.5f32.to_be_bytes());
        body.push(0x3F);
        let msg = decode(&with_header(BVLC_UNICAST, &body)).unwrap();
        let Message::ReadPropertyAck { invoke_id, object, property, values, .. } = msg else { panic!("not an ack") };
        assert_eq!(invoke_id, 7);
        assert_eq!(object, ObjectId::new(object_type::ANALOG_INPUT, 3).unwrap());
        assert_eq!(property, property::PRESENT_VALUE);
        assert_eq!(values, vec![Value::Real(72.5)]);
    }

    #[test]
    fn requests_carry_their_own_length() {
        let id = ObjectId::new(object_type::DEVICE, 4_194_302).unwrap();
        for frame in
            [encode_who_is(None).unwrap(), encode_who_is(Some((1, 4_194_303))).unwrap(), encode_read_property(1, id, property::OBJECT_LIST, Some(0)).unwrap()]
        {
            assert_eq!(usize::from(u16::from_be_bytes([frame[2], frame[3]])), frame.len());
        }
    }

    #[test]
    fn hostile_input_is_refused_not_panicked() {
        let ok = with_header(BVLC_UNICAST, &[0x01, 0x00, 0x30, 0x07, 0x0C, 0x0C, 0, 0, 0, 3, 0x19, 0x55, 0x3E, 0x44, 0, 0, 0, 0, 0x3F]);
        for cut in 0..ok.len() {
            let mut short = ok[..cut].to_vec();
            if short.len() >= 4 {
                let len = short.len() as u16;
                short[2..4].copy_from_slice(&len.to_be_bytes());
            }
            assert!(decode(&short).is_err(), "cut at {cut} accepted");
        }
        assert!(decode(&[0x81, 0x0A, 0xFF, 0xFF]).is_err());
        assert!(decode(&vec![0x81; MAX_FRAME + 1]).is_err());
        let ext = with_header(BVLC_UNICAST, &[0x01, 0x00, 0x30, 0x07, 0x0C, 0x0C, 0, 0, 0, 3, 0x19, 0x55, 0x3E, 0x75, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(decode(&ext).is_err());
    }

    #[test]
    fn atomic_read_file_round_trip() {
        let file = ObjectId::new(object_type::FILE, 254).unwrap();
        let req = atomic_read_file_npdu(9, file, 200, 400);
        // Start 200 has its high bit set, so it is sent as a positive two-octet INTEGER.
        assert!(req.windows(3).any(|w| w == [0x32, 0x00, 0xC8]));
        // Answer: not end of file, start 200, three octets.
        let ack = [0x01, 0x00, 0x30, 0x09, 0x06, 0x10, 0x0E, 0x32, 0x00, 0xC8, 0x63, 0xDE, 0xAD, 0x01, 0x0F];
        assert_eq!(decode_npdu(&ack), Ok(Message::AtomicReadFileAck { invoke_id: 9, end_of_file: false, start: 200, data: vec![0xDE, 0xAD, 0x01] }));
    }

    #[test]
    fn routed_i_am_keeps_its_source_network() {
        let global = who_is_npdu_global(None).unwrap();
        assert_eq!(global, vec![0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x08]);
        // An I-Am a router passed on from network 5, station 0x21.
        let npdu = [0x01, 0x08, 0x00, 0x05, 0x01, 0x21, 0x10, 0x00, 0xC4, 0x02, 0x00, 0x00, 0x2A, 0x22, 0x01, 0xE0, 0x91, 0x03, 0x21, 0x18];
        assert_eq!(npdu_source(&npdu), Some((5, vec![0x21])));
        assert!(matches!(decode_npdu(&npdu), Ok(Message::IAm(_))));
        assert_eq!(npdu_source(&global), None);
    }

    #[test]
    fn routed_requests_name_their_network_and_station() {
        let ai = ObjectId::new(object_type::ANALOG_INPUT, 1).unwrap();
        let route = Route { network: 0x0010, address: vec![0x07] };
        let npdu = read_property_npdu_routed(4, ai, property::PRESENT_VALUE, None, Some(&route));
        assert_eq!(npdu.get(..7), Some(&[0x01, 0x24, 0x00, 0x10, 0x01, 0x07, 0xFF][..]));
        // Wrapped and unwrapped, the same NPDU comes back; the codec reads it as a request it
        // does not answer.
        let dgram = bvlc_wrap(&npdu, false).unwrap();
        assert_eq!(bvlc_unwrap(&dgram).unwrap(), (&npdu[..], None));
        let plain = read_property_npdu_routed(4, ai, property::PRESENT_VALUE, None, None);
        assert_eq!(plain.get(..2), Some(&[0x01, 0x04][..]));
    }

    #[test]
    fn router_lists_its_networks() {
        assert_eq!(decode_npdu(&[0x01, 0x80, 0x01, 0x00, 0x05, 0x09, 0x99]).unwrap(), Message::IAmRouter { networks: vec![5, 0x999] });
        // A router that answered for a far network carries its own source; a cut-off list is refused.
        assert!(decode_npdu(&[0x01, 0x88, 0x00, 0x05, 0x01, 0x07, 0x01, 0x00, 0x05, 0x00]).is_err());
        assert!(matches!(decode_npdu(&[0x01, 0x80, 0x03, 0x01, 0x00, 0x05]).unwrap(), Message::NetworkMessage { message_type: 3 }));
        assert_eq!(decode_npdu(&who_is_router_npdu()).unwrap(), Message::NetworkMessage { message_type: 0 });
    }

    #[test]
    fn constructed_values_keep_their_structure() {
        // Calendar 1 date-list: one date, then a [1] date range, then a [0] context date.
        let body = [
            0x01, 0x00, 0x30, 0x02, 0x0C, 0x0C, 0x01, 0x80, 0x00, 0x01, 0x19, 0x17, 0x3E, //
            0xA4, 0x7E, 0x0C, 0x19, 0xFF, //
            0x1E, 0xA4, 0x7E, 0x0C, 0x18, 0xFF, 0xA4, 0x7F, 0x01, 0x02, 0xFF, 0x1F, //
            0x0C, 0x7E, 0x07, 0x04, 0xFF, //
            0x3F,
        ];
        let Message::ReadPropertyAck { values, .. } = decode_npdu(&body).unwrap() else { panic!("not an ack") };
        assert_eq!(values.len(), 6);
        assert!(matches!(values[1], Value::Open(1)) && matches!(values[4], Value::Close(1)));
        assert!(matches!(&values[5], Value::Context { tag: 0, data } if data.len() == 4));
        // A closing tag with no opening is refused.
        assert!(decode_npdu(&[0x01, 0x00, 0x30, 0x02, 0x0C, 0x0C, 0x01, 0x80, 0x00, 0x01, 0x19, 0x17, 0x3E, 0x1F, 0x3F]).is_err());
    }
}
