//! HSMS, SEMI E37: the message as TCP carries it — a four-byte length, a
//! ten-byte header, and the SECS-II body.
//!
//! The header: session id (2), stream with the wait bit on top (1), function
//! (1), presentation type (1, always 0 for SECS-II), session type (1), and
//! the system bytes (4) that pair a reply with its primary. Control messages
//! — select, deselect, linktest, reject, separate — carry no body, and their
//! bytes 2 and 3 hold a status instead of stream and function; the same two
//! fields carry it here.

use std::io::{Read, Write};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::{MAX_BODY, ceiling, read};
use transport::error::{Result, TransportError, classify, protocol_error};

/// The length before each message, four bytes big-endian.
pub const PREFIX: usize = 4;

/// The header, always.
pub const HEADER_LEN: usize = 10;

/// Session type: what kind of message the header is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SType {
    /// A data message: stream, function and a SECS-II body.
    Data,
    SelectReq,
    SelectRsp,
    DeselectReq,
    DeselectRsp,
    LinktestReq,
    LinktestRsp,
    RejectReq,
    SeparateReq,
}

/// From the byte on the wire; a session type E37 does not define is refused.
impl TryFrom<u8> for SType {
    type Error = TransportError;

    fn try_from(byte: u8) -> Result<Self> {
        Ok(match byte {
            0 => Self::Data,
            1 => Self::SelectReq,
            2 => Self::SelectRsp,
            3 => Self::DeselectReq,
            4 => Self::DeselectRsp,
            5 => Self::LinktestReq,
            6 => Self::LinktestRsp,
            7 => Self::RejectReq,
            9 => Self::SeparateReq,
            other => return Err(protocol_error(format!("session type {other} is not HSMS"))),
        })
    }
}

/// The byte on the wire.
impl From<SType> for u8 {
    fn from(stype: SType) -> Self {
        match stype {
            SType::Data => 0,
            SType::SelectReq => 1,
            SType::SelectRsp => 2,
            SType::DeselectReq => 3,
            SType::DeselectRsp => 4,
            SType::LinktestReq => 5,
            SType::LinktestRsp => 6,
            SType::RejectReq => 7,
            SType::SeparateReq => 9,
        }
    }
}

/// The ten bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub session_id: u16,
    /// Stream on a data message; the high status byte on a control one.
    pub stream: u8,
    /// The wait bit: a reply is expected.
    pub wait: bool,
    /// Function on a data message; the status on a control one.
    pub function: u8,
    pub ptype: u8,
    pub stype: SType,
    pub system: u32,
}

impl Header {
    /// A data message header, S`stream`F`function`.
    #[must_use]
    pub const fn data(session_id: u16, stream: u8, function: u8, wait: bool, system: u32) -> Self {
        Self {
            session_id,
            stream: stream & 0x7F,
            wait,
            function,
            ptype: 0,
            stype: SType::Data,
            system,
        }
    }

    /// A control message header with `status` in byte 3.
    #[must_use]
    pub const fn control(session_id: u16, stype: SType, status: u8, system: u32) -> Self {
        Self {
            session_id,
            stream: 0,
            wait: false,
            function: status,
            ptype: 0,
            stype,
            system,
        }
    }

    /// The header for the reply to this primary: the next function up, the
    /// wait bit clear, the same system bytes.
    ///
    /// # Errors
    /// Where the primary is function 255, which has no function above it.
    pub fn reply(self) -> Result<Self> {
        let function = self.function.checked_add(1).ok_or_else(|| {
            protocol_error(format!(
                "S{}F{} has no function above it to reply under",
                self.stream, self.function
            ))
        })?;
        Ok(Self {
            wait: false,
            function,
            ..self
        })
    }

    /// The header aborting the transaction this primary opened: `SxF0`, the
    /// wait bit clear, the same system bytes — SEMI E5's answer from a
    /// receiver that will not complete it.
    #[must_use]
    pub const fn abort(self) -> Self {
        Self {
            wait: false,
            function: 0,
            ..self
        }
    }

    /// The ten bytes, read off `cursor`.
    fn read(cursor: &mut Cursor<'_>) -> Result<Self> {
        let session_id = cursor.u16_be()?;
        let stream = cursor.byte()?;
        Ok(Self {
            session_id,
            stream: stream & 0x7F,
            wait: stream & 0x80 != 0,
            function: cursor.byte()?,
            ptype: cursor.byte()?,
            stype: SType::try_from(cursor.byte()?)?,
            system: cursor.u32_be()?,
        })
    }
}

/// One message, header and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub body: Vec<u8>,
}

/// The message `header` and `body` make, as bytes on the wire, length
/// prefix included.
///
/// # Errors
/// Where the header and `body` are more bytes than the four-byte length
/// holds.
pub fn encode(header: &Header, body: &[u8]) -> Result<Vec<u8>> {
    let length = body
        .len()
        .checked_add(HEADER_LEN)
        .and_then(|whole| u32::try_from(whole).ok())
        .ok_or_else(|| {
            TransportError::permanent(format!(
                "a body of {} bytes is over what an HSMS length holds beside its header",
                body.len()
            ))
        })?;
    let mut out = Vec::with_capacity(body.len().saturating_add(PREFIX + HEADER_LEN));
    out.u32_be(length)
        .u16_be(header.session_id)
        .byte(header.stream | if header.wait { 0x80 } else { 0 })
        .byte(header.function)
        .byte(header.ptype)
        .byte(header.stype.into())
        .u32_be(header.system)
        .bytes(body);
    Ok(out)
}

/// Write the message `header` and `body` make.
///
/// # Errors
/// Where `body` is more than its length holds ([`encode`]), or the peer
/// went away.
pub fn write_message(writer: &mut impl Write, header: &Header, body: &[u8]) -> Result<()> {
    writer
        .write_all(&encode(header, body)?)
        .map_err(|e| classify("writing an HSMS message", &e))?;
    writer
        .flush()
        .map_err(|e| classify("flushing an HSMS message", &e))
}

/// Read one message, or `None` when the peer closed between messages.
///
/// # Errors
/// A length shorter than the header or over `net::MAX_BODY`, a session type
/// E37 does not define, or a connection that closes mid-message.
pub fn read_message(reader: &mut impl Read) -> Result<Option<Message>> {
    let Some(length) = read::header::<PREFIX>(reader, "an HSMS length")? else {
        return Ok(None);
    };
    let length = u32::from_be_bytes(length);
    let length = usize::try_from(length).map_err(|wide| {
        protocol_error(format!(
            "an HSMS length of {length} is past what this machine holds: {wide}"
        ))
    })?;
    if length < HEADER_LEN {
        return Err(protocol_error("an HSMS message shorter than its header"));
    }
    ceiling::within(length, MAX_BODY, "Xmip reads in one message")?;
    let mut bytes = read::exact(reader, length, "an HSMS message")?;
    let header = Header::read(&mut Cursor::new(&bytes))?;
    bytes.drain(..HEADER_LEN);
    Ok(Some(Message {
        header,
        body: bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_data_message_and_a_control_message_round_trip() {
        let primary = Message {
            header: Header::data(1, 6, 11, true, 0x0102_0304),
            body: vec![0x01, 0x00],
        };
        let bytes = encode(&primary.header, &primary.body).expect("encoded");
        assert_eq!(
            bytes,
            [0, 0, 0, 12, 0, 1, 0x86, 11, 0, 0, 1, 2, 3, 4, 0x01, 0x00]
        );
        let back = read_message(&mut bytes.as_slice())
            .expect("read")
            .expect("one");
        assert_eq!(back, primary);
        let reply = primary.header.reply().expect("the next function up");
        assert_eq!(
            (reply.function, reply.wait, reply.system),
            (12, false, 0x0102_0304)
        );
        let abort = primary.header.abort();
        assert_eq!(
            (abort.stream, abort.function, abort.wait, abort.system),
            (6, 0, false, 0x0102_0304)
        );
        let select = Message {
            header: Header::control(0xFFFF, SType::SelectReq, 0, 7),
            body: Vec::new(),
        };
        let mut wire = Vec::new();
        write_message(&mut wire, &select.header, &select.body).expect("write");
        assert_eq!(wire.first_chunk(), Some(&[0, 0, 0, 10]));
        assert_eq!(wire.get(9), Some(&1), "select.req");
        let back = read_message(&mut wire.as_slice())
            .expect("read")
            .expect("one");
        assert_eq!(back, select);
        assert_matches!(read_message(&mut &b""[..]), Ok(None), "closed");
        for stype in [SType::Data, SType::LinktestRsp, SType::SeparateReq] {
            assert_eq!(SType::try_from(u8::from(stype)).expect("byte"), stype);
        }
    }

    #[test]
    fn what_is_not_hsms_is_refused() {
        assert_matches!(
            read_message(&mut &[0u8, 0, 0, 4, 1, 2, 3, 4][..]),
            Err(_),
            "short"
        );
        let over = read_message(&mut &[4u8, 0, 0, 1][..]).expect_err("over 64 MiB");
        assert!(over.message.contains("Xmip reads in one message"), "{over}");
        let undefined = [0u8, 0, 0, 10, 0, 1, 0, 0, 0, 8, 0, 0, 0, 0];
        assert_matches!(read_message(&mut &undefined[..]), Err(_), "session type 8");
        assert_matches!(
            read_message(&mut &[0u8, 0, 0, 10, 0, 1][..]),
            Err(_),
            "cut off"
        );
        assert_matches!(SType::try_from(8), Err(_));
        assert!(!read_message(&mut &[0u8, 0][..]).expect_err("cut").retryable);
        let last = Header::data(1, 1, 255, true, 1);
        assert!(!last.reply().expect_err("no function above").retryable);
    }
}
