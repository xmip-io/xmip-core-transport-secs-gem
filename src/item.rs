//! SECS-II items, SEMI E5: the self-describing values every data message
//! is built from. A format byte — six bits of format code, two bits saying
//! how many length bytes follow — then the length in bytes, then the value;
//! a list's length counts elements rather than bytes and its elements
//! follow, each an item.
//!
//! Numbers are big-endian; an item of a numeric format holds as many values
//! as its length divides into. A message body is one item, usually a list.

use codec::cursor::Cursor;
use transport::error::{Result, TransportError, protocol_error};

/// One item, and by recursion the whole body.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    List(Vec<Item>),
    Ascii(String),
    Binary(Vec<u8>),
    Boolean(Vec<bool>),
    I1(Vec<i8>),
    I2(Vec<i16>),
    I4(Vec<i32>),
    I8(Vec<i64>),
    U1(Vec<u8>),
    U2(Vec<u16>),
    U4(Vec<u32>),
    U8(Vec<u64>),
    F4(Vec<f32>),
    F8(Vec<f64>),
}

const LIST: u8 = 0o00;
const BINARY: u8 = 0o10;
const BOOLEAN: u8 = 0o11;
const ASCII: u8 = 0o20;
const I8: u8 = 0o30;
const I1: u8 = 0o31;
const I2: u8 = 0o32;
const I4: u8 = 0o34;
const F8: u8 = 0o40;
const F4: u8 = 0o44;
const U8: u8 = 0o50;
const U1: u8 = 0o51;
const U2: u8 = 0o52;
const U4: u8 = 0o54;

/// The most an item's three length bytes hold: bytes, or a list's elements.
const MOST: u32 = 0x00FF_FFFF;

/// `item` as bytes on the wire.
///
/// # Errors
/// Where an item, or a list's count of elements, is more than its three
/// length bytes hold.
pub fn encode(item: &Item) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(item, &mut out)?;
    Ok(out)
}

fn encode_into(item: &Item, out: &mut Vec<u8>) -> Result<()> {
    match item {
        Item::List(items) => {
            head(LIST, items.len(), out)?;
            for element in items {
                encode_into(element, out)?;
            }
            Ok(())
        }
        Item::Ascii(text) => value(ASCII, text.as_bytes(), out),
        Item::Binary(bytes) => value(BINARY, bytes, out),
        Item::U1(bytes) => value(U1, bytes, out),
        Item::Boolean(flags) => values(BOOLEAN, flags.iter().map(|flag| [u8::from(*flag)]), out),
        Item::I1(v) => values(I1, v.iter().map(|n| n.to_be_bytes()), out),
        Item::I2(v) => values(I2, v.iter().map(|n| n.to_be_bytes()), out),
        Item::I4(v) => values(I4, v.iter().map(|n| n.to_be_bytes()), out),
        Item::I8(v) => values(I8, v.iter().map(|n| n.to_be_bytes()), out),
        Item::U2(v) => values(U2, v.iter().map(|n| n.to_be_bytes()), out),
        Item::U4(v) => values(U4, v.iter().map(|n| n.to_be_bytes()), out),
        Item::U8(v) => values(U8, v.iter().map(|n| n.to_be_bytes()), out),
        Item::F4(v) => values(F4, v.iter().map(|n| n.to_be_bytes()), out),
        Item::F8(v) => values(F8, v.iter().map(|n| n.to_be_bytes()), out),
    }
}

/// An item of `N`-byte values, each written straight into `out`.
fn values<const N: usize>(
    format: u8,
    each: impl ExactSizeIterator<Item = [u8; N]>,
    out: &mut Vec<u8>,
) -> Result<()> {
    // Never past `usize`: the values are held in memory already.
    let length = each.len().saturating_mul(N);
    head(format, length, out)?;
    out.reserve(length);
    out.extend(each.flatten());
    Ok(())
}

fn value(format: u8, bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    head(format, bytes.len(), out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// The format byte and as few length bytes as `length` needs.
fn head(format: u8, length: usize, out: &mut Vec<u8>) -> Result<()> {
    let Ok(length @ ..=MOST) = u32::try_from(length) else {
        return Err(TransportError::permanent(format!(
            "an item of {length} is over the {MOST} its three length bytes hold"
        )));
    };
    let code = format << 2;
    match length.to_be_bytes() {
        [_, 0, 0, low] => out.extend_from_slice(&[code | 1, low]),
        [_, 0, middle, low] => out.extend_from_slice(&[code | 2, middle, low]),
        [_, high, middle, low] => out.extend_from_slice(&[code | 3, high, middle, low]),
    }
    Ok(())
}

/// The one item `bytes` holds, all of them.
///
/// # Errors
/// A format code E5 does not define, a length past the end, a numeric item
/// whose length is not a whole number of values, or bytes left over.
pub fn decode(bytes: &[u8]) -> Result<Item> {
    let mut cursor = Cursor::new(bytes);
    let item = decode_at(&mut cursor, 0)?;
    if !cursor.is_empty() {
        return Err(protocol_error("bytes after the item"));
    }
    Ok(item)
}

fn decode_at(cursor: &mut Cursor<'_>, depth: usize) -> Result<Item> {
    codec::depth::within(depth, "a SECS-II item")?;
    let format_byte = cursor
        .byte()
        .map_err(|cut| protocol_error(format!("an item cut off at its format byte: {cut}")))?;
    let length = match *cursor
        .take(usize::from(format_byte & 0b11))
        .map_err(|cut| protocol_error(format!("an item cut off in its length: {cut}")))?
    {
        [low] => u32::from(low),
        [middle, low] => u32::from(u16::from_be_bytes([middle, low])),
        [high, middle, low] => u32::from_be_bytes([0, high, middle, low]),
        _ => return Err(protocol_error("a format byte with no length bytes")),
    };
    let length = usize::try_from(length).map_err(|wide| {
        protocol_error(format!(
            "an item of {length} is past what this machine holds: {wide}"
        ))
    })?;
    let format = format_byte >> 2;
    if format == LIST {
        let mut items = Vec::with_capacity(length.min(1024));
        for _ in 0..length {
            // Past `usize` never: the depth was refused past 64 above.
            items.push(decode_at(cursor, depth.saturating_add(1))?);
        }
        return Ok(Item::List(items));
    }
    let data = cursor
        .take(length)
        .map_err(|cut| protocol_error(format!("an item longer than what follows: {cut}")))?;
    let item = match format {
        ASCII => Item::Ascii(String::from_utf8_lossy(data).into_owned()),
        BINARY => Item::Binary(data.to_vec()),
        BOOLEAN => Item::Boolean(data.iter().map(|byte| *byte != 0).collect()),
        U1 => Item::U1(data.to_vec()),
        I1 => Item::I1(data.iter().copied().map(u8::cast_signed).collect()),
        I2 => Item::I2(split::<2>(data)?.map(i16::from_be_bytes).collect()),
        I4 => Item::I4(split::<4>(data)?.map(i32::from_be_bytes).collect()),
        I8 => Item::I8(split::<8>(data)?.map(i64::from_be_bytes).collect()),
        U2 => Item::U2(split::<2>(data)?.map(u16::from_be_bytes).collect()),
        U4 => Item::U4(split::<4>(data)?.map(u32::from_be_bytes).collect()),
        U8 => Item::U8(split::<8>(data)?.map(u64::from_be_bytes).collect()),
        F4 => Item::F4(split::<4>(data)?.map(f32::from_be_bytes).collect()),
        F8 => Item::F8(split::<8>(data)?.map(f64::from_be_bytes).collect()),
        other => {
            return Err(protocol_error(format!(
                "format code {other:#o} is not one E5 defines"
            )));
        }
    };
    Ok(item)
}

/// `data` as whole `N`-byte values.
fn split<const N: usize>(data: &[u8]) -> Result<impl Iterator<Item = [u8; N]>> {
    let (values, []) = data.as_chunks::<N>() else {
        return Err(protocol_error(format!(
            "a numeric item of {} bytes where each value is {N}",
            data.len()
        )));
    };
    Ok(values.iter().copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn every_format_round_trips() {
        let body = Item::List(vec![
            Item::U4(vec![1]),
            Item::List(vec![Item::List(vec![
                Item::Ascii("LOT-42".into()),
                Item::Binary(vec![0, 255]),
                Item::Boolean(vec![true, false]),
                Item::I1(vec![-1, 127]),
                Item::I2(vec![-2, 300]),
                Item::I4(vec![-70_000]),
                Item::I8(vec![i64::MIN]),
                Item::U1(vec![200]),
                Item::U2(vec![65_535]),
                Item::U4(vec![4_000_000_000]),
                Item::U8(vec![u64::MAX]),
                Item::F4(vec![1.5]),
                Item::F8(vec![-0.25]),
                Item::List(Vec::new()),
            ])]),
        ]);
        let bytes = encode(&body).expect("encoded");
        assert_eq!(bytes.first_chunk(), Some(&[1, 2]), "a list of two");
        assert_eq!(
            bytes.get(2..8),
            Some(&[0o54 << 2 | 1, 4, 0, 0, 0, 1][..]),
            "U4 1"
        );
        assert_eq!(decode(&bytes).expect("decode"), body);
        let long = Item::Binary(vec![7u8; 70_000]);
        let bytes = encode(&long).expect("encoded");
        assert_eq!(
            bytes.first_chunk(),
            Some(&[0o10 << 2 | 3, 0x01, 0x11, 0x70])
        );
        assert_eq!(decode(&bytes).expect("three length bytes"), long);
        let mid = encode(&Item::Ascii("x".repeat(300))).expect("encoded");
        assert_eq!(mid.first_chunk(), Some(&[0o20 << 2 | 2, 0x01, 0x2C]));
    }

    #[test]
    fn an_item_its_three_length_bytes_cannot_hold_is_refused_not_cut() {
        // Until 2026-12-09 its length was masked to three bytes: one of
        // 16 MiB was written with a length of 0 and its bytes after it.
        let full = usize::try_from(MOST).expect("three bytes fit");
        assert_matches!(encode(&Item::Binary(vec![0; full])), Ok(_));
        let refused = encode(&Item::Binary(vec![0; full + 1])).expect_err("over");
        assert!(!refused.retryable);
        assert!(refused.message.contains("three length bytes"), "{refused}");
    }

    #[test]
    fn what_is_not_secs_ii_is_refused() {
        assert_matches!(decode(&[]), Err(_), "empty");
        assert_matches!(decode(&[0o20 << 2]), Err(_), "no length bytes");
        assert_matches!(decode(&[0o20 << 2 | 2, 1]), Err(_), "cut in length");
        assert_matches!(decode(&[0o20 << 2 | 1, 5, b'a']), Err(_), "short");
        assert_matches!(
            decode(&[0o52 << 2 | 1, 3, 0, 0, 0]),
            Err(_),
            "U2 of 3 bytes"
        );
        assert_matches!(decode(&[0o77 << 2 | 1, 0]), Err(_), "no such format");
        assert_matches!(decode(&[1, 1]), Err(_), "a list of one, empty");
        assert_matches!(decode(&[0o51 << 2 | 1, 1, 9, 9]), Err(_), "left over");
    }

    #[test]
    fn a_list_is_read_to_the_estates_one_depth_and_refused_past_it() {
        // Lists of one, nested `levels` deep, around an empty list.
        let nested = |levels: usize| [[1, 1].repeat(levels), vec![1, 0]].concat();
        decode(&nested(codec::depth::MAX_DEPTH)).expect("the last level");
        let refused = decode(&nested(codec::depth::MAX_DEPTH + 1)).expect_err("too deep");
        assert!(!refused.retryable);
        assert_eq!(
            refused.message,
            "a SECS-II item nests past the 64 levels Xmip reads"
        );
    }
}
