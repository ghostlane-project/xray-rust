//! Reading a geodata entry in pieces, so that one of tens of megabytes is
//! never held as one buffer. Its top-level fields are handed on one by one,
//! each whole, wherever the borders of the pieces fall.

use std::io::{self, Read};

use crate::geodata_wire::Value;

/// How much of an entry is held at a time; an entry no longer than this is
/// read whole.
pub(crate) const PIECE_SIZE: usize = 256 * 1024;
/// The longest top-level field an entry read in pieces may hold, so that one
/// field cannot make a piece grow without bound. A record of a real list is a
/// few hundred bytes at most.
pub(crate) const MAX_PIECE_FIELD_SIZE: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum PieceError<E> {
    Read(io::Error),
    /// The bytes are not fields that end where they say, or hold one longer
    /// than [`MAX_PIECE_FIELD_SIZE`]. The reader of whole bodies says what is
    /// wrong, if anything is.
    NotInPieces,
    Visit(E),
}

/// A top-level field of an entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Field<'a> {
    pub(crate) number: u32,
    pub(crate) value: Value<'a>,
    /// Whether the value is known to be ASCII; one that is may still be said
    /// not to be known.
    pub(crate) ascii: bool,
}

/// Reads the `len` bytes of an entry from `reader` and hands its top-level
/// fields to `visit` in order. About `piece_size` bytes are held at a time,
/// and more only for a field that is longer.
#[inline]
pub(crate) fn for_each_field<E>(
    reader: &mut impl Read,
    len: usize,
    piece_size: usize,
    mut visit: impl FnMut(Field<'_>) -> Result<(), E>,
) -> Result<(), PieceError<E>> {
    let mut piece = Vec::new();
    // What is read and not visited yet, at the front of the piece.
    let mut held = 0;
    let mut unread = len;
    // How long the piece has to be to hold its first field.
    let mut needed = 0;
    loop {
        let more = piece_size.max(needed).saturating_sub(held).min(unread);
        if piece.len() < held + more {
            piece.reserve_exact(held + more - piece.len());
            piece.resize(held + more, 0);
        }
        reader
            .read_exact(&mut piece[held..held + more])
            .map_err(PieceError::Read)?;
        held += more;
        unread -= more;

        let mut at = 0;
        let mut ascii = AsciiRun::default();
        needed = 0;
        while at < held {
            match first_field(&piece[at..held]).map_err(|()| PieceError::NotInPieces)? {
                First::Whole {
                    number,
                    value,
                    size,
                } => {
                    let end = at + size;
                    visit(Field {
                        number,
                        value,
                        ascii: ascii.covers(&piece[..held], at, end),
                    })
                    .map_err(PieceError::Visit)?;
                    at = end;
                }
                First::Cut { size } => {
                    needed = size;
                    break;
                }
            }
        }
        if at == 0 && unread == 0 && held > 0 {
            return Err(PieceError::NotInPieces);
        }
        piece.copy_within(at..held, 0);
        held -= at;
        if held == 0 && unread == 0 {
            return Ok(());
        }
    }
}

/// Which bytes of a piece are known to be ASCII, looked at a block at a time as
/// the walk comes to them: nearly all of a list is, and a block takes no longer
/// to look at than a name.
#[derive(Default)]
struct AsciiRun {
    from: usize,
    to: usize,
}

impl AsciiRun {
    const BLOCK: usize = 4 * 1024;

    /// Whether `piece[start..end]` is known to be ASCII. `start` never goes
    /// back.
    #[inline]
    fn covers(&mut self, piece: &[u8], start: usize, end: usize) -> bool {
        while self.to < end {
            let next = piece.len().min(self.to + Self::BLOCK);
            if !piece[self.to..next].is_ascii() {
                self.from = next;
            }
            self.to = next;
        }
        self.from <= start
    }
}

/// The field some bytes begin with.
enum First<'a> {
    Whole {
        number: u32,
        value: Value<'a>,
        /// How many bytes it takes, key included.
        size: usize,
    },
    /// The bytes end inside it: how many hold it, or its head when that is
    /// cut too.
    Cut { size: usize },
}

/// Reads the first field of `bytes`; an error when it is not one of a plain
/// body, or a longer one than a piece takes.
#[inline]
fn first_field(bytes: &[u8]) -> Result<First<'_>, ()> {
    // A key and a length take twenty bytes at most.
    let head_cut = Ok(First::Cut {
        size: bytes.len() + 20,
    });
    let Some((key, key_size)) = varint(bytes)? else {
        return head_cut;
    };
    let number = u32::try_from(key).map_err(drop)? >> 3;
    if number == 0 {
        return Err(());
    }
    let rest = &bytes[key_size..];
    let (head, length) = match key & 0x07 {
        0 => match varint(rest)? {
            Some((_, size)) => (key_size, size),
            None => return head_cut,
        },
        1 => (key_size, 8),
        2 => match varint(rest)? {
            Some((length, size)) => (key_size + size, usize::try_from(length).map_err(drop)?),
            None => return head_cut,
        },
        5 => (key_size, 4),
        _ => return Err(()),
    };
    let size = head.checked_add(length).ok_or(())?;
    if size > MAX_PIECE_FIELD_SIZE {
        return Err(());
    }
    let Some(value) = bytes.get(head..size) else {
        return Ok(First::Cut { size });
    };
    Ok(First::Whole {
        number,
        value: match key & 0x07 {
            2 => Value::Bytes(value),
            // What the number is nobody asks a site for.
            0 => Value::Varint(varint(value)?.map_or(0, |(value, _)| value)),
            _ => Value::Fixed,
        },
        size,
    })
}

/// A varint and how many bytes it takes, `None` when `bytes` ends inside it.
#[inline]
fn varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, ()> {
    // The keys and lengths of nearly every record are one byte.
    if let Some(byte @ 0..=0x7f) = bytes.first() {
        return Ok(Some((u64::from(*byte), 1)));
    }
    let mut value = 0_u64;
    for (index, byte) in bytes.iter().take(10).enumerate() {
        if index == 9 && *byte > 1 {
            return Err(());
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(Some((value, index + 1)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(number: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![number << 3 | 2];
        let mut length = value.len();
        while length >= 0x80 {
            bytes.push(length as u8 | 0x80);
            length >>= 7;
        }
        bytes.push(length as u8);
        bytes.extend_from_slice(value);
        bytes
    }

    /// The bytes of a body, and the most that was asked for at once.
    struct Body<'a> {
        rest: &'a [u8],
        longest: usize,
    }

    impl Read for Body<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.longest = self.longest.max(output.len());
            self.rest.read(output)
        }
    }

    /// The fields of `body` as `(number, value)`, a varint as its bytes.
    fn fields(body: &[u8], piece_size: usize) -> Result<Vec<(u32, Vec<u8>)>, PieceError<()>> {
        let mut fields = Vec::new();
        let mut reader = Body {
            rest: body,
            longest: 0,
        };
        for_each_field(&mut reader, body.len(), piece_size, |field| {
            if let (true, Value::Bytes(value)) = (field.ascii, field.value) {
                assert!(value.is_ascii());
            }
            fields.push((
                field.number,
                match field.value {
                    Value::Bytes(value) => value.to_vec(),
                    Value::Varint(value) => value.to_le_bytes().to_vec(),
                    Value::Fixed => Vec::new(),
                },
            ));
            Ok::<_, ()>(())
        })?;
        // A piece is longer than asked only for a field that is.
        assert!(reader.longest <= piece_size.max(MAX_PIECE_FIELD_SIZE.min(body.len())) + 20);
        Ok(fields)
    }

    /// Fields of many lengths, a varint and fixed-size ones among them, read
    /// with every piece size up to the whole: the borders fall everywhere.
    #[test]
    fn fields_are_whole_wherever_the_borders_fall() {
        let mut body = [
            &field(1, b"CODE")[..],
            &[0x18, 0x96, 0x01],
            &[0x21, 1, 2, 3, 4, 5, 6, 7, 8],
            &[0x2d, 1, 2, 3, 4],
        ]
        .concat();
        let mut expected = vec![
            (1, b"CODE".to_vec()),
            (3, 150_u64.to_le_bytes().to_vec()),
            (4, Vec::new()),
            (5, Vec::new()),
        ];
        for length in [0, 1, 5, 30, 127, 128, 300] {
            body.extend(field(2, &vec![b'x'; length]));
            expected.push((2, vec![b'x'; length]));
        }
        body.extend(field(1, b"LAST"));
        expected.push((1, b"LAST".to_vec()));

        for piece_size in 1..=body.len() + 1 {
            assert_eq!(
                fields(&body, piece_size).unwrap(),
                expected,
                "piece size {piece_size}"
            );
        }
    }

    /// A byte above ASCII makes the names of its block unknown and no other's,
    /// whichever block it is in and wherever the names lie.
    #[test]
    fn only_the_names_beside_a_byte_above_ascii_are_not_known_to_be_ascii() {
        let names = 2_000;
        let mut body = Vec::new();
        for index in 0..names {
            let mut name = vec![b'n'; 10 + index % 7];
            if index == 0 || index == 900 || index == names - 1 {
                name[index % 7] = 0xc3;
            }
            body.extend(field(2, &name));
        }
        for piece_size in [100, 4_096, 10_000, body.len()] {
            let (mut known, mut unknown) = (0, 0);
            for_each_field(&mut &body[..], body.len(), piece_size, |field| {
                let Value::Bytes(value) = field.value else {
                    panic!("{field:?}");
                };
                assert!(value.is_ascii() || !field.ascii);
                *if field.ascii {
                    &mut known
                } else {
                    &mut unknown
                } += 1;
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(known + unknown, names);
            // Three blocks at most, of names of twelve bytes and more, and
            // the two names across the borders of each.
            assert!((3..=3 * (AsciiRun::BLOCK / 12 + 2)).contains(&unknown));
        }
    }

    #[test]
    fn a_body_that_ends_inside_a_field_is_not_read_in_pieces() {
        let body = [field(1, b"CODE"), field(2, &[b'x'; 40])].concat();
        for cut in [1, 7, body.len() - 1] {
            for piece_size in [1, 8, 64] {
                assert!(
                    matches!(
                        fields(&body[..cut], piece_size),
                        Err(PieceError::NotInPieces)
                    ),
                    "cut {cut}, piece size {piece_size}"
                );
            }
        }
    }

    #[test]
    fn groups_and_field_zero_are_not_read_in_pieces() {
        for bad in [&[0x1b_u8, 0x1c][..], &[0x02, 0x00], &[0x16]] {
            let body = [&field(1, b"CODE")[..], bad].concat();
            assert!(matches!(fields(&body, 4), Err(PieceError::NotInPieces)));
        }
    }

    #[test]
    fn a_field_longer_than_a_record_ends_the_reading() {
        let longest = MAX_PIECE_FIELD_SIZE - 4;
        let body = field(2, &vec![b'x'; longest]);
        assert_eq!(body.len(), MAX_PIECE_FIELD_SIZE);
        assert_eq!(fields(&body, 16).unwrap(), [(2, vec![b'x'; longest])]);
        let body = field(2, &vec![b'x'; longest + 1]);
        for piece_size in [16, 2 * MAX_PIECE_FIELD_SIZE] {
            assert!(matches!(
                fields(&body, piece_size),
                Err(PieceError::NotInPieces)
            ));
        }
        // What the head claims is not read, let alone held.
        let claimed = [0x12, 0xff, 0xff, 0xff, 0xff, 0x0f];
        assert!(matches!(
            for_each_field(&mut &claimed[..], 1 << 30, 16, |_| Ok::<_, ()>(())),
            Err(PieceError::NotInPieces) | Err(PieceError::Read(_))
        ));
    }

    #[test]
    fn a_file_shorter_than_its_entry_is_a_read_error() {
        let body = field(1, b"CODE");
        assert!(matches!(
            for_each_field(&mut &body[..], body.len() + 1, 64, |_| Ok::<_, ()>(())),
            Err(PieceError::Read(_))
        ));
    }
}
