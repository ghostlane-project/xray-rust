//! Reading a geodata entry in consecutive pieces of whole top-level fields,
//! so that an entry of tens of megabytes is never held as one buffer. Every
//! piece is a plain body by itself, which the readers of a whole body walk as
//! it is.

use std::io::{self, Read};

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

/// Reads the `len` bytes of an entry from `reader` and hands them to `visit`
/// in order, about `piece_size` bytes at a time, each call with whole
/// top-level fields only. A field longer than `piece_size` makes its piece as
/// long as it needs to be.
pub(crate) fn for_each_piece<E>(
    reader: &mut impl Read,
    len: usize,
    piece_size: usize,
    mut visit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), PieceError<E>> {
    let mut piece = Vec::with_capacity(piece_size.min(len));
    let mut unread = len;
    // How long the piece has to be to hold its first field.
    let mut needed = 0;
    loop {
        let wanted = piece_size.max(needed).saturating_sub(piece.len());
        let more = wanted.min(unread);
        let held = piece.len();
        piece.reserve_exact(more);
        piece.resize(held + more, 0);
        reader
            .read_exact(&mut piece[held..])
            .map_err(PieceError::Read)?;
        unread -= more;

        let mut whole = 0;
        needed = 0;
        while whole < piece.len() {
            let rest = &piece[whole..];
            match field_size(rest).map_err(|()| PieceError::NotInPieces)? {
                Some(size) if size > MAX_PIECE_FIELD_SIZE => return Err(PieceError::NotInPieces),
                Some(size) if size <= rest.len() => whole += size,
                Some(size) => {
                    needed = size;
                    break;
                }
                // The head of the field is cut too: a key and a length take
                // twenty bytes at most.
                None => {
                    needed = rest.len() + 20;
                    break;
                }
            }
        }
        if whole == 0 && unread == 0 && !piece.is_empty() {
            return Err(PieceError::NotInPieces);
        }
        if whole > 0 {
            visit(&piece[..whole]).map_err(PieceError::Visit)?;
            piece.drain(..whole);
        }
        if unread == 0 && piece.is_empty() {
            return Ok(());
        }
    }
}

/// The length of the field `bytes` begins with, key included; `None` when
/// `bytes` ends before the field says how long it is, and an error when it is
/// not a field of a plain body.
fn field_size(bytes: &[u8]) -> Result<Option<usize>, ()> {
    let Some((key, key_size)) = varint(bytes)? else {
        return Ok(None);
    };
    if key >> 3 == 0 {
        return Err(());
    }
    let rest = &bytes[key_size..];
    let value_size = match key & 0x07 {
        0 => match varint(rest)? {
            Some((_, size)) => size,
            None => return Ok(None),
        },
        1 => 8,
        2 => match varint(rest)? {
            Some((length, size)) => usize::try_from(length)
                .ok()
                .and_then(|length| length.checked_add(size))
                .ok_or(())?,
            None => return Ok(None),
        },
        5 => 4,
        _ => return Err(()),
    };
    key_size.checked_add(value_size).map(Some).ok_or(())
}

/// A varint and how many bytes it takes, `None` when `bytes` ends inside it.
fn varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, ()> {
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

    fn pieces(body: &[u8], piece_size: usize) -> Result<Vec<Vec<u8>>, PieceError<()>> {
        let mut pieces = Vec::new();
        for_each_piece(&mut &body[..], body.len(), piece_size, |piece| {
            pieces.push(piece.to_vec());
            Ok::<_, ()>(())
        })?;
        Ok(pieces)
    }

    /// Fields of many lengths, a varint and fixed-size ones among them, read
    /// with every piece size up to the whole: the borders fall everywhere.
    #[test]
    fn pieces_hold_whole_fields_wherever_the_borders_fall() {
        let mut fields = vec![
            field(1, b"CODE"),
            vec![0x18, 0x96, 0x01],
            vec![0x21, 1, 2, 3, 4, 5, 6, 7, 8],
            vec![0x2d, 1, 2, 3, 4],
        ];
        for length in [0, 1, 5, 30, 127, 128, 300] {
            fields.push(field(2, &vec![b'x'; length]));
        }
        fields.push(field(1, b"LAST"));
        let body = fields.concat();
        let ends = fields
            .iter()
            .scan(0, |end, field| {
                *end += field.len();
                Some(*end)
            })
            .collect::<Vec<_>>();

        for piece_size in 1..=body.len() + 1 {
            let read = pieces(&body, piece_size).unwrap();
            assert_eq!(read.concat(), body, "piece size {piece_size}");
            let mut at = 0;
            for piece in &read {
                at += piece.len();
                assert!(ends.contains(&at), "piece size {piece_size} cut at {at}");
                // A piece is longer than asked only for a field that is.
                assert!(piece.len() <= piece_size.max(303) + 20);
            }
        }
    }

    #[test]
    fn a_body_that_ends_inside_a_field_is_not_read_in_pieces() {
        let body = [field(1, b"CODE"), field(2, &[b'x'; 40])].concat();
        for cut in [1, 7, body.len() - 1] {
            for piece_size in [1, 8, 64] {
                assert!(
                    matches!(
                        pieces(&body[..cut], piece_size),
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
            assert!(matches!(pieces(&body, 4), Err(PieceError::NotInPieces)));
        }
    }

    #[test]
    fn a_field_longer_than_a_record_ends_the_reading() {
        let longest = MAX_PIECE_FIELD_SIZE - 4;
        let body = field(2, &vec![b'x'; longest]);
        assert_eq!(body.len(), MAX_PIECE_FIELD_SIZE);
        assert_eq!(pieces(&body, 16).unwrap(), [body]);
        let body = field(2, &vec![b'x'; longest + 1]);
        for piece_size in [16, 2 * MAX_PIECE_FIELD_SIZE] {
            assert!(matches!(
                pieces(&body, piece_size),
                Err(PieceError::NotInPieces)
            ));
        }
        // What the head claims is not read, let alone held.
        let claimed = [0x12, 0xff, 0xff, 0xff, 0xff, 0x0f];
        assert!(matches!(
            for_each_piece(&mut &claimed[..], 1 << 30, 16, |_| Ok::<_, ()>(())),
            Err(PieceError::NotInPieces) | Err(PieceError::Read(_))
        ));
    }

    #[test]
    fn a_file_shorter_than_its_entry_is_a_read_error() {
        let body = field(1, b"CODE");
        assert!(matches!(
            for_each_piece(&mut &body[..], body.len() + 1, 64, |_| Ok::<_, ()>(())),
            Err(PieceError::Read(_))
        ));
    }
}
