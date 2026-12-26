//! Bodies that are not plain UTF-8 text: forms with files, old encodings, packed and binary data.

use crate::proto::{self, Edit};
use std::io::Read;

/// Texts inside binary data count from this length. Shorter ones appear by chance in pictures.
const READABLE: usize = 16;
const MAX_UNPACKED: u64 = 64 * 1024 * 1024;

enum Kind {
    /// Text, perhaps with a few bytes of an old encoding.
    Text,
    Message,
    Gzip(Vec<u8>),
    /// UTF-16 with its byte order mark. PowerShell writes such files.
    Utf16(String),
    Binary,
    /// Packed, but damaged, packed twice or too large to look into.
    Sealed,
}

fn kind(bytes: &[u8]) -> Kind {
    if proto::is_text(bytes) {
        return Kind::Text;
    }
    if proto::is_message(bytes) { Kind::Message } else { other_kind(bytes) }
}

/// What the bytes are if they are neither plain text nor a message.
fn other_kind(bytes: &[u8]) -> Kind {
    const GZIP: &[u8] = &[0x1f, 0x8b, 8];
    if bytes.starts_with(GZIP) {
        let mut plain = vec![];
        let read = flate2::read::MultiGzDecoder::new(bytes).take(MAX_UNPACKED + 1).read_to_end(&mut plain);
        if read.is_ok_and(|n| n as u64 <= MAX_UNPACKED) && !plain.starts_with(GZIP) {
            return Kind::Gzip(plain);
        }
        return Kind::Sealed;
    }
    let unit = match bytes {
        [0xff, 0xfe, ..] => Some(u16::from_le_bytes as fn([u8; 2]) -> u16),
        [0xfe, 0xff, ..] => Some(u16::from_be_bytes as fn([u8; 2]) -> u16),
        _ => None,
    };
    if let Some(unit) = unit.filter(|_| bytes.len().is_multiple_of(2)) {
        let units: Vec<u16> = bytes[2..].as_chunks().0.iter().map(|b| unit(*b)).collect();
        if let Ok(text) = String::from_utf16(&units) {
            return Kind::Utf16(text);
        }
    }
    let binary = |b: &u8| *b < 0x20 && !b"\t\n\r\x0c\x1b".contains(b);
    if std::str::from_utf8(bytes).is_err() && bytes.iter().any(binary) { Kind::Binary } else { Kind::Text }
}

/// Bytes that are not UTF-8 become the last characters of Unicode. So do the bytes of a text that
/// really holds such a character.
const STRAY: u32 = 0x10_ff00;

fn to_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let stray = |byte: u8| char::from_u32(STRAY + u32::from(byte)).expect("below the end of Unicode");
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if u32::from(c) < STRAY {
                out.push(c);
            } else {
                out.extend(c.encode_utf8(&mut [0; 4]).bytes().map(stray));
            }
        }
        out.extend(chunk.invalid().iter().copied().map(stray));
    }
    out
}

fn to_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match u32::from(c).checked_sub(STRAY) {
            Some(byte) => out.push(byte as u8),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// The texts in binary data, one per line. `##)*+578467578245:<=9;;` is a table of numbers, no text.
fn visible(bytes: &[u8]) -> String {
    let is_word = |c: &char| c.is_alphanumeric() || " \t".contains(*c);
    let mostly_words = |t: &str| t.chars().filter(is_word).count() * 3 >= t.chars().count() * 2;
    // One readable cell makes the whole row of a table a text.
    let is_text = |run: &&str| {
        run.len() >= READABLE && run.split('\t').chain([*run]).any(|t| t.len() >= READABLE && mostly_words(t))
    };
    let runs = bytes.utf8_chunks().flat_map(|c| c.valid().split(|c: char| c.is_control() && c != '\t'));
    runs.filter(is_text).collect::<Vec<_>>().join("\n")
}

/// The delimiters, headers and contents of a form, in order and without gaps.
fn pieces<'a>(bytes: &'a [u8], boundary: Option<&str>) -> Vec<&'a [u8]> {
    let Some(boundary) = boundary.filter(|b| !b.is_empty()) else { return vec![bytes] };
    let find = |what: &[u8], from: usize| {
        bytes[from..].windows(what.len()).position(|w| w == what).map_or(bytes.len(), |i| from + i)
    };
    let mark = format!("--{boundary}");
    let (mut cuts, mut at) = (vec![0], find(mark.as_bytes(), 0));
    while at < bytes.len() {
        let headers = find(b"\r\n\r\n", at);
        let next = find(mark.as_bytes(), at + mark.len());
        let content = (headers + 4).min(next);
        let end = if bytes[content..next].ends_with(b"\r\n") { next - 2 } else { next };
        cuts.extend([at, content, end]);
        at = next;
    }
    cuts.push(bytes.len());
    cuts.windows(2).map(|w| &bytes[w[0]..w[1]]).filter(|piece| !piece.is_empty()).collect()
}

/// Rewrites every text of a body. None if it cannot: packed data is damaged, or `f` changes a text
/// in binary data, where another length would break the file.
pub fn edit(bytes: &[u8], boundary: Option<&str>, f: &mut Edit) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    for piece in pieces(bytes, boundary) {
        let new = match kind(piece) {
            Kind::Message => {
                let mut changes = 0;
                let new = proto::edit(piece, &mut |path, text| {
                    let (new, n) = f(path, text);
                    changes += n;
                    (new, n)
                })?;
                // A text in an old encoding can read as a message by chance. The one that finds more wins.
                let text = matches!(other_kind(piece), Kind::Text).then(|| f(&[], &to_text(piece)));
                Some(text.filter(|(_, n)| *n > changes).map_or(new, |(text, _)| to_bytes(&text)))
            }
            Kind::Gzip(plain) => {
                let new = edit(&plain, None, f)?;
                (new != plain).then(|| {
                    let mut gzip = vec![];
                    let mut pack = flate2::read::GzEncoder::new(&new[..], flate2::Compression::fast());
                    pack.read_to_end(&mut gzip).expect("reads from memory");
                    gzip
                })
            }
            Kind::Utf16(text) => {
                let little = piece[0] == 0xff;
                let pack = |unit: u16| if little { unit.to_le_bytes() } else { unit.to_be_bytes() };
                let (new, n) = f(&[], &text);
                (n > 0).then(|| [&piece[..2], &new.encode_utf16().flat_map(pack).collect::<Vec<_>>()].concat())
            }
            Kind::Text => {
                let (new, n) = f(&[], &to_text(piece));
                (n > 0).then(|| to_bytes(&new))
            }
            Kind::Sealed => return None,
            Kind::Binary => {
                let text = visible(piece);
                if !text.is_empty() && f(&[], &text).1 > 0 {
                    return None;
                }
                None
            }
        };
        out.extend_from_slice(new.as_deref().unwrap_or(piece));
    }
    Some(out)
}

/// The body for the traffic log. Empty for a body that is only binary.
pub fn readable(bytes: &[u8], boundary: Option<&str>) -> String {
    let pieces = pieces(bytes, boundary);
    let alone = pieces.len() == 1;
    let show = |piece: &[u8]| match kind(piece) {
        Kind::Message => proto::readable(piece),
        Kind::Gzip(plain) => readable(&plain, None),
        Kind::Utf16(text) => text,
        Kind::Text => String::from_utf8_lossy(piece).into_owned(),
        Kind::Binary | Kind::Sealed if alone => String::new(),
        Kind::Binary | Kind::Sealed => format!("[{} bytes of binary data]", piece.len()),
    };
    pieces.into_iter().map(show).collect()
}

/// How many bytes only had their visible texts checked.
pub fn binary(bytes: &[u8], boundary: Option<&str>) -> usize {
    let size = |piece: &[u8]| match kind(piece) {
        Kind::Binary | Kind::Sealed => piece.len(),
        Kind::Gzip(plain) => binary(&plain, None),
        _ => 0,
    };
    pieces(bytes, boundary).into_iter().map(size).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_without_findings_comes_back_byte_for_byte() {
        let form = b"pre--b\r\nA: 1\r\n\r\n\xff\x00\r\n--b\r\n\r\ntext\r\n--b--\r\nend";
        let all: Vec<u8> = (0..=255).chain(0..=255).collect();
        for bytes in [&form[..], &all, b"caf\xe9", b"--b", b"--b--b\r\n\r\n", b"\xff\xfea", b""] {
            for boundary in [None, Some("b"), Some("")] {
                assert_eq!(pieces(bytes, boundary).concat(), bytes);
                assert_eq!(edit(bytes, boundary, &mut |_, t| (t.into(), 0)).unwrap(), bytes);
                assert_eq!(to_bytes(&to_text(bytes)), bytes);
            }
        }
    }

    #[test]
    fn only_long_texts_in_binary_data_count() {
        let mut saw = String::new();
        let bytes = b"\x00\xffshort\x00\x01a text that is long enough\x00\xff";
        assert!(edit(bytes, None, &mut |_, t| (std::mem::replace(&mut saw, t.into()), 1)).is_none());
        assert_eq!(saw, "a text that is long enough");
        for noise in [&b"\x00\xffshort\x00"[..], b"\x00\xff###)*+578467578245:<=9;;345 \x00"] {
            assert!(edit(noise, None, &mut |_, t| (t.into(), 1)).is_some());
        }
    }

    #[test]
    fn a_table_with_noise_beside_the_text_is_checked() {
        let table = b"\x00\xffmai.tran@harborline.example\t##)*+:<=9;;##)*+:<=9;;##)*+:<=\x00";
        assert!(edit(table, None, &mut |_, t| (t.into(), usize::from(t.contains("mai.tran")))).is_none());
    }

    #[test]
    fn the_reading_that_finds_more_wins() {
        // An old text that also reads as a message: a text of 9 bytes, then 32 bytes of data.
        let body = |name: &str| [b"\n\tmai@a.vnX\" caf\xe9 ", name.as_bytes(), b"@b.vn, 10.1.2.3, 10.1.2."].concat();
        assert!(proto::is_message(&body("mai")));
        let new = edit(&body("mai"), None, &mut |_, t| (t.replace("mai@b", "xyz@b"), t.matches("mai").count()));
        assert_eq!(new.unwrap(), body("xyz"));
    }

    #[test]
    fn a_character_like_the_stand_ins_keeps_its_bytes() {
        let body = |name: &str| [&b"\xe9 "[..], "\u{10ff41} ".as_bytes(), name.as_bytes()].concat();
        let new = edit(&body("mai"), None, &mut |_, t| (t.replace("mai", "user_01"), 1));
        assert_eq!(new.unwrap(), body("user_01"));
    }

    #[test]
    fn packed_data_that_cannot_be_unpacked_is_refused() {
        let mut gzip = vec![];
        let text = &b"mai@harborline.example 10.1.2.3"[..];
        flate2::read::GzEncoder::new(text, flate2::Compression::fast()).read_to_end(&mut gzip).unwrap();
        assert!(edit(&gzip, None, &mut |_, t| (t.into(), 0)).is_some());
        assert!(edit(&gzip[..gzip.len() - 9], None, &mut |_, t| (t.into(), 0)).is_none());
        // A file can unpack to itself without end.
        let mut twice = vec![];
        flate2::read::GzEncoder::new(&gzip[..], flate2::Compression::fast()).read_to_end(&mut twice).unwrap();
        assert!(edit(&twice, None, &mut |_, t| (t.into(), 0)).is_none());
    }
}
