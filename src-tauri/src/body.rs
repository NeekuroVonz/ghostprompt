//! Bodies that are not plain UTF-8 text: forms with files, old encodings, packed and binary data.

use crate::{
    pdf,
    proto::{self, Edit, is_changed},
};
use std::{collections::HashSet, io::Read};

const ZIP: &[u8] = b"PK\x03\x04";
/// Texts inside binary data count from this length. Shorter ones appear by chance in pictures.
const READABLE: usize = 16;
/// So many bytes beside a text can belong to the file format, as in PNG.
const GLUED: usize = 4;
/// How deep archives inside archives are looked into.
const MAX_PACKED: usize = 4;
/// For everything in one body together, because an archive can hold many archives.
const MAX_UNPACKED: u64 = 128 * 1024 * 1024;

enum Kind {
    /// Text, perhaps with a few bytes of an old encoding.
    Text,
    Message,
    Gzip(Vec<u8>),
    /// The files in a zip archive, such as a Word, Excel or PowerPoint document, or the texts in a PDF.
    Files(Vec<Vec<u8>>),
    /// UTF-16 with its byte order mark. PowerShell writes such files.
    Utf16(String),
    Binary,
    /// Packed, but damaged, packed twice or too large to look into.
    Sealed,
}

/// A PDF or an archive, also if all of it happens to be readable characters.
pub fn is_file(bytes: &[u8]) -> bool {
    pdf::is_pdf(bytes) || bytes.starts_with(ZIP)
}

/// `room` is how much may still be unpacked.
fn kind(bytes: &[u8], room: &mut u64) -> Kind {
    if pdf::is_pdf(bytes) {
        return pdf::parts(bytes, room).map_or(Kind::Sealed, Kind::Files);
    }
    if proto::is_text(bytes) && !is_file(bytes) {
        return Kind::Text;
    }
    if proto::is_message(bytes) { Kind::Message } else { other_kind(bytes, room) }
}

/// What the bytes are if they are neither plain text nor a message.
fn other_kind(bytes: &[u8], room: &mut u64) -> Kind {
    const GZIP: &[u8] = &[0x1f, 0x8b, 8];
    if bytes.starts_with(GZIP) {
        let mut plain = vec![];
        let read = flate2::read::MultiGzDecoder::new(bytes).take(*room + 1).read_to_end(&mut plain);
        let left = room.checked_sub(plain.len() as u64).filter(|_| read.is_ok() && !plain.starts_with(GZIP));
        return left.map_or(Kind::Sealed, |left| {
            *room = left;
            Kind::Gzip(plain)
        });
    }
    if bytes.starts_with(ZIP) {
        return unzip(bytes, room).map_or(Kind::Sealed, Kind::Files);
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

/// The files, their names and the notes. None if the archive is damaged, encrypted, too large or packed in a rare way.
fn unzip(bytes: &[u8], room: &mut u64) -> Option<Vec<Vec<u8>>> {
    let u16 = |at: usize| Some(usize::from(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?)));
    let u32 = |at: usize| usize::try_from(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?)).ok();
    let end = bytes.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let (count, mut at) = (u16(end + 10)?, u32(end + 16)?);
    let (mut files, mut notes) = (vec![], bytes.get(end + 22..)?.to_vec());
    for _ in 0..count {
        let encrypted = u16(at + 8)? & 1 == 1;
        if bytes.get(at..at + 4)? != b"PK\x01\x02" || encrypted {
            return None;
        }
        let local = u32(at + 42)?;
        let start = local.checked_add(30 + u16(local.checked_add(26)?)? + u16(local.checked_add(28)?)?)?;
        let packed = bytes.get(start..start.checked_add(u32(at + 20)?)?)?;
        let mut file = vec![];
        match u16(at + 10)? {
            0 => file.extend_from_slice(packed),
            8 => {
                flate2::read::DeflateDecoder::new(packed).take(*room + 1).read_to_end(&mut file).ok()?;
            }
            _ => return None,
        }
        *room = room.checked_sub(file.len() as u64)?;
        files.push(file);
        let name = at + 46..at + 46 + u16(at + 28)?;
        let note = name.end + u16(at + 30)?;
        at = note + u16(at + 32)?;
        for text in [name, note..at] {
            notes.push(b'\n');
            notes.extend_from_slice(bytes.get(text)?);
        }
    }
    files.push(notes);
    Some(files)
}

/// The words of an XML document. Word cuts a sentence into many elements, so only the end of a
/// paragraph, a cell or a line separates two words.
fn xml_text(xml: &str) -> String {
    let mut out = String::new();
    for part in xml.split('<') {
        let (tag, text) = part.split_once('>').unwrap_or(("", part));
        let name = tag.trim_matches('/').split([' ', '/']).next().unwrap_or_default();
        if matches!(name.rsplit(':').next(), Some("p" | "si" | "c" | "v" | "br" | "cr" | "tab" | "row" | "tr" | "tc")) {
            out.push('\n');
        }
        out.push_str(text);
    }
    out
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

/// Whether each value is close to the last one, as in the colors `!"#$%&'()*+,-./0123456789:;`.
/// A number such as 4111 1111 1111 1111 has fewer different characters.
pub fn is_curve(bytes: &[u8]) -> bool {
    let near = bytes.windows(2).filter(|w| w[0].abs_diff(w[1]) <= 3).count();
    near * 5 > bytes.len() * 4 && bytes.iter().collect::<HashSet<_>>().len() >= 14
}

/// The texts in binary data, one per line. `##)*+578467578245:<=9;;` is a table of numbers, no text.
pub fn visible(bytes: &[u8]) -> String {
    let is_word = |c: &char| c.is_alphanumeric() || " \t".contains(*c);
    let mostly_words = |t: &str| t.chars().filter(is_word).count() * 3 >= t.chars().count() * 2;
    // One readable line or cell makes everything around it a text.
    let is_text = |run: &&str| {
        let parts = run.split(['\t', '\r', '\n']).chain([*run]);
        run.len() >= READABLE
            && parts.into_iter().any(|t| t.len() >= READABLE && mostly_words(t) && !is_curve(t.as_bytes()))
    };
    let runs = bytes.utf8_chunks().flat_map(|c| c.valid().split(|c: char| c.is_control() && !"\t\r\n".contains(c)));
    let mut out = vec![];
    for run in runs.filter(is_text) {
        out.push(run);
        // The length before a text and the checksum after it can look like letters of its first
        // or last word, so these are also read without them. Not the whole text: a table name in
        // SQL would be learned without its end.
        let mut gaps =
            run.match_indices(char::is_whitespace).map(|(i, _)| i).filter(|i| run[..*i].ends_with(char::is_alphabetic));
        let first = gaps.next().unwrap_or(run.len());
        let last = gaps.next_back().unwrap_or(if first < run.len() { first } else { 0 });
        let starts = run.char_indices().map(|(i, _)| i).skip(1).take(GLUED);
        let ends = run.char_indices().rev().map(|(i, _)| i).take(GLUED);
        out.extend(starts.filter_map(|i| run.get(i..first)));
        out.extend(ends.filter_map(|i| run.get(last..i)));
    }
    out.join("\n")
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
    edit_at(bytes, boundary, 0, &mut { MAX_UNPACKED }, f)
}

fn edit_at(bytes: &[u8], boundary: Option<&str>, depth: usize, room: &mut u64, f: &mut Edit) -> Option<Vec<u8>> {
    if depth > MAX_PACKED {
        return None; // an archive can hold itself
    }
    let mut out = Vec::with_capacity(bytes.len());
    for piece in pieces(bytes, boundary) {
        let new = match kind(piece, room) {
            Kind::Message => {
                let mut changes = vec![];
                let new = proto::edit_all(piece, &mut |path, text| {
                    let (new, found) = f(path, text);
                    changes.extend(found.iter().cloned());
                    (new, found)
                })?;
                // A text in an old encoding can read as a message by chance.
                Some(match other_kind(piece, room) {
                    Kind::Text => proto::pick(piece, (new, changes), f(&[], &to_text(piece)), &to_bytes).0,
                    _ => new,
                })
            }
            Kind::Gzip(plain) => {
                let new = edit_at(&plain, None, depth + 1, room, f)?;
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
                is_changed(&n).then(|| [&piece[..2], &new.encode_utf16().flat_map(pack).collect::<Vec<_>>()].concat())
            }
            Kind::Text => {
                let (new, n) = f(&[], &to_text(piece));
                is_changed(&n).then(|| to_bytes(&new))
            }
            Kind::Files(files) => {
                let mut private = false;
                let mut look = |path: &[u32], text: &str| {
                    let (new, found) = f(path, text);
                    private |= is_changed(&found);
                    (new, found)
                };
                for file in files {
                    if let Some(xml) = str::from_utf8(&file).ok().filter(|t| t.starts_with(['<', '\u{feff}'])) {
                        look(&[], &xml_text(xml));
                    }
                    edit_at(&file, None, depth + 1, room, &mut look)?;
                }
                if private {
                    return None;
                }
                None
            }
            Kind::Sealed => return None,
            Kind::Binary => {
                let text = visible(piece);
                if !text.is_empty() && is_changed(&f(&[], &text).1) {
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
    let show = |piece: &[u8]| match kind(piece, &mut { MAX_UNPACKED }) {
        Kind::Message => proto::readable(piece),
        Kind::Gzip(plain) => readable(&plain, None),
        Kind::Utf16(text) => text,
        Kind::Text => String::from_utf8_lossy(piece).into_owned(),
        Kind::Binary | Kind::Files(_) | Kind::Sealed if alone => String::new(),
        Kind::Binary | Kind::Files(_) | Kind::Sealed => format!("[{} bytes of binary data]", piece.len()),
    };
    pieces.into_iter().map(show).collect()
}

/// How many bytes only had their visible texts checked.
pub fn binary(bytes: &[u8], boundary: Option<&str>) -> usize {
    let size = |piece: &[u8]| match kind(piece, &mut { MAX_UNPACKED }) {
        Kind::Binary | Kind::Files(_) | Kind::Sealed => piece.len(),
        Kind::Gzip(plain) => binary(&plain, None),
        _ => 0,
    };
    pieces(bytes, boundary).into_iter().map(size).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(n: usize) -> proto::Changes {
        vec![Default::default(); n]
    }

    #[test]
    fn a_body_without_findings_comes_back_byte_for_byte() {
        let form = b"pre--b\r\nA: 1\r\n\r\n\xff\x00\r\n--b\r\n\r\ntext\r\n--b--\r\nend";
        let all: Vec<u8> = (0..=255).chain(0..=255).collect();
        for bytes in [&form[..], &all, b"caf\xe9", b"--b", b"--b--b\r\n\r\n", b"\xff\xfea", b""] {
            for boundary in [None, Some("b"), Some("")] {
                assert_eq!(pieces(bytes, boundary).concat(), bytes);
                assert_eq!(edit(bytes, boundary, &mut |_, t| (t.into(), vec![])).unwrap(), bytes);
                assert_eq!(to_bytes(&to_text(bytes)), bytes);
            }
        }
    }

    #[test]
    fn only_long_texts_in_binary_data_count() {
        let mut saw = String::new();
        let bytes = b"\x00\xffshort\x00\x01a text that is long enough\x00\xff";
        assert!(edit(bytes, None, &mut |_, t| (std::mem::replace(&mut saw, t.into()), found(1))).is_none());
        assert_eq!(saw.lines().next(), Some("a text that is long enough"));
        let curve = [b"\x00\xff", &b"\t!\"#$%$%&()*)+,-.0/012334567789:\n"[..], b"ABCDDEFGHIJKLMMNOPQ\x00"].concat();
        for noise in [&b"\x00\xffshort\x00"[..], b"\x00\xff###)*+578467578245:<=9;;345 \x00", &curve] {
            assert!(edit(noise, None, &mut |_, t| (t.into(), found(1))).is_some());
        }
    }

    #[test]
    fn a_table_with_noise_beside_the_text_is_checked() {
        for number in ["4111 1111 1111 1111", "4111111111111111", "card 5555555555554444"] {
            assert!(visible(&[b"\0\xff", number.as_bytes(), b"\0"].concat()).contains(number));
        }
        let table = b"\x00\xffmai.tran@harborline.example\t##)*+:<=9;;##)*+:<=9;;##)*+:<=\x00";
        assert!(edit(table, None, &mut |_, t| (t.into(), found(usize::from(t.contains("mai.tran"))))).is_none());
    }

    #[test]
    fn a_value_cut_by_a_false_field_boundary_is_found() {
        // An old text that also reads as a message: a text of 9 bytes, then 32 bytes of data.
        let body = |name: &str| [b"\n\tmai@a.vnX\" caf\xe9 ", name.as_bytes(), b"@b.vn, 10.1.2.3, 10.1.2."].concat();
        assert!(proto::is_message(&body("mai")));
        let new = edit(&body("mai"), None, &mut |_, t| {
            (t.replace("mai@b", "xyz@b"), vec![("mai@b".into(), "xyz@b".into()); t.matches("mai@b").count()])
        });
        assert_eq!(new.unwrap(), body("xyz"));
    }

    #[test]
    fn a_character_like_the_stand_ins_keeps_its_bytes() {
        let body = |name: &str| [&b"\xe9 "[..], "\u{10ff41} ".as_bytes(), name.as_bytes()].concat();
        let new = edit(&body("mai"), None, &mut |_, t| (t.replace("mai", "user_01"), found(1)));
        assert_eq!(new.unwrap(), body("user_01"));
    }

    #[test]
    fn bytes_that_look_like_letters_do_not_hide_a_text() {
        let rules = crate::vault::Detector::new(&[]);
        let mut find = |_: &[u32], t: &str| {
            let hits = crate::vault::Vault::exposed(&rules, t);
            (t.into(), hits.into_iter().map(|h| (h.original, "x".into())).collect())
        };
        let mail = "mai.tran@harborline.example";
        let key = concat!("sk-live-", "FakeSampleKey0000000001");
        for (before, value, after) in [
            ("", mail, "\u{713}?&"),
            ("", mail, "2a9f"),
            ("A", key, "\u{e9}"),
            ("call me at ", "+84 912 345 678", "9k"),
            ("", concat!("-----BEGIN PRIVATE", " KEY-----\nRmFrZVNhbXBsZUtleQ==\n-----END PRIVATE", " KEY-----\n"), ""),
        ] {
            let file =
                [b"\x89PNG\0\0\xff\0", before.as_bytes(), value.as_bytes(), after.as_bytes(), b"\0\xfe"].concat();
            assert!(edit(&file, None, &mut find).is_none(), "{before}{value}{after}");
        }
        let seen = visible(b"\0\xffSELECT * FROM ship_orders\0");
        assert!(!seen.contains("FROM ship_order\n"), "{seen}");
        assert!(edit(b"\x89PNG\0\0\xff\0Made with a paint program\0\xfe", None, &mut find).is_some());
    }

    /// A zip archive with one file, packed (8) or stored (0).
    fn zip(name: &str, file: &[u8], method: u8) -> Vec<u8> {
        let mut data = vec![];
        match method {
            8 => {
                _ = flate2::read::DeflateEncoder::new(file, flate2::Compression::fast()).read_to_end(&mut data).unwrap()
            }
            _ => data = file.to_vec(),
        }
        let n = |x: usize| (x as u32).to_le_bytes();
        let sizes = [[0; 4], n(data.len()), n(file.len()), n(name.len())].concat();
        let local = [b"PK\x03\x04\x14\0\0\0", &[method, 0, 0, 0, 0, 0][..], &sizes, name.as_bytes(), &data].concat();
        let entry =
            [b"PK\x01\x02\x14\0\x14\0\0\0", &[method, 0, 0, 0, 0, 0][..], &sizes, &[0; 14], name.as_bytes()].concat();
        let end = [&b"PK\x05\x06\0\0\0\0\x01\0\x01\0"[..], &n(entry.len()), &n(local.len()), &[0; 2]].concat();
        [local, entry, end].concat()
    }

    #[test]
    fn documents_are_checked_and_clean_ones_pass_unchanged() {
        let mut find = |_: &[u32], t: &str| (t.into(), found(usize::from(t.contains("mai.tran@harborline.example"))));
        let word = |a: &str, b: &str| format!("<w:p><w:r><w:t>{a}</w:t></w:r><w:r><w:t>{b}</w:t></w:r></w:p>");
        for method in [0, 8] {
            let clean = zip("word/document.xml", word("mail", " me").as_bytes(), method);
            assert_eq!(edit(&clean, None, &mut find).unwrap(), clean);
            for file in [
                word("mai.tr", "an@harborline.example"),
                r#"<Relationship Target="mailto:mai.tran@harborline.example"/>"#.into(),
                "name;mai.tran@harborline.example".into(),
            ] {
                let one = zip("a", file.as_bytes(), method);
                assert!(edit(&one, None, &mut find).is_none(), "{file}");
                assert!(edit(&zip("in.zip", &one, method), None, &mut find).is_none(), "{file}");
            }
        }
        // The names in an archive, and the notes to them.
        let one = zip("mai.tran@harborline.example.txt", b"x", 0);
        assert!(edit(&one, None, &mut find).is_none());
        let mut noted = zip("a", b"x", 0);
        noted.extend(b"from mai.tran@harborline.example");
        assert!(edit(&noted, None, &mut find).is_none());
        let mut deep = b"x".to_vec();
        for _ in 0..9 {
            deep = zip("in.zip", &deep, 0);
        }
        assert!(edit(&deep, None, &mut find).is_none());
        let mut locked = zip("a", b"x", 0);
        let entry = locked.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        locked[entry + 8] = 1;
        assert!(edit(&locked, None, &mut find).is_none());
        assert!(edit(b"PK\x03\x04 cut off", None, &mut find).is_none());
        assert_eq!(xml_text("<si><t>a</t></si><si><t>b</t></si>").split_whitespace().collect::<Vec<_>>(), ["a", "b"]);
    }

    #[test]
    fn packed_data_that_cannot_be_unpacked_is_refused() {
        let mut gzip = vec![];
        let text = &b"mai@harborline.example 10.1.2.3"[..];
        flate2::read::GzEncoder::new(text, flate2::Compression::fast()).read_to_end(&mut gzip).unwrap();
        assert!(edit(&gzip, None, &mut |_, t| (t.into(), vec![])).is_some());
        assert!(edit(&gzip[..gzip.len() - 9], None, &mut |_, t| (t.into(), vec![])).is_none());
        // A file can unpack to itself without end.
        let mut twice = vec![];
        flate2::read::GzEncoder::new(&gzip[..], flate2::Compression::fast()).read_to_end(&mut twice).unwrap();
        assert!(edit(&twice, None, &mut |_, t| (t.into(), vec![])).is_none());
    }
}
