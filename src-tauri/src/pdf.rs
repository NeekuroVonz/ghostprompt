//! Reads the words in a PDF, so that `body` can look for private values in them.
//! It never writes a PDF: a replacement would move every offset in the file.

use crate::body;
use std::{collections::HashMap, io::Read};

/// How many pieces of text may be read, once with each font.
const MAX_STEPS: u64 = 1 << 30;

pub fn is_pdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
}

/// What one step of a page or an object says.
enum Token {
    Text(Vec<u8>),
    Number(f64),
    Word(Vec<u8>),
}

/// The texts of the pages, the properties and the files in a PDF. None if a part cannot be read, so
/// nothing is skipped in silence. `room` is how much may be unpacked.
pub fn parts(pdf: &[u8], room: &mut u64) -> Option<Vec<Vec<u8>>> {
    let (mut outside, mut streams, mut at) = (vec![], vec![], 0);
    while let Some((dict, data)) = next_stream(pdf, at) {
        outside.extend_from_slice(&pdf[at..data]);
        let end = end_of_stream(dict, pdf, data);
        let has = |name: &[u8]| find(dict, name, 0).is_some();
        // Shapes of letters and tables of numbers. Fonts also name the company that made them.
        let no_text = has(b"/Length1") || has(b"/Subtype /Type1C") || has(b"/Subtype/Type1C");
        let no_text = no_text || has(b"/CIDFontType0C") || has(b"/OpenType") || has(b"/XRef");
        let picture = has(b"/Subtype /Image") || has(b"/Subtype/Image");
        let packed = [&b"/LZWDecode"[..], b"/RunLengthDecode", b"/ASCIIHexDecode", b"/Crypt", b"/Predictor"];
        let kind = match () {
            _ if no_text => None,
            _ if picture => {
                // A photo can have a description. Plain pixels are only numbers.
                let photo = &pdf[data..end];
                photo.starts_with(b"\xff\xd8").then(|| (Holds::File, photo.to_vec()))
            }
            _ if packed.iter().any(|name| has(name)) => return None,
            _ => {
                let stream = unpack(&pdf[data..end], has(b"/FlateDecode"), *room + 1)?;
                let kind = if has(b"/EmbeddedFile") { Holds::File } else { Holds::Page };
                Some((if has(b"/ObjStm") { Holds::Objects } else { kind }, stream))
            }
        };
        if let Some((kind, stream)) = kind {
            *room = room.checked_sub(stream.len() as u64)?;
            streams.push((kind, stream));
        }
        at = end + find(&pdf[end..], b"endstream", 0).map_or(0, |i| i + 9);
    }
    outside.extend_from_slice(&pdf[at..]);
    let locked = |s: &[u8]| find(s, b"/Encrypt", 0).is_some();
    if locked(&outside)
        || find(&outside, b"endstream", 0).is_some()
        || streams.iter().any(|(kind, s)| *kind == Holds::Objects && locked(s))
    {
        return None;
    }
    let is_map = |(kind, s): &(Holds, Vec<u8>)| *kind == Holds::Page && find(s, b"begincodespacerange", 0).is_some();
    let (maps, streams): (Vec<_>, Vec<_>) = streams.into_iter().partition(is_map);
    let maps: Vec<_> = maps.iter().map(|(_, map)| characters(map, room)).collect::<Option<_>>()?;
    // Also as they are, for a text that only starts like a PDF. Without the start, or it would be read
    // as a PDF again.
    let mut parts = vec![strings(&outside), outside.get(5..).unwrap_or_default().to_vec()];
    let mut steps = MAX_STEPS;
    for (kind, stream) in streams {
        let has = |what: &[u8]| find(&stream, what, 0).is_some();
        let tokens = if kind == Holds::Page && has(b"BT") { tokens(&stream) } else { vec![] };
        let is = |word: &[u8]| tokens.iter().any(|t| matches!(t, Token::Word(w) if w == word));
        // A picture or a table of numbers has these letters as well, but not as words.
        if is(b"BT") && is(b"ET") {
            parts.extend(page(tokens, &maps, room, &mut steps)?);
        } else {
            // Properties as XML, attached files, and objects that newer files pack together.
            if kind == Holds::Objects || std::str::from_utf8(&stream).is_ok() {
                parts.push(strings(&stream));
            }
            parts.push(stream);
        }
    }
    Some(parts)
}

#[derive(PartialEq)]
enum Holds {
    Page,
    Objects,
    File,
}

/// The dictionary of the next stream and where its data starts. `stream` in a sentence is none.
fn next_stream(pdf: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let mut at = from;
    loop {
        let start = find(pdf, b"stream", at)?;
        at = start + 6;
        let before = &pdf[from..start];
        let rest = &pdf[at..];
        let blanks = rest.iter().take_while(|b| **b == b' ').count();
        let line = match rest[blanks..] {
            [b'\r', b'\n', ..] => 2,
            [b'\r' | b'\n', ..] => 1,
            _ => continue,
        };
        if before.trim_ascii_end().ends_with(b">>") {
            let object = before.windows(3).rposition(|w| w == b"obj").unwrap_or(0);
            return Some((&before[object..], at + blanks + line));
        }
    }
}

/// Where the data ends: after its length if that is true, because an attached PDF has streams too.
fn end_of_stream(dict: &[u8], pdf: &[u8], data: usize) -> usize {
    let length = find(dict, b"/Length ", 0).and_then(|at| {
        let digits = dict[at + 8..].split(|b| !b.is_ascii_digit()).next()?;
        let end = data.checked_add(std::str::from_utf8(digits).ok()?.parse().ok()?)?;
        pdf.get(end..)?.trim_ascii_start().starts_with(b"endstream").then_some(end)
    });
    length.unwrap_or_else(|| {
        let end = find(pdf, b"endstream", data).unwrap_or(pdf.len());
        // The line break in front of the word is not a part of the data.
        let line = [&b"\r\n"[..], b"\n", b"\r"].into_iter().find(|line| pdf[data..end].ends_with(line));
        end - line.map_or(0, <[u8]>::len)
    })
}

fn find(bytes: &[u8], what: &[u8], from: usize) -> Option<usize> {
    let first = *what.first()?;
    let mut at = from;
    loop {
        at += bytes.get(at..)?.iter().position(|b| *b == first)?;
        if bytes[at..].starts_with(what) {
            return Some(at);
        }
        at += 1;
    }
}

/// Undoes the usual filters, by what the data looks like. None if `packed` data does not unpack.
fn unpack(data: &[u8], packed: bool, limit: u64) -> Option<Vec<u8>> {
    let text = data.trim_ascii();
    let plain = text.strip_suffix(b"~>").and_then(base85);
    let data = plain.as_deref().unwrap_or(data);
    // Readers of PDF accept a wrong checksum at the end, so only the data itself counts.
    if let [a @ (0x08 | 0x18 | 0x28 | 0x38 | 0x48 | 0x58 | 0x68 | 0x78), b, rest @ ..] = data
        && u16::from_be_bytes([*a, *b]).is_multiple_of(31)
    {
        let mut out = vec![];
        if flate2::read::DeflateDecoder::new(rest).take(limit).read_to_end(&mut out).is_ok() {
            return Some(out);
        }
    }
    (!packed || data.is_empty()).then(|| data.to_vec())
}

fn base85(text: &[u8]) -> Option<Vec<u8>> {
    let text = text.strip_prefix(b"<~").unwrap_or(text);
    let (mut out, mut group) = (vec![], vec![]);
    let mut flush = |group: &mut Vec<u8>| {
        let missing = 5 - group.len();
        group.resize(5, 84);
        let word = group.iter().fold(0u32, |all, d| all.wrapping_mul(85).wrapping_add(u32::from(*d)));
        out.extend_from_slice(&word.to_be_bytes()[..4 - missing.min(4)]);
        group.clear();
    };
    for c in text.iter().filter(|c| !c.is_ascii_whitespace()) {
        match c {
            b'z' if group.is_empty() => {
                group.resize(5, 0);
                flush(&mut group);
            }
            b'!'..=b'u' => {
                group.push(c - b'!');
                if group.len() == 5 {
                    flush(&mut group);
                }
            }
            _ => return None,
        }
    }
    if group.len() > 1 {
        flush(&mut group);
    }
    Some(out)
}

fn tokens(bytes: &[u8]) -> Vec<Token> {
    let (mut out, mut at, mut in_picture) = (vec![], 0, false);
    while let Some(&c) = bytes.get(at) {
        at += 1;
        match c {
            b'(' => {
                let (mut text, mut depth) = (vec![], 1);
                while let Some(&c) = bytes.get(at) {
                    at += 1;
                    match c {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        b'\\' => {
                            let Some(&c) = bytes.get(at) else { break };
                            at += 1;
                            match c {
                                b'n' => text.push(b'\n'),
                                b'r' => text.push(b'\r'),
                                b't' => text.push(b'\t'),
                                b'\r' if bytes.get(at) == Some(&b'\n') => at += 1,
                                b'\r' | b'\n' | b'b' | b'f' => {}
                                b'0'..=b'7' => {
                                    let mut code = u32::from(c - b'0');
                                    for _ in 0..2 {
                                        let Some(d @ b'0'..=b'7') = bytes.get(at) else { break };
                                        code = code * 8 + u32::from(d - b'0');
                                        at += 1;
                                    }
                                    text.push(code as u8);
                                }
                                c => text.push(c),
                            }
                            continue;
                        }
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                    text.push(c);
                }
                out.push(Token::Text(text));
            }
            b'<' if bytes.get(at) != Some(&b'<') => {
                let end = bytes[at..].iter().position(|b| *b == b'>').map_or(bytes.len(), |i| at + i);
                let mut digits: Vec<_> = bytes[at..end].iter().filter_map(|b| (*b as char).to_digit(16)).collect();
                if digits.len() % 2 == 1 {
                    digits.push(0);
                }
                out.push(Token::Text(digits.as_chunks().0.iter().map(|[a, b]| (a * 16 + b) as u8).collect()));
                at = (end + 1).min(bytes.len());
            }
            b'<' => at += 1,
            b'%' => at += bytes[at..].iter().position(|b| b"\r\n".contains(b)).unwrap_or(bytes.len() - at),
            c if c.is_ascii_whitespace() || b"\0>[]{})/".contains(&c) => {}
            _ => {
                let rest = &bytes[at..];
                let end = rest.iter().position(|b| b.is_ascii_whitespace() || b"\0()<>[]{}/%".contains(b));
                let word = &bytes[at - 1..at + end.unwrap_or(rest.len())];
                at += word.len() - 1;
                // The data of a picture inside a page can have any bytes, also a parenthesis.
                in_picture |= word == b"BI";
                if in_picture && word == b"ID" {
                    in_picture = false;
                    let blank = |b: Option<&u8>| b.is_none_or(u8::is_ascii_whitespace);
                    let mut ends = bytes[at..].windows(3).enumerate();
                    let end = ends.find(|(i, w)| blank(w.first()) && w[1..] == *b"EI" && blank(bytes.get(at + i + 3)));
                    at += end.map_or(0, |(i, _)| i + 3);
                }
                out.push(match std::str::from_utf8(word).ok().and_then(|w| w.parse().ok()) {
                    Some(number) => Token::Number(number),
                    None => Token::Word(word.to_vec()),
                });
            }
        }
    }
    out
}

fn utf16(bytes: &[u8]) -> String {
    let units = bytes.as_chunks().0.iter().map(|b| u16::from_be_bytes(*b));
    char::decode_utf16(units).filter_map(Result::ok).collect()
}

fn is_control(byte: u8) -> bool {
    byte < 0x20 && !b"\t\n\r".contains(&byte)
}

fn is_binary(text: &[u8]) -> bool {
    text.len() > 64 && text.iter().filter(|b| is_control(**b)).count() * 20 > text.len()
}

/// The strings outside the pages, one per line: author, title, links, form fields.
fn strings(bytes: &[u8]) -> Vec<u8> {
    let texts = tokens(bytes).into_iter().filter_map(|t| match t {
        Token::Text(text) => Some(match text.strip_prefix(b"\xfe\xff") {
            Some(wide) => utf16(wide),
            // The colors of a picture are written as a string too.
            None if body::is_curve(&text) || is_binary(&text) => body::visible(&text),
            None => {
                let text: Vec<u8> = text.iter().map(|b| if is_control(*b) { b'\n' } else { *b }).collect();
                String::from_utf8_lossy(&text).into_owned()
            }
        }),
        _ => None,
    });
    texts.collect::<Vec<_>>().join("\n").into_bytes()
}

/// Which characters the codes of a font stand for, and how many bytes a code has.
struct Characters {
    width: usize,
    map: HashMap<u32, String>,
}

/// About the memory that one character of a font takes.
const ENTRY: u64 = 32;

fn code(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |all, b| all << 8 | u32::from(*b))
}

/// None if the table is too large.
fn characters(map: &[u8], room: &mut u64) -> Option<Characters> {
    let (mut out, mut args) = (Characters { width: 1, map: HashMap::new() }, vec![]);
    // The list form `<01> <03> [<0041> <0042> <0043>]` needs the brackets.
    let marked: Vec<u8> =
        map.iter().flat_map(|b| if b"[]".contains(b) { vec![b' ', b'|', b' '] } else { vec![*b] }).collect();
    for token in tokens(&marked) {
        match token {
            Token::Word(word) => {
                match &word[..] {
                    b"|" => {
                        args.push(None);
                        continue;
                    }
                    b"endcodespacerange" => {
                        out.width = args.iter().flatten().map(Vec::len).max().unwrap_or(1).max(1);
                    }
                    b"endbfchar" => {
                        for pair in args.as_chunks::<2>().0 {
                            if let [Some(from), Some(to)] = pair {
                                *room = room.checked_sub(ENTRY + to.len() as u64)?;
                                out.map.insert(code(from), utf16(to));
                            }
                        }
                    }
                    b"endbfrange" => {
                        let mut args = args.iter();
                        while let (Some(Some(from)), Some(Some(to)), Some(first)) =
                            (args.next(), args.next(), args.next())
                        {
                            for (n, at) in (code(from)..=code(to)).take(0x1_0000).enumerate() {
                                *room = room.checked_sub(ENTRY + first.as_ref().map_or(0, Vec::len) as u64)?;
                                match first {
                                    Some(first) => {
                                        let mut units: Vec<u16> =
                                            first.as_chunks().0.iter().map(|b| u16::from_be_bytes(*b)).collect();
                                        if let Some(last) = units.last_mut() {
                                            *last = last.wrapping_add(n as u16);
                                        }
                                        out.map.insert(at, String::from_utf16_lossy(&units));
                                    }
                                    None => {
                                        if let Some(Some(to)) = args.next() {
                                            out.map.insert(at, utf16(to));
                                        }
                                    }
                                }
                            }
                            if first.is_none() {
                                args.next();
                            }
                        }
                    }
                    _ => {}
                }
                args.clear();
            }
            Token::Text(text) => args.push(Some(text)),
            Token::Number(_) => {}
        }
    }
    Some(out)
}

/// The words of a page, read with every font of the file, because the page only names its fonts.
/// Where the pen jumps on a line, a word may end or go on, so both are given.
/// None if that takes too much memory or time.
fn page(tokens: Vec<Token>, maps: &[Characters], room: &mut u64, left: &mut u64) -> Option<Vec<Vec<u8>>> {
    #[derive(PartialEq)]
    enum Step {
        Text(Vec<u8>),
        Space,
        Jump,
        Line,
    }
    let (mut steps, mut numbers, mut line, mut in_list) = (vec![], vec![], f64::NAN, false);
    for token in tokens {
        match token {
            Token::Number(n) => {
                numbers.push(n);
                // Inside a list of texts a number moves the next one, in thousandths of the size.
                if in_list && n < -180.0 {
                    steps.push(Step::Space);
                }
            }
            Token::Text(text) => {
                steps.push(Step::Text(text));
                numbers.clear();
                in_list = true;
            }
            Token::Word(word) => {
                match (&word[..], &numbers[..]) {
                    (b"Tm", [.., y]) => {
                        steps.push(if *y == line { Step::Jump } else { Step::Line });
                        line = *y;
                    }
                    (b"Td" | b"TD", [.., _, y]) => {
                        steps.push(if *y == 0.0 { Step::Jump } else { Step::Line });
                    }
                    (b"T*", _) => steps.push(Step::Line),
                    (b"'" | b"\"", _) => {
                        // The line starts before the text that was just read.
                        let at = steps.len().saturating_sub(1);
                        steps.insert(at, Step::Line);
                    }
                    _ => {}
                }
                numbers.clear();
                in_list = false;
            }
        }
    }
    let mut out = vec![];
    for font in std::iter::once(None).chain(maps.iter().map(Some)) {
        for jump in ["", "\n"] {
            let mut all = String::new();
            for step in &steps {
                *left = left.checked_sub(1)?;
                match step {
                    Step::Text(text) => decode(font, text, &mut all, *room)?,
                    Step::Space => all.push(' '),
                    Step::Jump => all.push_str(jump),
                    Step::Line => all.push('\n'),
                }
            }
            if !all.trim_ascii().is_empty() {
                *room = room.checked_sub(all.len() as u64)?;
                out.push(all.into_bytes());
            }
        }
    }
    Some(out)
}

/// Adds the characters of `text` in a font, or as they are. A line break if the font has not all of
/// them. None if `out` grows over `room`.
fn decode(font: Option<&Characters>, text: &[u8], out: &mut String, room: u64) -> Option<()> {
    let Some(font) = font else {
        out.push_str(&String::from_utf8_lossy(text));
        return Some(());
    };
    let start = out.len();
    for c in text.chunks(font.width) {
        let Some(letters) = font.map.get(&code(c)) else {
            out.truncate(start);
            out.push('\n');
            return Some(());
        };
        out.push_str(letters);
        if out.len() as u64 > room {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: u64 = 64 * 1024 * 1024;

    fn text(pdf: &[u8]) -> String {
        let parts = parts(pdf, &mut { ROOM }).unwrap();
        parts.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>().join("\n")
    }

    fn pdf(streams: &[&[u8]]) -> Vec<u8> {
        let mut out =
            b"%PDF-1.7\n1 0 obj <</Author (mai\\056tran\\100harborline.example) /Title <FEFF004F006B>>> endobj\n"
                .to_vec();
        for stream in streams {
            let mut packed = vec![];
            flate2::read::ZlibEncoder::new(*stream, flate2::Compression::fast()).read_to_end(&mut packed).unwrap();
            out.extend(
                [b"2 0 obj <</Filter /FlateDecode>>\nstream\r\n", &packed[..], b"\nendstream endobj\n"].concat(),
            );
        }
        out
    }

    #[test]
    fn words_are_found_however_they_are_written() {
        let own = b"begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfchar <0003> <0040> endbfchar \
            2 beginbfrange <0010> <0029> <0061> <0030> <0031> [<002E> <00660066>] endbfrange";
        for (page, want) in [
            (&b"BT 0 0 Td (10.1.\\\n2.3) Tj ET"[..], "10.1.2.3"),
            (b"BT 1 0 0 1 5 9 Tm [(ma) -0.2 (i.tr) 12 (an@x) -250 (y)] TJ ET", "mai.tran@x y"),
            // Word and macOS cut a word into pieces and place each one.
            (b"BT 1 0 0 1 5 9 Tm (ship_or) Tj ET BT 1 0 0 1 40 9 Tm (ders) Tj ET", "ship_orders"),
            (b"q BI /W 1 ID \xff(\x80\nEI Q BT 0 0 Td (10.1) Tj (.2.3) Tj ET", "10.1.2.3"),
            (b"BT 1 0 0 1 5 9 Tm (one) Tj 1 0 0 1 5 7 Tm (two) Tj (three) ' ET", "one\ntwo\nthree"),
            (b"BT 1 0 0 1 5 9 Tm <001C00100018000300170030> Tj <0031> Tj ET", "mai@h.ff"),
        ] {
            assert!(text(&pdf(&[own, page])).contains(want), "{want:?} in {:?}", text(&pdf(&[own, page])));
        }
        let all = text(&pdf(&[b"<x:creator>me@x.vn</x:creator>", b"\x89PNG\0\xff"]));
        assert!(all.contains("mai.tran@harborline.example\nOk") && all.contains("me@x.vn"), "{all:?}");
    }

    #[test]
    fn a_pdf_with_private_words_is_not_sent() {
        let rules = crate::vault::Detector::new(&[]);
        let mut find = |_: &[u32], t: &str| {
            let hits = crate::vault::Vault::exposed(&rules, t);
            (t.into(), hits.into_iter().map(|h| (h.original, String::new())).collect())
        };
        let mut clean = b"%PDF-1.4\n1 0 obj <<>> stream\nBT 1 0 0 1 5 9 Tm (Hello) Tj ET\nendstream\n".to_vec();
        assert_eq!(body::edit(&clean, None, &mut find).unwrap(), clean);
        clean.extend(b"2 0 obj <<>> stream\nBT 1 0 0 1 5 9 Tm [(10.1) 1 (.2.3)] TJ ET\nendstream");
        assert!(body::edit(&clean, None, &mut find).is_none());
        let form = [b"--b\r\nA: b\r\n\r\n", &clean[..], b"\r\n--b--"].concat();
        assert!(body::edit(&form, Some("b"), &mut find).is_none());
    }

    /// Whether a PDF with this stream may leave. The value to find is the same in all of them.
    fn passes(dict: &str, stream: &[u8]) -> bool {
        let mut find = |_: &[u32], t: &str| {
            let found = t.contains("mai.tran@harborline.example");
            (t.into(), vec![Default::default(); usize::from(found)])
        };
        let file = [b"%PDF-1.7\n2 0 obj <<", dict.as_bytes(), b">>\nstream\n", stream, b"\nendstream endobj\n"];
        body::edit(&file.concat(), None, &mut find).is_some()
    }

    #[test]
    fn no_stream_is_skipped_without_a_look() {
        let mail = "mai.tran@harborline.example";
        let wide: Vec<u8> = mail.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let packed = |bytes: &[u8]| {
            let mut out = vec![];
            flate2::read::GzEncoder::new(bytes, flate2::Compression::fast()).read_to_end(&mut out).unwrap();
            out
        };
        let title = [b"5 0 <</Title (\xfe\xff", &wide[..], b")>>"].concat();
        assert!(!passes("/Type /ObjStm", &title), "a title in a packed object");
        for file in [
            [b"\xfe\xff", &wide[..]].concat(),
            [b"caf\xe9 ", mail.as_bytes()].concat(),
            packed(mail.as_bytes()),
            format!("BT's list: {mail}").into(),
        ] {
            assert!(!passes("/Type /EmbeddedFile", &file), "{file:?}");
        }
        assert!(passes("/Type /EmbeddedFile", &packed(b"nothing here")));
        let mut flate = vec![];
        flate2::read::ZlibEncoder::new(&b"BT (Hello) Tj ET"[..], flate2::Compression::fast())
            .read_to_end(&mut flate)
            .unwrap();
        *flate.last_mut().unwrap() ^= 1;
        assert!(passes("/Filter /FlateDecode", &flate), "a wrong checksum");
        assert!(!passes("/Filter /FlateDecode", &flate[..9]), "cut off");
        // What cannot be unpacked is refused, unless it only holds shapes or colors.
        for (dict, sent) in [
            ("/Filter /LZWDecode", false),
            ("/Filter [/ASCIIHexDecode]", false),
            ("/Filter /FlateDecode", false),
            ("/Subtype /Image /Filter /LZWDecode", true),
            ("/Filter /FlateDecode /Length1 9", true),
        ] {
            assert_eq!(passes(dict, b"\x80\x0b\x60\x50\x22\x0c"), sent, "{dict}");
        }
        assert!(passes("/Length1 90", mail.as_bytes()), "the address of a font's maker");
    }

    #[test]
    fn data_of_a_picture_ends_at_the_first_sign() {
        let (mail, cut) = ("lan.vu@harborline.example", "[(lan.vu@har) 1 (borline.example)] TJ");
        for page in [
            format!("BT (a) Tj ET BI ID \u{1}( EI BT {cut} ET\nBI ID \u{1}\nEI"),
            format!("BT (a) Tj ET BI ID \u{1}(\rEI\rBT {cut} ET\nEIGHT"),
            format!("BT /ID 9 Tf {cut} ET\nEI"),
            format!("BT (ID) Tj /ID 9 Tf {cut} ET EI"),
        ] {
            assert!(text(&pdf(&[page.as_bytes()])).lines().filter(|l| l.contains(mail)).count() > 0, "{page}");
        }
        let after = format!("%PDF-1.7\ntrailer <</ID [<01> <02>] /Info <</Author ({mail})>> >> % EI");
        assert!(strings(after.as_bytes()).ends_with(mail.as_bytes()));
    }

    #[test]
    fn short_and_plain_values_are_not_skipped() {
        let texts = text(b"%PDF-1.7\n<</Author (\x02me@x.vn\x03)>>\n% from mai@harborline.example");
        assert!(texts.contains("me@x.vn") && texts.contains("mai@harborline.example"), "{texts:?}");
    }

    #[test]
    fn the_word_stream_in_a_text_hides_nothing() {
        let mail = "mai.tran@harborline.example";
        let title = format!("%PDF-1.7\n1 0 obj <</Title (Data stream\\nfor {mail})>> endobj\n");
        assert!(text(title.as_bytes()).contains(mail));
        let title = "%PDF-1.7\n1 0 obj <</Title (Data stream design)>> endobj\n";
        let rest = pdf(&[format!("BT 1 0 0 1 5 9 Tm ({mail}) Tj ET").as_bytes()]);
        assert!(text(&[title.as_bytes(), &rest[..]].concat()).matches(mail).count() > 1);
        let colors = [&b"\x01\x02\x90\xf0\x03\xa7 "[..], b"5@XBD.vJ "].concat().repeat(9);
        let rules = crate::vault::Detector::new(&[]);
        let colors = [b"%PDF-1.7\n[/Indexed /DeviceRGB 45 (", &colors[..], b")]"].concat();
        let mut find = |_: &[u32], t: &str| {
            let hits = crate::vault::Vault::exposed(&rules, t).into_iter().map(|h| (h.original, String::new()));
            (t.into(), hits.collect())
        };
        assert!(body::edit(&colors, None, &mut find).is_some());
        let curve = br#"(!"$%&'*+,-./012334567789:;<=>)"#;
        assert!(!String::from_utf8(strings(curve)).unwrap().contains("0123"));
        // An attached PDF that is not packed has streams of its own.
        let inner = pdf(&[format!("BT 1 0 0 1 5 9 Tm ({mail}) Tj ET").as_bytes()]);
        assert!(!passes(&format!("/Type /EmbeddedFile /Length {}", inner.len()), &inner));
        assert!(parts(b"%PDF-1.7 <<>> % odd\nstream\nx\nendstream", &mut { ROOM }).is_none());
    }

    #[test]
    fn a_small_file_cannot_grow_without_end() {
        let long = "0041".repeat(20_000);
        let map =
            format!("begincodespacerange <00> <FF> endcodespacerange 1 beginbfrange <00> <FF> <{long}> endbfrange");
        let page = format!("BT ({}) Tj ET", "a".repeat(100_000));
        let started = std::time::Instant::now();
        assert!(parts(&pdf(&[map.as_bytes(), page.as_bytes()]), &mut { ROOM }).is_none());
        let many = format!(
            "begincodespacerange <0000> <FFFF> endcodespacerange {}",
            "<0000> <FFFF> <0041> endbfrange ".repeat(9_000)
        );
        assert!(parts(&pdf(&[many.as_bytes()]), &mut { ROOM }).is_none());
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn packed_twice_locked_and_damaged_files() {
        assert_eq!(base85(b"87cURD]i,\"Ebo80").unwrap(), b"Hello World!");
        assert_eq!(base85(b"<~z87c").unwrap(), b"\0\0\0\0He");
        assert!(parts(b"%PDF-1.7 trailer <</Encrypt 5 0 R>>", &mut { ROOM }).is_none());
        for cut in 0..200 {
            let whole = pdf(&[b"BT (abc) Tj ET"]);
            parts(&whole[..cut.min(whole.len())], &mut { ROOM });
        }
        for bad in ["(", "(\\", "<", "<<", "(\\7", "1 beginbfrange <00> endbfrange", "%"] {
            tokens(bad.as_bytes());
            characters(bad.as_bytes(), &mut { ROOM });
        }
    }
}
