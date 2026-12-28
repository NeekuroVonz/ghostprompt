//! Reads the words in a PDF, so that `body` can look for private values in them.
//! It never writes a PDF: a replacement would move every offset in the file.

use std::{collections::HashMap, io::Read};

const MAX_UNPACKED: u64 = 64 * 1024 * 1024;

pub fn is_pdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
}

/// What one step of a page or an object says.
enum Token {
    Text(Vec<u8>),
    Number(f64),
    Word(Vec<u8>),
}

/// The texts of the pages, the properties and the files in a PDF. None if it is encrypted or too large.
pub fn parts(pdf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (mut outside, mut streams, mut at, mut room) = (vec![], vec![], 0, MAX_UNPACKED);
    while let Some(start) = find(pdf, b"stream", at) {
        outside.extend_from_slice(&pdf[at..start]);
        let data = &pdf[start + 6..];
        let data = data.strip_prefix(b"\r").unwrap_or(data);
        let data = data.strip_prefix(b"\n").unwrap_or(data);
        let end = find(data, b"endstream", 0).unwrap_or(data.len());
        let stream = unpack(&data[..end], room + 1);
        room = room.checked_sub(stream.len() as u64)?;
        streams.push(stream);
        at = (pdf.len() - data.len() + end + 9).min(pdf.len());
    }
    outside.extend_from_slice(&pdf[at..]);
    if find(&outside, b"/Encrypt", 0).is_some() || streams.iter().any(|s| find(s, b"/Encrypt ", 0).is_some()) {
        return None;
    }
    let (maps, streams): (Vec<_>, Vec<_>) =
        streams.into_iter().partition(|s| find(s, b"begincodespacerange", 0).is_some());
    let maps: Vec<_> = maps.iter().map(|map| characters(map)).collect();
    let mut parts = vec![strings(&outside)];
    for stream in streams {
        let has = |what: &[u8]| find(&stream, what, 0).is_some();
        if has(b"BT") && (has(b"Tj") || has(b"TJ") || has(b"'") || has(b"\"")) {
            parts.extend(page(&stream, &maps));
        } else if stream.starts_with(b"PK\x03\x04") || is_pdf(&stream) {
            parts.push(stream);
        } else if std::str::from_utf8(&stream).is_ok() {
            // Properties as XML, attached text files, and objects that newer files pack together.
            parts.push(strings(&stream));
            parts.push(stream);
        }
    }
    Some(parts)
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

/// Undoes the usual filters, by what the data looks like. Pictures come back as they are.
fn unpack(data: &[u8], limit: u64) -> Vec<u8> {
    let text = data.trim_ascii();
    let plain = text.strip_suffix(b"~>").and_then(base85);
    let data = plain.as_deref().unwrap_or(data);
    let mut out = vec![];
    // A damaged end still leaves the text before it.
    let _ = flate2::read::ZlibDecoder::new(data).take(limit).read_to_end(&mut out);
    if out.is_empty() { data.to_vec() } else { out }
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
    let (mut out, mut at) = (vec![], 0);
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

/// The strings outside the pages, one per line: author, title, links, form fields.
fn strings(bytes: &[u8]) -> Vec<u8> {
    let texts = tokens(bytes).into_iter().filter_map(|t| match t {
        Token::Text(text) => Some(match text.strip_prefix(b"\xfe\xff") {
            Some(wide) => utf16(wide),
            None => String::from_utf8_lossy(&text).into_owned(),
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

fn code(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |all, b| all << 8 | u32::from(*b))
}

fn characters(map: &[u8]) -> Characters {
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
    out
}

/// The words of a page, read with every font of the file, because the page only names its fonts.
/// Where the pen jumps on a line, a word may end or go on, so both are given.
fn page(stream: &[u8], maps: &[Characters]) -> Vec<Vec<u8>> {
    #[derive(PartialEq)]
    enum Step {
        Text(Vec<u8>),
        Space,
        Jump,
        Line,
    }
    let (mut steps, mut numbers, mut line, mut in_list) = (vec![], vec![], f64::NAN, false);
    for token in tokens(stream) {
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
    let plain = |text: &[u8]| Some(String::from_utf8_lossy(text).into_owned());
    let mapped = |font: &Characters, text: &[u8]| {
        text.chunks(font.width).map(|c| font.map.get(&code(c)).map(String::as_str)).collect::<Option<String>>()
    };
    let read = |decode: &dyn Fn(&[u8]) -> Option<String>| {
        ["", "\n"].map(|jump| {
            let words = steps.iter().map(|step| match step {
                Step::Text(text) => decode(text).unwrap_or_else(|| "\n".into()),
                Step::Space => " ".into(),
                Step::Jump => jump.into(),
                Step::Line => "\n".into(),
            });
            words.collect::<String>().into_bytes()
        })
    };
    let mut out: Vec<_> = read(&plain).into();
    out.extend(maps.iter().flat_map(|font| read(&|text| mapped(font, text))));
    out.retain(|text| !text.trim_ascii().is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(pdf: &[u8]) -> String {
        let parts = parts(pdf).unwrap();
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
        assert_eq!(crate::body::edit(&clean, None, &mut find).unwrap(), clean);
        clean.extend(b"2 0 obj <<>> stream\nBT 1 0 0 1 5 9 Tm [(10.1) 1 (.2.3)] TJ ET\nendstream");
        assert!(crate::body::edit(&clean, None, &mut find).is_none());
        let form = [b"--b\r\nA: b\r\n\r\n", &clean[..], b"\r\n--b--"].concat();
        assert!(crate::body::edit(&form, Some("b"), &mut find).is_none());
    }

    #[test]
    fn packed_twice_locked_and_damaged_files() {
        assert_eq!(base85(b"87cURD]i,\"Ebo80").unwrap(), b"Hello World!");
        assert_eq!(base85(b"<~z87c").unwrap(), b"\0\0\0\0He");
        assert!(parts(b"%PDF-1.7 trailer <</Encrypt 5 0 R>>").is_none());
        for cut in 0..200 {
            let whole = pdf(&[b"BT (abc) Tj ET"]);
            parts(&whole[..cut.min(whole.len())]);
        }
        for bad in ["(", "(\\", "<", "<<", "(\\7", "1 beginbfrange <00> endbfrange", "%"] {
            tokens(bad.as_bytes());
            characters(bad.as_bytes());
        }
    }
}
