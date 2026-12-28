//! ChatGPT announces the size of a file, gets an address, sends the file there and refuses it if
//! the size differs. Ghost tokens change the size of a text, so more is announced than the file
//! has, and empty lines at its end fill the rest.

use crate::proxy::MAX_REQUEST;
use serde_json::Value;

pub const ANNOUNCED_AT: &str = "/backend-api/files";
/// Where the files go. If this host is not on the list, they leave unmasked and keep their size.
pub const SENT_TO: &str = "files.oaiusercontent.com";

/// The announcement with room for longer names, and the size in it. None if the file is no text.
pub fn announce(body: &str) -> Option<(String, usize)> {
    let mut json: Value = serde_json::from_str(body).ok()?;
    let size = usize::try_from(json.get("file_size")?.as_u64()?).ok().filter(|size| *size > 0)?;
    let kind = json.get("mime_type").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
    let binary = ["image/", "audio/", "video/", "font/"].iter().any(|start| kind.starts_with(start))
        || ["pdf", "zip", "officedocument", "opendocument", "msword", "ms-excel", "ms-powerpoint", "epub", "sqlite"]
            .iter()
            .any(|part| kind.contains(part));
    if binary && !kind.contains("svg") {
        return None;
    }
    // The proxy refuses larger requests, so there is nothing to fill.
    let room = size.checked_add(size / 2 + 256).filter(|room| *room <= MAX_REQUEST).unwrap_or(size);
    json["file_size"] = room.into();
    // In blocks, a value could be cut in two, and nobody would know the size of all of them.
    if let Some(blocks) = json.get_mut("supports_direct_azure_multipart") {
        *blocks = false.into();
    }
    Some((json.to_string(), room))
}

/// Host and path of the address in the reply.
pub fn address(reply: &str) -> Option<String> {
    let json: Value = serde_json::from_str(reply).ok()?;
    let url = json.get("upload_url")?.as_str()?.split_once("://")?.1;
    let (host, path) = url.split('?').next()?.split_once('/')?;
    Some(format!("{}/{path}", host.split(':').next()?.to_ascii_lowercase()))
}

pub fn fill(file: &mut Vec<u8>, size: usize) {
    let line = match file[..] {
        [0xff, 0xfe, ..] => [b'\n', 0],
        [0xfe, 0xff, ..] => [0, b'\n'],
        _ => *b"\n\n",
    };
    let missing = size.min(MAX_REQUEST).saturating_sub(file.len());
    file.extend(line.iter().cycle().take(missing));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_gets_room_and_a_picture_does_not() {
        let body = |kind: &str| {
            format!(
                r#"{{"file_size":100,"mime_type":"{kind}","supports_direct_azure_multipart":true,"use_case":"my_files"}}"#
            )
        };
        for kind in ["text/plain", "application/json", "", "image/svg+xml"] {
            let (new, size) = announce(&body(kind)).unwrap();
            let new: Value = serde_json::from_str(&new).unwrap();
            assert_eq!((size, &new["file_size"], &new["use_case"]), (406, &406.into(), &"my_files".into()));
            assert_eq!(new["supports_direct_azure_multipart"], false);
        }
        for kind in ["image/png", "application/pdf", "application/zip"] {
            assert!(announce(&body(kind)).is_none(), "{kind}");
        }
        for bad in ["", "[]", "{}", r#"{"file_size":"9"}"#, r#"{"file_size":0}"#] {
            assert!(announce(bad).is_none(), "{bad}");
        }
        let reply = r#"{"upload_url":"https://A.oaiusercontent.com:443/files/1/raw?sig=x"}"#;
        assert_eq!(address(reply).unwrap(), "a.oaiusercontent.com/files/1/raw");
        // Too large for more room, but it must still come in one piece.
        for size in [60_000_000, 9_000_000_000_000_000_000_u64] {
            let body = format!(r#"{{"file_size":{size},"supports_direct_azure_multipart":true}}"#);
            let new: Value = serde_json::from_str(&announce(&body).unwrap().0).unwrap();
            assert_eq!((&new["file_size"], &new["supports_direct_azure_multipart"]), (&size.into(), &false.into()));
        }
        let mut file = b"abc".to_vec();
        fill(&mut file, 5);
        assert_eq!(file, b"abc\n\n");
        fill(&mut file, 2);
        assert_eq!(file, b"abc\n\n");
        let mut wide = b"\xff\xfea\0".to_vec();
        fill(&mut wide, 6);
        assert_eq!(wide, b"\xff\xfea\0\n\0");
    }
}
