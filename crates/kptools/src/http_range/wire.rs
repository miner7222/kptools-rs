use super::url::Url;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;

pub(super) trait Transport: Read + Write + Send {}
impl<T: Read + Write + Send> Transport for T {}
pub(super) type Connection = BufReader<Box<dyn Transport>>;

fn line(reader: &mut impl BufRead, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit).read_until(b'\n', &mut bytes)?;
    if bytes.pop() != Some(b'\n') {
        return Err(io::Error::other("incomplete or oversized HTTP line"));
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    Ok(bytes)
}

fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

fn status(s: &str) -> Option<i32> {
    let (major, rest) = s.strip_prefix("HTTP/")?.split_once('.')?;
    major.parse::<i32>().ok()?;
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return None;
    }
    let code = rest[n..].trim_ascii_start();
    code[..code.bytes().take_while(u8::is_ascii_digit).count()]
        .parse()
        .ok()
}

pub(super) fn tunnel(socket: TcpStream, url: &Url) -> io::Result<TcpStream> {
    let mut reader = BufReader::with_capacity(16384, socket);
    let host = url.authority(true);
    write!(
        reader.get_mut(),
        "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n\r\n"
    )?;
    let first = text(&line(&mut reader, 2048)?).into_owned();
    if status(&first) != Some(200) {
        return Err(io::Error::other(format!("proxy CONNECT failed: {first}")));
    }
    while !line(&mut reader, 2048)?.is_empty() {}
    Ok(reader.into_inner())
}

#[derive(Default)]
pub(super) struct Response {
    pub status: i32,
    pub ranges: bool,
    pub length: Option<u64>,
    pub total: Option<u64>,
    pub close: bool,
    pub location: Vec<u8>,
    chunked: bool,
}

fn range_total(value: &str) -> Option<u64> {
    let (start, rest) = value
        .strip_prefix("bytes")?
        .trim_ascii_start()
        .split_once('-')?;
    let (end, total) = rest.split_once('/')?;
    start.parse::<u64>().ok()?;
    end.trim_ascii_start().parse::<u64>().ok()?;
    let total = total.trim_ascii_start();
    total[..total.bytes().take_while(u8::is_ascii_digit).count()]
        .parse()
        .ok()
}

pub(super) fn headers(reader: &mut impl BufRead) -> io::Result<Response> {
    let first = line(reader, 4096)?;
    let mut size = first.len();
    let mut resp = Response {
        status: status(&text(&first)).ok_or_else(|| io::Error::other("invalid HTTP status"))?,
        ..Default::default()
    };
    loop {
        let row = line(reader, 4096)?;
        if row.is_empty() {
            return Ok(resp);
        }
        size += row.len();
        if size > 65536 {
            return Err(io::Error::other("HTTP headers too large"));
        }
        let Some(colon) = row.iter().position(|b| *b == b':') else {
            continue;
        };
        let raw = row[colon + 1..].trim_ascii();
        let value = text(raw);
        let value = value.as_ref();
        match text(&row[..colon])
            .trim_ascii()
            .to_ascii_lowercase()
            .as_str()
        {
            "content-length" => {
                if let Ok(n) = value.parse() {
                    resp.length = Some(n);
                }
            }
            "accept-ranges" => resp.ranges |= value.eq_ignore_ascii_case("bytes"),
            "content-range" => {
                if let Some(n) = range_total(value) {
                    resp.total = Some(n);
                }
            }
            "transfer-encoding" => {
                resp.chunked |= value.contains("chunked") || value.contains("CHUNKED")
            }
            "connection" => resp.close |= value.eq_ignore_ascii_case("close"),
            "location" => resp.location = raw.to_vec(),
            _ => {}
        }
    }
}

pub(super) fn request(
    conn: &mut Connection,
    url: &Url,
    proxy: bool,
    range: Option<&str>,
    headers_extra: &[String],
) -> io::Result<Response> {
    let host = url.authority(false);
    let mut target = Vec::new();
    if proxy && !url.https {
        write!(target, "http://{host}")?;
    }
    target.extend_from_slice(&url.path);
    let method = if range.is_some() { "GET" } else { "HEAD" };
    let mut req = Vec::with_capacity(8192);
    write!(req, "{method} ")?;
    req.extend_from_slice(&target);
    write!(req, " HTTP/1.1\r\nHost: {host}\r\nUser-Agent: kptools\r\nAccept: */*\r\nConnection: keep-alive\r\n")?;
    if let Some(range) = range {
        write!(req, "Range: {range}\r\n")?;
    }
    for h in headers_extra.iter().filter(|h| !h.is_empty()) {
        if req.len() + h.len() + 5 > 8192 {
            return Err(io::Error::other("HTTP request too large"));
        }
        req.extend_from_slice(h.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");
    conn.get_mut().write_all(&req)?;
    conn.get_mut().flush()?;
    headers(conn)
}

fn chunk_size(reader: &mut impl BufRead) -> io::Result<u64> {
    let row = line(reader, 128)?;
    let row = text(&row);
    let s = row.trim_ascii_start();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let n = s.bytes().take_while(u8::is_ascii_hexdigit).count();
    Ok(if n == 0 {
        0
    } else {
        u64::from_str_radix(&s[..n], 16).unwrap_or(u64::MAX)
    })
}

fn trailers(reader: &mut impl BufRead) -> io::Result<()> {
    while !line(reader, 128)?.is_empty() {}
    Ok(())
}

impl Response {
    pub fn redirected(&self) -> bool {
        (300..400).contains(&self.status) && !self.location.is_empty()
    }

    pub fn drain(&self, reader: &mut impl BufRead) -> io::Result<()> {
        loop {
            let len = if self.chunked {
                let size = chunk_size(reader)?;
                if size == 0 {
                    return trailers(reader);
                }
                size
            } else {
                self.length
                    .ok_or_else(|| io::Error::other("unknown body length"))?
            };
            if io::copy(&mut reader.take(len), &mut io::sink())? != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if !self.chunked {
                return Ok(());
            }
            if !line(reader, 128)?.is_empty() {
                return Err(io::Error::other("invalid chunk framing"));
            }
        }
    }

    // Return whether the socket remains reusable. Keep partial progress on any error.
    pub fn body(
        &self,
        reader: &mut impl BufRead,
        buf: &mut [u8],
        received: &mut usize,
        mut progress: impl FnMut(usize),
    ) -> io::Result<bool> {
        let remaining = buf.len() - *received;
        if !self.chunked && self.length.is_some_and(|n| n != remaining as u64) {
            return Err(io::Error::other("unexpected Content-Length"));
        }
        while *received < buf.len() {
            let mut count = buf.len() - *received;
            if self.chunked {
                let len = chunk_size(reader)?;
                if len == 0 {
                    trailers(reader)?;
                }
                if len == 0 || len > count as u64 {
                    return Err(io::Error::other("unexpected chunk length"));
                }
                count = len as usize;
            }
            while count > 0 {
                let available = reader.fill_buf()?;
                if available.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let n = count.min(available.len());
                buf[*received..*received + n].copy_from_slice(&available[..n]);
                reader.consume(n);
                *received += n;
                count -= n;
                progress(n);
            }
            if self.chunked && !line(reader, 128)?.is_empty() {
                return Err(io::Error::other("invalid chunk framing"));
            }
        }
        if self.chunked && (!matches!(chunk_size(reader), Ok(0)) || trailers(reader).is_err()) {
            return Ok(false);
        }
        Ok(!self.close)
    }
}
