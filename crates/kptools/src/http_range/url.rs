use super::{Env, HttpRangeOpts};
use crate::{Error, Result};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub(super) struct Url {
    pub https: bool,
    pub host: String,
    port: String,
    pub path: Vec<u8>,
}

impl Url {
    pub fn parse(raw: &str) -> Option<Self> {
        let (scheme, rest) = raw.split_once("://")?;
        let https = scheme.eq_ignore_ascii_case("https");
        if !https && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        let (authority, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let authority = authority.split_once('@').map_or(authority, |(_, a)| a);
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let (host, tail) = ip.split_once(']')?;
            (
                host,
                if tail.is_empty() {
                    ""
                } else {
                    tail.strip_prefix(':')?
                },
            )
        } else {
            authority.split_once(':').unwrap_or((authority, ""))
        };
        if host.is_empty()
            || host.len() >= 256
            || port.len() >= 16
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let suffix = suffix.split_once('#').map_or(suffix, |(p, _)| p);
        let prefix = if suffix.starts_with('/') { "" } else { "/" };
        if suffix.len() + prefix.len() >= 4096 {
            return None;
        }
        let port = if port.is_empty() {
            Self::default_port(https)
        } else {
            port
        };
        Some(Self {
            https,
            host: host.into(),
            port: port.into(),
            path: format!("{prefix}{suffix}").into_bytes(),
        })
    }

    fn default_port(https: bool) -> &'static str {
        if https {
            "443"
        } else {
            "80"
        }
    }

    pub fn authority(&self, force_port: bool) -> String {
        let mut value = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if force_port || self.port != Self::default_port(self.https) {
            value.push(':');
            value.push_str(&self.port);
        }
        value
    }

    /// The Location bytes are used verbatim; only the authority must be UTF-8.
    pub fn redirect(&mut self, location: &[u8]) -> Result<bool> {
        let invalid = || {
            Error::invalid_arg(format!(
                "invalid URL: {}",
                String::from_utf8_lossy(location)
            ))
        };
        let absolute = location
            .windows(3)
            .position(|w| w == b"://")
            .is_some_and(|i| {
                location[..i].eq_ignore_ascii_case(b"https")
                    || location[..i].eq_ignore_ascii_case(b"http")
            });
        if absolute {
            let start = location.windows(3).position(|w| w == b"://").unwrap_or(0) + 3;
            let end = location[start..]
                .iter()
                .position(|b| matches!(b, b'/' | b'?' | b'#'))
                .map_or(location.len(), |i| start + i);
            let head = std::str::from_utf8(&location[..end]).map_err(|_| invalid())?;
            let mut next = Self::parse(head).ok_or_else(invalid)?;
            let suffix = &location[end..];
            let suffix = suffix.split(|b| *b == b'#').next().unwrap_or_default();
            let mut path = Vec::with_capacity(suffix.len() + 1);
            if !suffix.starts_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(suffix);
            if path.len() >= 4096 {
                return Err(invalid());
            }
            next.path = path;
            let changed = next.https != self.https
                || next.port != self.port
                || !next.host.eq_ignore_ascii_case(&self.host);
            *self = next;
            return Ok(changed);
        }
        self.path = Vec::with_capacity(location.len() + 1);
        if !location.starts_with(b"/") {
            self.path.push(b'/');
        }
        self.path.extend_from_slice(location);
        self.path.truncate(4095);
        Ok(false)
    }

    pub fn proxy(&self, opts: &HttpRangeOpts, env: Env) -> Option<Self> {
        let first = |names: &[&str]| {
            names
                .iter()
                .filter_map(|name| env(name))
                .find(|s| !s.is_empty())
        };
        if let Some(list) = first(&["NO_PROXY", "no_proxy"]) {
            let host = self.host.to_ascii_lowercase();
            for token in list
                .split(',')
                .map(str::trim_ascii)
                .filter(|s| !s.is_empty())
            {
                if token == "*"
                    || host
                        .strip_suffix(&token.to_ascii_lowercase())
                        .is_some_and(|prefix| {
                            token.starts_with('.') || prefix.is_empty() || prefix.ends_with('.')
                        })
                {
                    return None;
                }
            }
        }
        let names = if self.https {
            ["HTTPS_PROXY", "https_proxy"]
        } else {
            ["HTTP_PROXY", "http_proxy"]
        };
        let raw = opts
            .proxy_url
            .as_ref()
            .filter(|s| !s.is_empty())
            .cloned()
            .or_else(|| first(&names))
            .or_else(|| first(&["ALL_PROXY", "all_proxy"]))?;
        Self::parse(&raw)
            .or_else(|| Self::parse(&format!("http://{}", &raw[..raw.floor_char_boundary(292)])))
    }

    pub fn connect(&self, seconds: u32) -> Result<TcpStream> {
        let timeout = Duration::from_secs(if seconds == 0 { 10 } else { seconds.into() });
        let address = self.authority(true);
        let addresses = address
            .to_socket_addrs()
            .map_err(|e| std::io::Error::other(format!("DNS lookup failed for {address} ({e})")))?;
        let start = Instant::now();
        let count = addresses.len();
        for (i, addr) in addresses.enumerate() {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }
            let slice = remaining / (count - i) as u32;
            let limit = if slice < Duration::from_secs(2) {
                remaining
            } else {
                slice
            };
            if let Ok(stream) = TcpStream::connect_timeout(&addr, limit) {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
        }
        Err(std::io::Error::other(format!("failed to connect to {address}")).into())
    }
}
