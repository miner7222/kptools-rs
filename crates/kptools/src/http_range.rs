//! Seekable HTTP/1.1 reader for remote OTA archives.
#[cfg(test)]
mod tests;
mod tls;
mod url;
mod wire;

use crate::{Error, Result};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, StreamOwned};
use std::{
    io::{self, BufReader},
    path::PathBuf,
    sync::Arc,
};
use url::Url;
use wire::{Connection, Response, Transport};

const MAX_REDIRECTS: usize = 8;
const RETRIES: usize = 5;
type Env = fn(&str) -> Option<String>;

#[derive(Clone, Default)]
pub struct HttpRangeOpts {
    pub proxy_url: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub headers: Vec<String>,
    pub timeout_sec: u32,
    pub insecure: bool,
}

pub struct HttpRangeClient {
    url: Url,
    opts: HttpRangeOpts,
    env: Env,
    proxy: Option<Url>,
    tls: Option<Arc<ClientConfig>>,
    conn: Option<Connection>,
    size: u64,
    transferred: u64,
    progress: Option<Box<dyn FnMut(usize) + Send>>,
}

impl HttpRangeClient {
    pub fn open(url: &str, opts: &HttpRangeOpts) -> Result<Self> {
        Self::open_with(url, opts, |key| std::env::var(key).ok())
    }

    fn open_with(raw: &str, opts: &HttpRangeOpts, env: Env) -> Result<Self> {
        let url =
            Url::parse(raw).ok_or_else(|| Error::invalid_arg(format!("invalid URL: {raw}")))?;
        // Like upstream, headers past the 32nd are ignored.
        let mut opts = opts.clone();
        opts.headers.truncate(32);
        if opts.headers.iter().any(|h| h.len() >= 8192) {
            return Err(Error::invalid_arg("oversized HTTP header"));
        }
        let mut client = Self {
            proxy: url.proxy(&opts, env),
            url,
            opts,
            env,
            tls: None,
            conn: None,
            size: 0,
            transferred: 0,
            progress: None,
        };
        client.size = client.probe()?;
        Ok(client)
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn transferred(&self) -> u64 {
        self.transferred
    }
    pub fn set_progress_cb(&mut self, cb: Box<dyn FnMut(usize) + Send>) {
        self.progress = Some(cb);
    }

    fn connect(&mut self) -> Result<Connection> {
        if let Some(conn) = self.conn.take() {
            return Ok(conn);
        }
        if self.url.https && self.tls.is_none() {
            self.tls = Some(tls::config(&self.opts, self.env)?);
        }
        let mut socket = self
            .proxy
            .as_ref()
            .unwrap_or(&self.url)
            .connect(self.opts.timeout_sec)?;
        let stream: Box<dyn Transport> = if self.url.https {
            if self.proxy.is_some() {
                socket = wire::tunnel(socket, &self.url)?;
            }
            let name = ServerName::try_from(self.url.host.clone())
                .map_err(|_| Error::invalid_arg("invalid TLS server name"))?;
            let config = self
                .tls
                .clone()
                .ok_or_else(|| io::Error::other("missing TLS configuration"))?;
            let client = ClientConnection::new(config, name).map_err(io::Error::other)?;
            Box::new(StreamOwned::new(client, socket))
        } else {
            Box::new(socket)
        };
        Ok(BufReader::with_capacity(16384, stream))
    }

    fn request(&self, conn: &mut Connection, range: Option<&str>) -> io::Result<Response> {
        wire::request(
            conn,
            &self.url,
            self.proxy.is_some(),
            range,
            &self.opts.headers,
        )
    }

    fn redirect(&mut self, location: &[u8]) -> Result<()> {
        if self.url.redirect(location)? {
            self.conn = None;
            self.proxy = self.url.proxy(&self.opts, self.env);
        }
        Ok(())
    }

    fn probe(&mut self) -> Result<u64> {
        let mut get = false;
        for hop in 0..=MAX_REDIRECTS {
            let mut conn = self.connect()?;
            let resp = match self.request(&mut conn, get.then_some("bytes=0-0")) {
                Ok(r) => r,
                Err(_) if hop < MAX_REDIRECTS => continue,
                Err(e) => return Err(e.into()),
            };
            let reuse = if get && !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                resp.drain(&mut conn).is_ok()
            } else {
                !resp.close
            };
            if reuse {
                self.conn = Some(conn);
            }
            if resp.redirected() {
                self.redirect(&resp.location)?;
                continue;
            }
            if !get {
                if matches!(resp.status, 403 | 405 | 501)
                    || (resp.status == 200 && (!resp.ranges || resp.length.is_none()))
                {
                    get = true;
                    continue;
                }
                if resp.status == 200 {
                    return resp.length.filter(|n| *n > 0).ok_or_else(|| {
                        Error::invalid_arg(
                            "remote does not support byte ranges or lacks Content-Length",
                        )
                    });
                }
            } else if resp.status == 206 {
                if let Some(n) = resp.total.filter(|n| *n > 0) {
                    return Ok(n);
                }
            }
            return Err(Error::invalid_arg(format!(
                "unexpected HTTP response {} during probe",
                resp.status
            )));
        }
        Err(Error::invalid_arg("too many HTTP redirects"))
    }

    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let size = buf.len();
        if size == 0 {
            return Ok(());
        }
        if offset >= self.size || size as u64 > self.size - offset {
            return Err(Error::invalid_arg(format!(
                "range read out of bounds: off={offset} len={size} total={}",
                self.size
            )));
        }
        let end = offset + size as u64 - 1;
        let (mut received, mut retries, mut redirects) = (0, 0, 0);
        while received < size {
            let range = format!("bytes={}-{end}", offset + received as u64);
            let response = self.connect().and_then(|mut conn| {
                let resp = self.request(&mut conn, Some(&range))?;
                Ok((conn, resp))
            });
            let (mut conn, resp) = match response {
                Ok(pair) => pair,
                Err(e) => {
                    if retries >= RETRIES {
                        return Err(e);
                    }
                    retries += 1;
                    continue;
                }
            };
            if resp.redirected() {
                if resp.drain(&mut conn).is_ok() && !resp.close {
                    self.conn = Some(conn);
                }
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Err(Error::invalid_arg("too many HTTP redirects"));
                }
                self.redirect(&resp.location)?;
                continue;
            }
            if resp.status != 206 {
                return Err(Error::invalid_arg(format!(
                    "expected HTTP 206 Partial Content, got {} for {range}",
                    resp.status
                )));
            }
            let before = received;
            let result = resp.body(&mut conn, buf, &mut received, |n| {
                if let Some(cb) = &mut self.progress {
                    cb(n);
                }
            });
            self.transferred = self.transferred.wrapping_add((received - before) as u64);
            match result {
                Ok(true) => self.conn = Some(conn),
                Ok(false) => {}
                Err(_) if retries < RETRIES => retries += 1,
                Err(_) => {
                    return Err(io::Error::other(format!(
                        "range read failed after {RETRIES} retries (got {received}/{size})"
                    ))
                    .into())
                }
            }
        }
        Ok(())
    }
}
