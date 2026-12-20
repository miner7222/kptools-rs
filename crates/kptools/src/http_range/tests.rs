use super::*;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nAccept-Ranges: bytes\r\n\r\n";
fn server(run: impl FnOnce(TcpListener) + Send + 'static) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        listener.local_addr().unwrap().to_string(),
        thread::spawn(move || run(listener)),
    )
}
fn accept(listener: &TcpListener) -> TcpStream {
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
}
fn exchange(stream: &mut (impl Read + Write), expected: &str, response: &str) -> String {
    let mut request = String::new();
    let mut reader = BufReader::new(stream);
    loop {
        let n = reader.read_line(&mut request).unwrap();
        assert!(n > 0);
        if n == 2 {
            break;
        }
    }
    assert!(request.contains(expected), "{request:?}");
    reader.get_mut().write_all(response.as_bytes()).unwrap();
    reader.get_mut().flush().unwrap();
    request
}
fn open(addr: &str) -> Result<HttpRangeClient> {
    HttpRangeClient::open_with(
        &format!("http://{addr}/file"),
        &HttpRangeOpts::default(),
        |_| None,
    )
}

#[test]
fn head_keep_alive_and_bounds() {
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        exchange(&mut s, "HEAD /file HTTP/1.1", HEAD);
        exchange(
            &mut s,
            "Range: bytes=10-11",
            "HTTP/1.1 206 OK\r\nContent-Range: bytes 2-3/5\r\n\r\nxy",
        );
    });
    let mut c = open(&addr).unwrap();
    assert_eq!(c.size(), 12);
    c.read_at(u64::MAX, &mut []).unwrap();
    assert!(c.read_at(11, &mut [0; 2]).is_err());
    let mut buf = [0; 2];
    c.read_at(10, &mut buf).unwrap();
    assert_eq!(&buf, b"xy");
    worker.join().unwrap();
}

#[test]
fn fallback_probe_drains_without_counting() {
    for response in [
        "405",
        "403",
        "501",
        "200 OK\r\nContent-Length: 2",
        "200 OK\r\nAccept-Ranges: bytes",
    ] {
        let (addr, worker) = server(move |listener| {
            let mut s = accept(&listener);
            exchange(
                &mut s,
                "HEAD /file",
                &format!("HTTP/1.1 {response}\r\n\r\n"),
            );
            exchange(&mut s,"Range: bytes=0-0","HTTP/1.1 206 OK\r\nContent-Range: bytes 0-0/123\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n");
            exchange(&mut s, "Range: bytes=1-1", "HTTP/1.1 206 OK\r\n\r\nb");
        });
        let mut c = open(&addr).unwrap();
        assert_eq!((c.size(), c.transferred()), (123, 0));
        c.read_at(1, &mut [0]).unwrap();
        worker.join().unwrap();
    }
}

#[test]
fn probe_requires_positive_total() {
    for status in [
        "200 OK\r\nContent-Range: bytes 0-0/2",
        "206 OK",
        "206 OK\r\nContent-Range: bytes 0-0/0",
    ] {
        let (addr, worker) = server(move |listener| {
            let mut s = accept(&listener);
            exchange(&mut s, "HEAD", "HTTP/1.1 405 No\r\n\r\n");
            exchange(
                &mut s,
                "GET",
                &format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n"),
            );
        });
        assert!(open(&addr).is_err());
        worker.join().unwrap();
    }
}

#[test]
fn range_ignored() {
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        exchange(&mut s, "HEAD", HEAD);
        exchange(&mut s, "GET", HEAD);
    });
    let mut c = open(&addr).unwrap();
    assert!(c
        .read_at(2, &mut [0])
        .unwrap_err()
        .to_string()
        .contains("got 200 for bytes=2-2"));
    worker.join().unwrap();
}

#[test]
fn redirects_reselect_proxy_and_drain() {
    let (proxy, p) = server(|listener| {
        let mut s = accept(&listener);
        exchange(&mut s, "HEAD http://example.test/b", HEAD);
        exchange(
            &mut s,
            "GET http://example.test/b",
            "HTTP/1.1 307 Moved\r\nLocation: /c\r\nContent-Length: 2\r\n\r\nxx",
        );
        exchange(
            &mut s,
            "GET http://example.test/c",
            "HTTP/1.1 206 OK\r\n\r\ny",
        );
    });
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        exchange(
            &mut s,
            "HEAD /dir/file",
            "HTTP/1.1 301 Moved\r\nLocation: a\r\n\r\n",
        );
        exchange(
            &mut s,
            "HEAD /a HTTP",
            "HTTP/1.1 302 Moved\r\nLocation: http://example.test/b\r\n\r\n",
        );
    });
    let opts = HttpRangeOpts {
        proxy_url: Some(proxy),
        ..Default::default()
    };
    let mut c = HttpRangeClient::open_with(&format!("http://{addr}/dir/file"), &opts, |k| {
        (k == "NO_PROXY").then(|| "127.0.0.1".into())
    })
    .unwrap();
    let mut buf = [0];
    c.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"y");
    worker.join().unwrap();
    p.join().unwrap();
}

#[test]
fn ninth_redirect_fails() {
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        for _ in 0..9 {
            exchange(
                &mut s,
                "HEAD",
                "HTTP/1.1 308 Moved\r\nLocation: /loop\r\n\r\n",
            );
        }
    });
    assert!(open(&addr)
        .err()
        .unwrap()
        .to_string()
        .contains("too many HTTP redirects"));
    worker.join().unwrap();
}

#[test]
fn resume_counts_progress() {
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        exchange(&mut s, "HEAD", HEAD);
        exchange(
            &mut s,
            "Range: bytes=3-7",
            "HTTP/1.1 206 OK\r\nContent-Length: 5\r\n\r\nab",
        );
        drop(s);
        let mut s = accept(&listener);
        exchange(&mut s,"Range: bytes=5-7","HTTP/1.1 206 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext\r\ncd\r\n1\r\ne\r\n0\r\nX: foo\r\n\r\n");
    });
    let mut c = open(&addr).unwrap();
    let count = Arc::new(Mutex::new(Vec::new()));
    let progress = count.clone();
    c.set_progress_cb(Box::new(move |n| progress.lock().unwrap().push(n)));
    let mut buf = [0; 5];
    c.read_at(3, &mut buf).unwrap();
    assert_eq!(&buf, b"abcde");
    assert_eq!(c.transferred(), 5);
    let calls = count.lock().unwrap();
    assert!(calls.len() >= 3);
    assert_eq!(calls.iter().sum::<usize>(), 5);
    worker.join().unwrap();
}

#[test]
fn five_retries_on_length_mismatch() {
    let (addr, worker) = server(|listener| {
        for i in 0..6 {
            let mut s = accept(&listener);
            if i == 0 {
                exchange(&mut s, "HEAD", HEAD);
            }
            exchange(
                &mut s,
                "Range: bytes=0-1",
                "HTTP/1.1 206 OK\r\nContent-Length: 1\r\n\r\nx",
            );
        }
    });
    let mut c = open(&addr).unwrap();
    assert!(c
        .read_at(0, &mut [0; 2])
        .unwrap_err()
        .to_string()
        .contains("after 5 retries (got 0/2)"));
    worker.join().unwrap();
}

#[test]
fn absolute_form_and_extra_headers() {
    const EXTRA: &str = "X-A: example  value ";
    let (addr, worker) = server(|listener| {
        let request = exchange(&mut accept(&listener), "HEAD", HEAD);
        let expected = format!("HEAD http://[::1]:8080/?x HTTP/1.1\r\nHost: [::1]:8080\r\nUser-Agent: kptools\r\nAccept: */*\r\nConnection: keep-alive\r\n{EXTRA}\r\n\r\n");
        assert_eq!(request, expected);
    });
    let opts = HttpRangeOpts {
        proxy_url: Some(addr),
        headers: vec![String::new(), EXTRA.into()],
        ..Default::default()
    };
    HttpRangeClient::open_with("HTTP://user@[::1]:8080?x#fragment", &opts, |_| None).unwrap();
    worker.join().unwrap();
}

#[test]
fn verbatim_header_bytes() {
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Read for Capture {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }
    impl Write for Capture {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let mut conn: Connection = BufReader::new(Box::new(Capture(bytes.clone())));
    let url = Url::parse("http://example.test").unwrap();
    let extra = ["X-A:  value ".to_owned()];
    assert!(wire::request(&mut conn, &url, true, None, &extra).is_err());
    assert!(bytes.lock().unwrap().ends_with(b"\r\nX-A:  value \r\n\r\n"));
}

#[test]
fn url_limits_and_proxy_priority() {
    for raw in [
        "ftp://a",
        "http://",
        "http://a:bad",
        "http://[::1",
        "https://[a]b",
        &format!("http://{}", "a".repeat(256)),
        &format!("http://a/{}", "x".repeat(4095)),
    ] {
        assert!(Url::parse(raw).is_none());
    }
    let u = Url::parse("https://a.example.com:").unwrap();
    let opts = HttpRangeOpts::default();
    assert_eq!(u.authority(false), "a.example.com");
    assert!(u
        .proxy(&opts, |k| Some(
            if k == "no_proxy" {
                " .EXAMPLE.com "
            } else if k == "NO_PROXY" {
                ""
            } else {
                "proxy"
            }
            .into()
        ))
        .is_none());
    assert_eq!(
        u.proxy(&opts, |k| Some(k.into())).unwrap().host,
        "HTTPS_PROXY"
    );
    assert_eq!(
        u.proxy(&opts, |k| matches!(k, "https_proxy" | "ALL_PROXY")
            .then(|| k.into()))
            .unwrap()
            .host,
        "https_proxy"
    );
    assert_eq!(
        u.proxy(&opts, |k| (k == "all_proxy").then(|| k.into()))
            .unwrap()
            .host,
        "all_proxy"
    );
}

#[test]
fn header_limits() {
    for rows in ["x".repeat(4095), "x\n".repeat(65536)] {
        let data = format!("HTTP/1.1 200 OK\r\n{rows}\r\n\r\n");
        assert!(wire::headers(&mut data.as_bytes()).is_err());
    }
}

#[test]
fn missing_roots() {
    let dir = tempfile::tempdir().unwrap();
    let err = tls::roots(
        None,
        |k| (k == "SSL_CERT_DIR").then(|| dir.path().display().to_string()),
        &[],
        |_| {},
    )
    .unwrap_err();
    assert!(
        matches!(err,Error::InvalidArg(ref s) if s=="no system CA certificates found (specify --ca-cert, SSL_CERT_FILE, or -I/--insecure)")
    );
}

#[test]
fn trust_precedence_and_encodings() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .unwrap()
        .cert;
    let dir = tempfile::tempdir().unwrap();
    let der = dir.path().join("ca.der");
    let pem = dir.path().join("ca.pem");
    std::fs::write(&der, cert.der()).unwrap();
    std::fs::write(
        &pem,
        cert.pem()
            .replace("CERTIFICATE", "X509 CERTIFICATE")
            .trim_end(),
    )
    .unwrap();
    let env = |k: &str| {
        Some(
            if k == "SSL_CERT_FILE" { &der } else { &pem }
                .display()
                .to_string(),
        )
    };
    assert_eq!(tls::roots(None, env, &[], |_| panic!()).unwrap().len(), 2);
    assert_eq!(
        tls::roots(Some(&pem), env, &[], |_| panic!())
            .unwrap()
            .len(),
        1
    );
    assert!(tls::roots(Some(&dir.path().join("missing")), env, &[], |_| panic!()).is_err());
    assert_eq!(
        tls::roots(
            None,
            |_| None,
            &[der.to_str().unwrap(), pem.to_str().unwrap()],
            |_| panic!()
        )
        .unwrap()
        .len(),
        1
    );
    let result = tls::roots(Some(dir.path()), env, &[], |_| panic!());
    #[cfg(windows)]
    assert!(result.is_err());
    #[cfg(not(windows))]
    assert_eq!(result.unwrap().len(), 2);
}

fn tls_server(insecure: bool) -> (String, JoinHandle<()>, String) {
    tls_origin(
        rcgen::SanType::DnsName("ota.test".try_into().unwrap()),
        insecure,
        true,
    )
}

/// Starts a TLS origin; with `serve` false it only attempts the handshake.
fn tls_origin(
    san: rcgen::SanType,
    insecure: bool,
    serve: bool,
) -> (String, JoinHandle<()>, String) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let pem = ca.self_signed(&ca_key).unwrap().pem();
    let mut leaf = CertificateParams::default();
    leaf.subject_alt_names = vec![san];
    let key = KeyPair::generate().unwrap();
    let cert = if insecure {
        leaf.self_signed(&key).unwrap()
    } else {
        leaf.signed_by(&key, &Issuer::from_params(&ca, &ca_key))
            .unwrap()
    };
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let (addr, worker) = server(move |listener| {
        let config = Arc::new(config);
        if !serve {
            // The probe retries a failed handshake on every hop.
            for _ in 0..=MAX_REDIRECTS {
                let session = ServerConnection::new(config.clone()).unwrap();
                let mut s = StreamOwned::new(session, accept(&listener));
                while matches!(s.read(&mut [0; 1]), Ok(n) if n > 0) {}
            }
            return;
        }
        let session = ServerConnection::new(config).unwrap();
        let mut s = StreamOwned::new(session, accept(&listener));
        exchange(&mut s, "HEAD /file", HEAD);
        exchange(
            &mut s,
            "Range: bytes=1-2",
            "HTTP/1.1 206 OK\r\nContent-Length: 2\r\n\r\nab",
        );
    });
    (addr, worker, pem)
}

#[test]
fn self_signed_insecure() {
    let (addr, worker, _) = tls_server(true);
    let opts = HttpRangeOpts {
        insecure: true,
        ..Default::default()
    };
    let mut c =
        HttpRangeClient::open_with(&format!("https://{addr}/file"), &opts, |_| None).unwrap();
    c.read_at(1, &mut [0; 2]).unwrap();
    worker.join().unwrap();
}

fn tunnel_proxy(origin: String, connections: usize) -> (String, JoinHandle<()>) {
    server(move |listener| {
        for _ in 0..connections {
            let mut downstream = accept(&listener);
            let req = exchange(&mut downstream, "CONNECT", "HTTP/1.1 200 OK\r\n\r\n");
            assert_eq!(req,"CONNECT ota.test:443 HTTP/1.1\r\nHost: ota.test:443\r\nProxy-Connection: keep-alive\r\n\r\n");
            let mut upstream = TcpStream::connect(&origin).unwrap();
            let mut reader = downstream.try_clone().unwrap();
            let mut writer = upstream.try_clone().unwrap();
            let forward = thread::spawn(move || {
                let _ = io::copy(&mut reader, &mut writer);
            });
            let _ = io::copy(&mut upstream, &mut downstream);
            forward.join().unwrap();
        }
    })
}

#[test]
fn connect_custom_ca() {
    let (origin, worker, pem) = tls_server(false);
    let (proxy, tunnel) = tunnel_proxy(origin, 1);
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), pem).unwrap();
    let opts = HttpRangeOpts {
        proxy_url: Some(proxy),
        ca_cert_path: Some(file.path().into()),
        ..Default::default()
    };
    let mut c = HttpRangeClient::open_with("https://ota.test/file", &opts, |_| None).unwrap();
    let mut buf = [0; 2];
    c.read_at(1, &mut buf).unwrap();
    assert_eq!(&buf, b"ab");
    drop(c);
    worker.join().unwrap();
    tunnel.join().unwrap();
}

fn open_tls(url: &str, proxy: Option<String>, ca_pem: &str) -> Result<HttpRangeClient> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), ca_pem).unwrap();
    let opts = HttpRangeOpts {
        proxy_url: proxy,
        ca_cert_path: Some(file.path().into()),
        ..Default::default()
    };
    HttpRangeClient::open_with(url, &opts, |_| None)
}

/// Opens https://ota.test/file through a tunnel to a handshake-only origin.
fn rejected(insecure_cert: bool, san: &str) {
    let san = rcgen::SanType::DnsName(san.try_into().unwrap());
    let (origin, worker, pem) = tls_origin(san, insecure_cert, false);
    let (proxy, tunnel) = tunnel_proxy(origin, MAX_REDIRECTS + 1);
    let e = open_tls("https://ota.test/file", Some(proxy), &pem)
        .err()
        .unwrap();
    assert!(e.to_string().contains("certificate"), "{e}");
    worker.join().unwrap();
    tunnel.join().unwrap();
}

#[test]
fn self_signed_rejected_without_insecure() {
    rejected(true, "ota.test");
}

#[test]
fn wrong_name_rejected() {
    rejected(false, "other.test");
}

#[test]
fn ip_literal_names_are_verified() {
    let ip = rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap());
    let other = rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap());
    let (addr, worker, pem) = tls_origin(other, false, false);
    let e = open_tls(&format!("https://{addr}/file"), None, &pem)
        .err()
        .unwrap();
    assert!(e.to_string().contains("certificate"), "{e}");
    worker.join().unwrap();
    let (addr, worker, pem) = tls_origin(ip, false, true);
    let mut c = open_tls(&format!("https://{addr}/file"), None, &pem).unwrap();
    c.read_at(1, &mut [0; 2]).unwrap();
    worker.join().unwrap();
}

#[test]
fn extra_headers_past_32_are_ignored() {
    let mut headers: Vec<String> = (0..33).map(|i| format!("X-{i}: v")).collect();
    headers[32] = "X-Last: v".into();
    let (addr, worker) = server(|listener| {
        let request = exchange(&mut accept(&listener), "HEAD", HEAD);
        assert!(request.contains("X-31: v\r\n"), "{request:?}");
        assert!(!request.contains("X-Last"), "{request:?}");
    });
    let opts = HttpRangeOpts {
        headers,
        ..Default::default()
    };
    HttpRangeClient::open_with(&format!("http://{addr}/file"), &opts, |_| None).unwrap();
    worker.join().unwrap();
}

#[test]
fn non_utf8_location_is_preserved() {
    let (addr, worker) = server(|listener| {
        let mut s = accept(&listener);
        let mut reader = BufReader::new(&mut s);
        let mut requests = Vec::new();
        for response in [
            &b"HTTP/1.1 302 Moved\r\nLocation: /a\xff\xfe%b\r\n\r\n"[..],
            HEAD.as_bytes(),
        ] {
            let mut request = Vec::new();
            loop {
                let n = reader.read_until(b'\n', &mut request).unwrap();
                assert!(n > 0);
                if n == 2 {
                    break;
                }
            }
            requests.push(request);
            reader.get_mut().write_all(response).unwrap();
        }
        assert!(requests[0].starts_with(b"HEAD /file HTTP/1.1\r\n"));
        assert!(requests[1].starts_with(b"HEAD /a\xff\xfe%b HTTP/1.1\r\n"));
    });
    open(&addr).unwrap();
    worker.join().unwrap();
}
