use super::{Env, HttpRangeOpts};
use crate::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{
    ring, verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::{fs, io::Read, path::Path, sync::Arc};

const DEFAULTS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/usr/ssl/certs/ca-bundle.crt",
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
    "/etc/ssl/certs",
];

fn load_file(store: &mut RootCertStore, path: &Path) {
    let Ok(file) = fs::File::open(path) else {
        return;
    };
    let Ok(meta) = file.metadata() else { return };
    if !(1..=32 * 1024 * 1024).contains(&meta.len()) {
        return;
    }
    let mut buf = Vec::new();
    if file.take(meta.len()).read_to_end(&mut buf).is_err() {
        return;
    }
    let before = store.len();
    let mut pem = Vec::new();
    for line in buf.split(|b| *b == b'\n') {
        let line = line.trim_ascii_end();
        match line {
            b"-----BEGIN CERTIFICATE-----" | b"-----BEGIN X509 CERTIFICATE-----" => {
                pem.clear();
                pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
            }
            b"-----END CERTIFICATE-----" | b"-----END X509 CERTIFICATE-----" => {
                pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
                if let Ok(cert) = CertificateDer::from_pem_slice(&pem) {
                    let _ = store.add(cert);
                }
                pem.clear();
            }
            _ if !pem.is_empty() => {
                pem.extend_from_slice(line);
                pem.push(b'\n');
            }
            _ => {}
        }
    }
    if store.len() == before && buf.first() == Some(&0x30) {
        let _ = store.add(buf.into());
    }
}

fn load_path(store: &mut RootCertStore, path: &Path) {
    #[cfg(not(windows))]
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let full = entry.path();
                if !entry.file_name().as_encoded_bytes().starts_with(b".")
                    && full.as_os_str().len() < 1024
                    && full.is_file()
                {
                    load_file(store, &full);
                }
            }
        }
        return;
    }
    load_file(store, path);
}

fn platform_roots(_store: &mut RootCertStore) {
    #[cfg(windows)]
    if let Ok(roots) = schannel::cert_store::CertStore::open_current_user("ROOT") {
        for cert in roots.certs() {
            let _ = _store.add(CertificateDer::from(cert.to_der()));
        }
    }
}

pub(super) fn roots(
    path: Option<&Path>,
    env: impl Fn(&str) -> Option<String>,
    defaults: &[&str],
    platform: fn(&mut RootCertStore),
) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    if let Some(path) = path.filter(|p| !p.as_os_str().is_empty()) {
        load_path(&mut store, path);
        if store.is_empty() {
            return Err(Error::invalid_arg(format!(
                "failed to load CA certificates from {}",
                path.display()
            )));
        }
        return Ok(store);
    }
    for key in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = env(key) {
            load_path(&mut store, Path::new(&value));
        }
    }
    for path in defaults {
        if !store.is_empty() {
            break;
        }
        load_path(&mut store, Path::new(path));
    }
    if store.is_empty() {
        platform(&mut store);
    }
    if store.is_empty() {
        return Err(Error::invalid_arg(
            "no system CA certificates found (specify --ca-cert, SSL_CERT_FILE, or -I/--insecure)",
        ));
    }
    Ok(store)
}

#[derive(Debug)]
struct Verifier {
    roots: Option<RootCertStore>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(leaf)?;
        if let Some(roots) = &self.roots {
            verify_server_cert_signed_by_trust_anchor(
                &cert,
                roots,
                chain,
                now,
                self.algorithms.all,
            )?;
            // Deliberately differs from the original client, which passes no
            // server name for IP literals and so skips the check there.
            verify_server_name(&cert, name)?;
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub(super) fn config(opts: &HttpRangeOpts, env: Env) -> Result<Arc<ClientConfig>> {
    #[allow(deprecated)] // This build uses ring exclusively.
    let provider = ring::default_provider();
    let verifier = Verifier {
        roots: if opts.insecure {
            None
        } else {
            Some(roots(
                opts.ca_cert_path.as_deref(),
                env,
                DEFAULTS,
                platform_roots,
            )?)
        },
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}
