//! OTA payload dumper (`dump-ota`): reads `payload.bin` from a raw CrAU
//! payload or a stored entry of an OTA ZIP / ZIP64, through any
//! random-access [`RangeSource`].
//!
//! Port of upstream `tools/payload.c`.

mod extract;
pub mod manifest;
pub mod source;
mod zip;

use std::path::PathBuf;

use kptools_base::{logi, Error, Result};

pub use extract::{dump, is_http_source};
pub use manifest::{Extent, InstallOp, Manifest, OpType, PartitionUpdate, SHA256_SIZE};
pub use source::{read_range, FileSource, RangeSource};

/// CrAU header: magic, u64 version, u64 manifest size, u32 metadata signature size.
pub const CRAU_HEADER_SIZE: u64 = 24;
pub const PAYLOAD_MAX_MANIFEST_SIZE: u64 = 128 * 1024 * 1024;

pub(crate) fn payload_err(msg: impl Into<String>) -> Error {
    Error::bad_payload(msg)
}

/// Options of the `dump-ota` command.
#[derive(Debug, Clone)]
pub struct DumpOpts {
    pub source: String,
    pub partitions: Option<String>,
    pub out_path: Option<PathBuf>,
    pub proxy_url: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub headers: Vec<String>,
    pub timeout_sec: u32,
    pub list_only: bool,
    pub insecure: bool,
    pub verify_hash: bool,
}

/// Parsed CrAU payload located inside a source.
#[derive(Debug, Clone)]
pub struct Payload {
    /// Source offset of the CrAU header.
    pub payload_base: u64,
    /// Size of `payload.bin` as recorded by the ZIP, or the whole source for a
    /// raw payload. Informational only, as upstream does not bound reads by it.
    pub payload_size: u64,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
    /// Offset of the operation data blobs, relative to `payload_base`.
    pub data_offset: u64,
    pub manifest: Manifest,
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

/// Locates and parses the payload: a raw CrAU file, or the stored
/// `payload.bin` entry of a ZIP / ZIP64 archive.
pub fn open_payload(src: &mut dyn RangeSource) -> Result<Payload> {
    let mut payload_base = 0u64;
    let mut payload_size = src.size();

    let mut magic = [0u8; 4];
    read_range(src, 0, &mut magic)?;
    if magic != *b"CrAU" {
        (payload_base, payload_size) = zip::locate_zip_entry(src, "payload.bin")?;
        logi!("located payload.bin at offset {payload_base} (size {payload_size})");
    }

    let mut hdr = [0u8; CRAU_HEADER_SIZE as usize];
    read_range(src, payload_base, &mut hdr)?;
    if hdr[..4] != *b"CrAU" {
        return Err(payload_err("invalid payload magic (expected CrAU)"));
    }

    let fmt_ver = be64(&hdr, 4);
    let manifest_size = be64(&hdr, 12);
    let metadata_signature_size = be32(&hdr, 20);
    if fmt_ver != 2 || manifest_size == 0 || manifest_size > PAYLOAD_MAX_MANIFEST_SIZE {
        return Err(payload_err(format!(
            "unsupported CrAU payload version={fmt_ver} manifest_size={manifest_size}"
        )));
    }

    // Header read succeeded, so payload_base + 24 cannot overflow.
    let manifest_off = payload_base + CRAU_HEADER_SIZE;
    // Bounds first so a truncated source does not allocate up to 128 MiB.
    source::check_range(src.size(), manifest_off, manifest_size)?;
    let mut manifest_buf = vec![0u8; manifest_size as usize];
    read_range(src, manifest_off, &mut manifest_buf)?;
    let manifest = manifest::parse_manifest(&manifest_buf)?;

    Ok(Payload {
        payload_base,
        payload_size,
        manifest_size,
        metadata_signature_size,
        data_offset: CRAU_HEADER_SIZE + manifest_size + metadata_signature_size as u64,
        manifest,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `--list` output: the `[+] Total ...` log line followed by one row per
/// partition, as upstream prints it with logging enabled. Names and the
/// security patch level are raw manifest bytes.
pub fn list_partitions(p: &Payload) -> Vec<u8> {
    let m = &p.manifest;
    let mut out = format!(
        "[+] Total {} partitions (block_size={}, minor={}",
        m.partitions.len(),
        m.block_size,
        m.minor_version
    )
    .into_bytes();
    if let Some(spl) = &m.security_patch_level {
        out.extend_from_slice(b", spl=");
        out.extend_from_slice(spl);
    }
    out.extend_from_slice(b"):\n");
    for pt in &m.partitions {
        let hash = pt.new_hash.map_or_else(|| "-".to_string(), |h| hex(&h));
        let mib = pt.new_size as f64 / (1024.0 * 1024.0);
        out.extend_from_slice(b"  ");
        out.extend_from_slice(&pt.name);
        // `%-20s` pads by bytes.
        out.resize(out.len() + 20usize.saturating_sub(pt.name.len()), b' ');
        out.extend_from_slice(
            format!(
                " {:>10} bytes ({:>6.2} MiB, {:>4} ops) sha256={}\n",
                pt.new_size,
                mib,
                pt.operations.len(),
                hash
            )
            .as_bytes(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::source::MemSource;
    use super::*;

    pub(super) fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    pub(super) fn tag(field: u64, wire_type: u64, out: &mut Vec<u8>) {
        varint((field << 3) | wire_type, out);
    }

    pub(super) fn field_varint(field: u64, v: u64, out: &mut Vec<u8>) {
        tag(field, 0, out);
        varint(v, out);
    }

    pub(super) fn field_bytes(field: u64, b: &[u8], out: &mut Vec<u8>) {
        tag(field, 2, out);
        varint(b.len() as u64, out);
        out.extend_from_slice(b);
    }

    const BOOT_HASH: [u8; 32] = [0xab; 32];

    /// boot: 8192 bytes, hash, one REPLACE op over two extents;
    /// vendor_boot: 131072 bytes (0.125 MiB), no hash, no ops.
    fn manifest_bytes() -> Vec<u8> {
        let mut ext0 = Vec::new();
        field_varint(1, 0, &mut ext0);
        field_varint(2, 1, &mut ext0);
        let mut ext1 = Vec::new();
        field_varint(1, 5, &mut ext1);
        field_varint(2, 1, &mut ext1);

        let mut op = Vec::new();
        field_varint(1, 0, &mut op);
        field_varint(2, 0, &mut op);
        field_varint(3, 8192, &mut op);
        field_bytes(6, &ext0, &mut op);
        field_bytes(6, &ext1, &mut op);
        field_bytes(8, &[0xcd; 32], &mut op);
        field_varint(15, 7, &mut op); // unknown, skipped

        let mut info = Vec::new();
        field_varint(1, 8192, &mut info);
        field_bytes(2, &BOOT_HASH, &mut info);

        let mut boot = Vec::new();
        field_bytes(1, b"boot", &mut boot);
        field_bytes(7, &info, &mut boot);
        field_bytes(8, &op, &mut boot);

        let mut vinfo = Vec::new();
        field_varint(1, 131072, &mut vinfo);
        let mut vboot = Vec::new();
        field_bytes(5, b"ignored old info", &mut vboot);
        field_bytes(1, b"vendor_boot", &mut vboot);
        field_bytes(7, &vinfo, &mut vboot);

        let mut m = Vec::new();
        field_varint(3, 4096, &mut m);
        field_varint(12, 9, &mut m);
        field_bytes(13, &boot, &mut m);
        field_bytes(13, &vboot, &mut m);
        field_bytes(18, b"2026-12-01", &mut m);
        tag(99, 1, &mut m);
        m.extend_from_slice(&[0; 8]);
        m
    }

    const SIG_SIZE: u32 = 7;

    fn crau(version: u64, manifest: &[u8], manifest_size: u64) -> Vec<u8> {
        let mut v = b"CrAU".to_vec();
        v.extend_from_slice(&version.to_be_bytes());
        v.extend_from_slice(&manifest_size.to_be_bytes());
        v.extend_from_slice(&SIG_SIZE.to_be_bytes());
        v.extend_from_slice(manifest);
        v.extend_from_slice(&[0x5a; SIG_SIZE as usize]);
        v.extend_from_slice(&[0x42; 64]); // data blobs
        v
    }

    fn raw_payload() -> Vec<u8> {
        let m = manifest_bytes();
        crau(2, &m, m.len() as u64)
    }

    pub(super) struct Entry<'a> {
        pub(super) name: &'a str,
        pub(super) data: &'a [u8],
        pub(super) method: u16,
    }

    /// Builds a ZIP with the given entries. With `zip64`, the payload entry
    /// uses ZIP64 extra fields and the archive ends with ZIP64 records.
    pub(super) fn build_zip(entries: &[Entry], zip64: bool, comment: &[u8]) -> (Vec<u8>, Vec<u64>) {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        let mut data_offs = Vec::new();
        for e in entries {
            let lfh_off = out.len() as u64;
            let lfh_extra = b"\x99\x99\x02\x00ab";
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&e.method.to_le_bytes());
            out.extend_from_slice(&[0; 8]); // time, date, crc
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(lfh_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(e.name.as_bytes());
            out.extend_from_slice(lfh_extra);
            data_offs.push(out.len() as u64);
            out.extend_from_slice(e.data);

            let big = zip64 && e.name == "payload.bin";
            let mut extra = Vec::new();
            extra.extend_from_slice(b"\x0a\x00\x04\x00zzzz"); // unrelated extra
            if big {
                extra.extend_from_slice(&1u16.to_le_bytes());
                extra.extend_from_slice(&24u16.to_le_bytes());
                extra.extend_from_slice(&(e.data.len() as u64).to_le_bytes());
                extra.extend_from_slice(&(e.data.len() as u64).to_le_bytes());
                extra.extend_from_slice(&lfh_off.to_le_bytes());
            }
            let (sz32, off32) = if big {
                (0xffff_ffffu32, 0xffff_ffffu32)
            } else {
                (e.data.len() as u32, lfh_off as u32)
            };
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            cd.extend_from_slice(&e.method.to_le_bytes());
            cd.extend_from_slice(&[0; 8]);
            cd.extend_from_slice(&sz32.to_le_bytes());
            cd.extend_from_slice(&sz32.to_le_bytes());
            cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&1u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&[0; 8]); // disk, int attr, ext attr
            cd.extend_from_slice(&off32.to_le_bytes());
            cd.extend_from_slice(e.name.as_bytes());
            cd.extend_from_slice(&extra);
            cd.push(b'c');
        }
        let cd_off = out.len() as u64;
        out.extend_from_slice(&cd);
        let n = entries.len() as u64;
        if zip64 {
            let e64_off = out.len() as u64;
            out.extend_from_slice(b"PK\x06\x06");
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&[45, 0, 45, 0]);
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&(cd.len() as u64).to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(b"PK\x06\x07");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&e64_off.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
        }
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        if zip64 {
            out.extend_from_slice(&[0xff; 4]);
            out.extend_from_slice(&[0xff; 8]);
        } else {
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
            out.extend_from_slice(&(cd_off as u32).to_le_bytes());
        }
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        (out, data_offs)
    }

    fn ota_zip(zip64: bool, comment: &[u8]) -> (Vec<u8>, u64) {
        let payload = raw_payload();
        let (zip, offs) = build_zip(
            &[
                Entry {
                    name: "META-INF/com/android/metadata",
                    data: b"ota-type=AB\n",
                    method: 0,
                },
                Entry {
                    name: "payload.bin",
                    data: &payload,
                    method: 0,
                },
                Entry {
                    name: "payload_properties.txt",
                    data: b"FILE_HASH=x\n",
                    method: 0,
                },
            ],
            zip64,
            comment,
        );
        (zip, offs[1])
    }

    const EXPECTED_LIST: &str = "[+] Total 2 partitions (block_size=4096, minor=9, spl=2026-12-01):\n  \
boot                       8192 bytes (  0.01 MiB,    1 ops) sha256=abababababababababababababababababababababababababababababababab\n  \
vendor_boot              131072 bytes (  0.12 MiB,    0 ops) sha256=-\n";

    fn check_payload(p: &Payload, base: u64) {
        let mlen = manifest_bytes().len() as u64;
        assert_eq!(p.payload_base, base);
        assert_eq!(p.manifest_size, mlen);
        assert_eq!(p.metadata_signature_size, SIG_SIZE);
        assert_eq!(p.data_offset, 24 + mlen + SIG_SIZE as u64);
        let boot = &p.manifest.partitions[0];
        assert_eq!(boot.new_hash, Some(BOOT_HASH));
        let op = &boot.operations[0];
        assert_eq!(op.kind(), Some(OpType::Replace));
        assert_eq!(op.data_length, 8192);
        assert_eq!(op.data_sha256, Some([0xcd; 32]));
        assert_eq!(
            op.dst_extents,
            vec![
                Extent {
                    start_block: 0,
                    num_blocks: 1
                },
                Extent {
                    start_block: 5,
                    num_blocks: 1
                }
            ]
        );
        assert_eq!(op.total_dst_blocks, 2);
        assert_eq!(list_partitions(p), EXPECTED_LIST.as_bytes());
    }

    fn open_bytes(b: Vec<u8>) -> Result<Payload> {
        open_payload(&mut MemSource(b))
    }

    fn err_of(b: Vec<u8>) -> String {
        open_bytes(b).unwrap_err().to_string()
    }

    #[test]
    fn raw_crau_payload_opens_and_lists() {
        let raw = raw_payload();
        let p = open_bytes(raw.clone()).unwrap();
        check_payload(&p, 0);
        assert_eq!(p.payload_size, raw.len() as u64);
    }

    #[test]
    fn stored_zip_opens_and_lists() {
        let (zip, base) = ota_zip(false, b"signed by test");
        let p = open_bytes(zip).unwrap();
        check_payload(&p, base);
        assert_eq!(p.payload_size, raw_payload().len() as u64);
    }

    #[test]
    fn zip64_opens_and_lists() {
        let (zip, base) = ota_zip(true, b"");
        let p = open_bytes(zip).unwrap();
        check_payload(&p, base);
        assert_eq!(p.payload_size, raw_payload().len() as u64);
    }

    #[test]
    fn zip_with_long_comment_needs_full_tail_probe() {
        let (zip, base) = ota_zip(false, &[b'x'; 10000]);
        check_payload(&open_bytes(zip).unwrap(), base);
        // A file of exactly EOCD size with no comment.
        let (empty, _) = build_zip(&[], false, b"");
        assert_eq!(empty.len(), 22);
        let err = err_of(empty);
        assert!(
            err.contains("invalid ZIP central directory (off=0, size=0)"),
            "{err}"
        );
    }

    #[test]
    fn list_without_spl_or_partitions() {
        let mut m = Vec::new();
        field_varint(3, 512, &mut m);
        let p = open_bytes(crau(2, &m, m.len() as u64)).unwrap();
        assert_eq!(
            list_partitions(&p),
            b"[+] Total 0 partitions (block_size=512, minor=0):\n"
        );
    }

    #[test]
    fn rejects_bad_magic_version_and_manifest_size() {
        let m = manifest_bytes();
        let ml = m.len() as u64;
        let err = err_of(crau(1, &m, ml));
        assert!(
            err.contains("unsupported CrAU payload version=1 manifest_size="),
            "{err}"
        );
        let err = err_of(crau(2, &m, 0));
        assert!(err.contains("version=2 manifest_size=0"), "{err}");
        let too_big = PAYLOAD_MAX_MANIFEST_SIZE + 1;
        let err = err_of(crau(2, &m, too_big));
        assert!(err.contains(&format!("manifest_size={too_big}")), "{err}");
        // Within the limit but beyond the source.
        let err = err_of(crau(2, &m, PAYLOAD_MAX_MANIFEST_SIZE));
        assert!(err.contains("out of range"), "{err}");
        // Garbage manifest.
        let err = err_of(crau(2, &[0x0f, 0xff], 2));
        assert!(
            err.contains("failed to parse DeltaArchiveManifest protobuf"),
            "{err}"
        );

        // payload.bin inside a ZIP with a bad magic.
        let mut bad = raw_payload();
        bad[..4].copy_from_slice(b"CrAX");
        let (zip, _) = build_zip(
            &[Entry {
                name: "payload.bin",
                data: &bad,
                method: 0,
            }],
            false,
            b"",
        );
        assert!(err_of(zip).contains("invalid payload magic (expected CrAU)"));

        // Neither CrAU nor ZIP.
        let err = err_of(vec![0x11; 100]);
        assert!(
            err.contains("ZIP end of central directory not found"),
            "{err}"
        );
        assert!(open_bytes(vec![0x11; 3]).is_err());
    }

    #[test]
    fn rejects_zip_structure_errors() {
        let payload = raw_payload();
        let (zip, _) = build_zip(
            &[Entry {
                name: "payload.bin",
                data: &payload,
                method: 8,
            }],
            false,
            b"",
        );
        let err = err_of(zip);
        assert!(
            err.contains(
                "entry payload.bin is compressed (method=8); only STORED entries support range seek"
            ),
            "{err}"
        );

        let (zip, _) = build_zip(
            &[Entry {
                name: "other.bin",
                data: &payload,
                method: 0,
            }],
            false,
            b"",
        );
        assert!(err_of(zip).contains("entry not found in ZIP: payload.bin"));

        // Corrupt the central directory signature.
        let (mut zip, _) = ota_zip(false, b"");
        let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[cd] = b'Q';
        assert!(err_of(zip).contains("corrupt ZIP central directory header at offset 0"));

        // Corrupt the local file header signature.
        let (mut zip, _) = ota_zip(false, b"");
        let lfh = zip.windows(11).position(|w| w == b"payload.bin").unwrap() - 30;
        zip[lfh] = b'Q';
        let err = err_of(zip);
        assert!(
            err.contains(&format!(
                "invalid local file header for payload.bin at {lfh}"
            )),
            "{err}"
        );

        // Broken ZIP64 locator and record.
        let (zip, _) = ota_zip(true, b"");
        let loc = zip.len() - 22 - 20;
        let mut z = zip.clone();
        z[loc] = b'Q';
        assert!(err_of(z).contains("invalid ZIP64 end of central directory locator"));
        let mut z = zip.clone();
        z[loc - 56] = b'Q';
        assert!(err_of(z).contains("invalid ZIP64 end of central directory record"));
        let mut z = zip.clone();
        z[loc + 8..loc + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(err_of(z).contains("out of range"));

        // Oversized central directory size.
        let (mut zip, _) = ota_zip(false, b"");
        let eocd = zip.len() - 22;
        zip[eocd + 12..eocd + 16].copy_from_slice(&0x0800_0001u32.to_le_bytes());
        assert!(err_of(zip).contains("invalid ZIP central directory"));

        // EOCD at file start claiming ZIP64.
        let mut z = b"PK\x05\x06".to_vec();
        z.extend_from_slice(&[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        z.extend_from_slice(&[0; 10]);
        assert!(err_of(z).contains("ZIP64 end of central directory locator missing"));
    }

    #[test]
    fn truncated_inputs_fail_without_panic() {
        let raw = raw_payload();
        let need = 24 + manifest_bytes().len();
        for len in 0..raw.len() {
            let r = open_bytes(raw[..len].to_vec());
            assert_eq!(r.is_ok(), len >= need, "raw prefix {len}");
        }
        for zip64 in [false, true] {
            let (zip, _) = ota_zip(zip64, b"comment");
            for len in 0..zip.len() {
                assert!(
                    open_bytes(zip[..len].to_vec()).is_err(),
                    "zip64={zip64} prefix {len}"
                );
            }
        }
    }

    #[test]
    fn mutated_inputs_never_panic() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let fixtures = [raw_payload(), ota_zip(false, b"c").0, ota_zip(true, b"").0];
        for f in &fixtures {
            for _ in 0..2000 {
                let mut b = f.clone();
                for _ in 0..(next() % 4 + 1) {
                    let i = (next() % b.len() as u64) as usize;
                    b[i] = next() as u8;
                }
                let _ = open_bytes(b);
            }
        }
    }

    #[test]
    fn list_pads_and_prints_raw_name_bytes() {
        // 4 chars / 8 bytes, then invalid UTF-8 with an embedded NUL cut.
        let names: [&[u8]; 2] = ["\u{d30c}\u{d2f0}ab".as_bytes(), b"\xffx\0tail"];
        let mut m = Vec::new();
        field_bytes(18, b"2026\xff\0rest", &mut m);
        for n in names {
            let mut pt = Vec::new();
            field_bytes(1, n, &mut pt);
            field_bytes(13, &pt, &mut m);
        }
        let p = open_bytes(crau(2, &m, m.len() as u64)).unwrap();
        assert_eq!(p.manifest.partitions[0].name, names[0]);
        assert_eq!(p.manifest.partitions[1].name, b"\xffx");
        let mut want =
            b"[+] Total 2 partitions (block_size=4096, minor=0, spl=2026\xff):\n".to_vec();
        for (n, pad) in [(names[0], 12), (&b"\xffx"[..], 18)] {
            want.extend_from_slice(b"  ");
            want.extend_from_slice(n);
            want.extend(std::iter::repeat_n(b' ', pad));
            want.extend_from_slice(b"          0 bytes (  0.00 MiB,    0 ops) sha256=-\n");
        }
        assert_eq!(list_partitions(&p), want);
    }
}
