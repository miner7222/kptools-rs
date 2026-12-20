//! `dump-ota` extraction: source selection, partition selection, operation
//! application and SHA-256 verification.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use kptools_base::{log, loge, logi, Error, Result};
use sha2::{Digest, Sha256};

use super::source::{check_range, read_range, FileSource, RangeSource};
use super::{list_partitions, open_payload, DumpOpts, InstallOp, OpType, PartitionUpdate, Payload};
use crate::http_range::{HttpRangeClient, HttpRangeOpts};

const PAYLOAD_BATCH_MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_OP_OUTPUT: u64 = 256 * 1024 * 1024;
const MAX_EXTRA_HEADERS: usize = 32;
const VERIFY_CHUNK: usize = 65536;

/// The message of an error as upstream's `tools_loge` prints it.
pub(crate) fn err_text(e: &Error) -> String {
    match e {
        Error::Io(e) => e.to_string(),
        Error::BadKernel(m)
        | Error::BadPreset(m)
        | Error::BadKpimg(m)
        | Error::BadKpm(m)
        | Error::BadBootimg(m)
        | Error::BadPayload(m)
        | Error::Kallsym(m)
        | Error::Insn(m)
        | Error::Compress(m)
        | Error::Decompress(m)
        | Error::InvalidArg(m)
        | Error::Overflow(m) => m.clone(),
    }
}

/// Writes one log line whose text may hold raw (non UTF-8) bytes.
fn log_bytes(prefix: &str, msg: &[u8]) {
    if !log::is_log_enabled() {
        return;
    }
    let mut err = io::stderr().lock();
    let _ = err.write_all(prefix.as_bytes());
    let _ = err.write_all(msg);
    let _ = err.write_all(b"\n");
}

/// Logs a failure where upstream logs it and returns it.
fn fail(e: Error) -> Error {
    loge!("{}", err_text(&e));
    e
}

fn fail_bytes(msg: Vec<u8>) -> Error {
    log_bytes("[-] ", &msg);
    Error::bad_payload(String::from_utf8_lossy(&msg).into_owned())
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn path_bytes(p: &Path) -> &[u8] {
    p.as_os_str().as_encoded_bytes()
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Whether `dump-ota` reads `source` over HTTP(S) rather than as a local file.
pub fn is_http_source(source: &str) -> bool {
    starts_with_ci(source, "http://") || starts_with_ci(source, "https://")
}

enum Reader {
    File(FileSource),
    Http(Box<HttpRangeClient>),
}

impl Reader {
    fn open(opts: &DumpOpts) -> Result<Self> {
        if is_http_source(&opts.source) {
            let hopts = HttpRangeOpts {
                proxy_url: opts.proxy_url.clone(),
                ca_cert_path: opts.ca_cert_path.clone(),
                headers: opts
                    .headers
                    .iter()
                    .take(MAX_EXTRA_HEADERS)
                    .cloned()
                    .collect(),
                timeout_sec: opts.timeout_sec,
                insecure: opts.insecure,
            };
            return Ok(Self::Http(Box::new(HttpRangeClient::open(
                &opts.source,
                &hopts,
            )?)));
        }
        Ok(Self::File(FileSource::open(&opts.source)?))
    }

    fn http(&mut self) -> Option<&mut HttpRangeClient> {
        match self {
            Self::Http(h) => Some(h),
            Self::File(_) => None,
        }
    }
}

impl RangeSource for Reader {
    fn size(&self) -> u64 {
        match self {
            Self::File(f) => f.size(),
            Self::Http(h) => h.size(),
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::File(f) => f.read_at(offset, buf),
            Self::Http(h) => h.read_at(offset, buf),
        }
    }

    fn transferred(&self) -> u64 {
        match self {
            Self::File(f) => f.transferred(),
            Self::Http(h) => h.transferred(),
        }
    }
}

/// Runs `dump-ota`: lists the manifest or extracts the selected partitions.
///
/// Like upstream, every failure is logged (when logging is enabled) at the
/// point it happens; the returned error carries the same message.
pub fn dump(opts: &DumpOpts) -> Result<()> {
    if opts.source.is_empty() {
        return Err(fail(Error::invalid_arg("missing OTA URL or file path")));
    }
    let mut reader = Reader::open(opts).map_err(fail)?;
    let payload = open_payload(&mut reader).map_err(fail)?;

    if opts.list_only {
        let list = list_partitions(&payload);
        // The first line is upstream's `tools_logi`, the rows plain stdout.
        let rows_at = list.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
        let shown = if log::is_log_enabled() {
            &list[..]
        } else {
            &list[rows_at..]
        };
        let mut out = io::stdout().lock();
        return out
            .write_all(shown)
            .and_then(|()| out.flush())
            .map_err(|e| fail(e.into()));
    }

    let targets = select_partitions(&payload, opts.partitions.as_deref())?;

    let out_spec = opts
        .out_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty());
    let single_file_out = targets.len() == 1
        && out_spec.is_some_and(|o| {
            let b = path_bytes(o);
            !o.is_dir() && !matches!(b.last(), Some(b'/' | b'\\'))
        });
    if let (false, Some(o)) = (single_file_out, out_spec) {
        if ensure_dir_exists(o).is_err() {
            return Err(fail_bytes(cat(&[
                b"failed to create output directory: ",
                path_bytes(o),
            ])));
        }
    }

    let mut rc = Ok(());
    for part in targets {
        let path = match out_spec {
            Some(o) if single_file_out => Ok(o.to_path_buf()),
            _ => output_path(out_spec, &part.name).map_err(fail),
        };
        let r = path.and_then(|path| {
            extract_partition(&mut reader, &payload, part, &path, opts.verify_hash)
        });
        if let Err(e) = r {
            rc = Err(e);
            break;
        }
    }

    if let Some(h) = reader.http() {
        logi!("total bytes read from network: {}", h.transferred());
    }
    rc
}

fn is_c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// `-p` selection: default `boot`, `all`, or a comma list (trimmed, empty
/// items skipped, duplicates kept, manifest order not imposed).
fn select_partitions<'a>(p: &'a Payload, spec: Option<&str>) -> Result<Vec<&'a PartitionUpdate>> {
    let parts = &p.manifest.partitions;
    let effective = spec.filter(|s| !s.is_empty()).unwrap_or("boot");
    if effective == "all" {
        return Ok(parts.iter().collect());
    }
    let mut out = Vec::new();
    for tok in effective.split(',') {
        let tok = tok.trim_matches(is_c_space);
        if tok.is_empty() {
            continue;
        }
        match parts.iter().find(|pt| pt.name == tok.as_bytes()) {
            Some(pt) => out.push(pt),
            None => {
                return Err(fail(Error::invalid_arg(format!(
                    "partition '{tok}' not found in payload manifest"
                ))))
            }
        }
    }
    if out.is_empty() {
        // Upstream fails here without a message.
        return Err(fail(Error::invalid_arg(format!(
            "no partition selected by '{effective}'"
        ))));
    }
    Ok(out)
}

/// Creates `path` and its parents, splitting at every `/` or `\` as
/// upstream does. An existing non-directory fails.
fn ensure_dir_exists(path: &Path) -> io::Result<()> {
    if let Ok(md) = fs::metadata(path) {
        return if md.is_dir() {
            Ok(())
        } else {
            Err(io::Error::other("not a directory"))
        };
    }
    let bytes = path_bytes(path);
    for i in 1..bytes.len() {
        if matches!(bytes[i], b'/' | b'\\') {
            // SAFETY: the prefix ends right before an ASCII separator, which
            // is a valid split point of the encoded bytes.
            mkdir_one(unsafe { OsStr::from_encoded_bytes_unchecked(&bytes[..i]) })?;
        }
    }
    mkdir_one(path.as_os_str())
}

fn mkdir_one(p: &OsStr) -> io::Result<()> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o755);
        b
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    match builder.create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        // Drive prefixes such as `C:` cannot be created but exist.
        Err(_) if Path::new(p).is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn name_os(name: &[u8]) -> Result<OsString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(OsStr::from_bytes(name).to_os_string())
}

#[cfg(not(unix))]
fn name_os(name: &[u8]) -> Result<OsString> {
    String::from_utf8(name.to_vec())
        .map(OsString::from)
        .map_err(|_| {
            Error::bad_payload(format!(
                "partition name is not valid UTF-8, cannot build output path: {}",
                String::from_utf8_lossy(name)
            ))
        })
}

/// `<out>/<name>.img`, or `<name>.img` without `-o`.
fn output_path(out_spec: Option<&Path>, name: &[u8]) -> Result<PathBuf> {
    // Upstream joins the manifest name unchecked, so a crafted name could
    // write outside the output directory.
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|&b| matches!(b, b'/' | b'\\' | b':'))
    {
        return Err(fail(Error::bad_payload(format!(
            "unsafe partition name: {}",
            String::from_utf8_lossy(name)
        ))));
    }
    let mut s = OsString::new();
    if let Some(o) = out_spec {
        s.push(o.as_os_str());
        s.push("/");
    }
    s.push(name_os(name)?);
    s.push(".img");
    Ok(s.into())
}

fn uses_blob(op: &InstallOp) -> bool {
    op.data_length > 0 && !matches!(op.kind(), Some(OpType::Zero | OpType::Discard))
}

/// Coalesces the blob operations from `i` whose data is contiguous, up to
/// 8 MiB per read. Returns `(end_index, data_start, data_len)`.
fn next_batch(ops: &[InstallOp], i: usize) -> (usize, u64, u64) {
    let start = ops[i].data_offset;
    let mut end = start.wrapping_add(ops[i].data_length);
    let mut j = i + 1;
    while let Some(next) = ops.get(j) {
        if !uses_blob(next) || next.data_offset != end {
            break;
        }
        if end.wrapping_sub(start).wrapping_add(next.data_length) > PAYLOAD_BATCH_MAX_BYTES {
            break;
        }
        end = end.wrapping_add(next.data_length);
        j += 1;
    }
    (j, start, end.wrapping_sub(start))
}

struct Progress {
    name: Vec<u8>,
    done_ops: usize,
    total_ops: usize,
    done_bytes: u64,
    total_bytes: u64,
    start: Instant,
    last_print_ms: u64,
}

impl Progress {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn print(&self, now_ms: u64) {
        if !log::is_log_enabled() {
            return;
        }
        let elapsed_ms = if now_ms > 0 { now_ms } else { 1 };
        let done_mib = self.done_bytes as f64 / (1024.0 * 1024.0);
        let total_mib = self.total_bytes as f64 / (1024.0 * 1024.0);
        let pct = if self.total_bytes != 0 {
            100.0 * self.done_bytes as f64 / self.total_bytes as f64
        } else {
            100.0
        };
        let speed = done_mib / (elapsed_ms as f64 / 1000.0);
        let mut line = b"\r[+] ".to_vec();
        line.extend_from_slice(&self.name);
        line.extend_from_slice(
            format!(
                ": {done_mib:.2}/{total_mib:.2} MiB ({pct:.1}%, {speed:.2} MiB/s) [{}/{} ops]   ",
                self.done_ops, self.total_ops
            )
            .as_bytes(),
        );
        let mut err = io::stderr().lock();
        let _ = err.write_all(&line);
        let _ = err.flush();
    }

    /// Prints at most once a second, or when `force` is set.
    fn tick(&mut self, force: bool) {
        let now = self.now_ms();
        if now.wrapping_sub(self.last_print_ms) >= 1000 || force {
            self.last_print_ms = now;
            self.print(now);
        }
    }
}

fn lock(p: &Mutex<Progress>) -> MutexGuard<'_, Progress> {
    p.lock().unwrap_or_else(|e| e.into_inner())
}

fn extract_partition(
    reader: &mut Reader,
    payload: &Payload,
    part: &PartitionUpdate,
    out_file: &Path,
    verify_hash: bool,
) -> Result<()> {
    let mut fout = File::create(out_file).map_err(|e| {
        fail_bytes(cat(&[
            b"failed to create output file ",
            path_bytes(out_file),
            format!(" ({e})").as_bytes(),
        ]))
    })?;

    let total_blob_bytes = part
        .operations
        .iter()
        .filter(|op| uses_blob(op))
        .fold(0u64, |acc, op| acc.wrapping_add(op.data_length));

    log_bytes(
        "[+] ",
        &cat(&[
            b"extracting ",
            &part.name,
            format!(
                " ({} ops, {} bytes, download {:.2} MiB) -> ",
                part.operations.len(),
                part.new_size,
                total_blob_bytes as f64 / (1024.0 * 1024.0)
            )
            .as_bytes(),
            path_bytes(out_file),
        ]),
    );

    let prog = Arc::new(Mutex::new(Progress {
        name: part.name.clone(),
        done_ops: 0,
        total_ops: part.operations.len(),
        done_bytes: 0,
        total_bytes: total_blob_bytes,
        start: Instant::now(),
        last_print_ms: 0,
    }));
    if let Some(h) = reader.http() {
        let p = Arc::clone(&prog);
        h.set_progress_cb(Box::new(move |n| {
            let mut p = lock(&p);
            p.done_bytes = p.done_bytes.wrapping_add(n as u64);
            p.tick(false);
        }));
    }

    let rc = apply_ops(reader, payload, part, &mut fout, &prog);

    if let Some(h) = reader.http() {
        h.set_progress_cb(Box::new(|_| {}));
    }
    if log::is_log_enabled() && !part.operations.is_empty() {
        eprintln!();
    }
    drop(fout);
    rc?;

    if verify_hash {
        verify_partition_file(out_file, part)?;
        log_bytes("[+] ", &cat(&[&part.name, b" SHA-256 verified OK"]));
    }
    Ok(())
}

/// Applies every operation of `part`; failures are logged here.
fn apply_ops(
    reader: &mut Reader,
    payload: &Payload,
    part: &PartitionUpdate,
    fout: &mut File,
    prog: &Mutex<Progress>,
) -> Result<()> {
    let ops = &part.operations;
    let block_size = payload.manifest.block_size;
    let data_base = payload.payload_base.wrapping_add(payload.data_offset);
    let is_http = reader.http().is_some();
    let mut batch: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < ops.len() {
        let first = &ops[i];
        if !uses_blob(first) {
            apply_op(fout, block_size, first, &[]).map_err(fail)?;
            i += 1;
            lock(prog).done_ops = i;
            continue;
        }

        let (j, batch_start, batch_len) = next_batch(ops, i);
        let src_off = data_base.wrapping_add(batch_start);
        let bytes_before = lock(prog).done_bytes;
        if let Err(e) = read_batch(reader, src_off, batch_len, &mut batch) {
            if is_http {
                loge!("{}", err_text(&e));
            }
            loge!("\nfailed reading payload data at {src_off} (+{batch_len})");
            return Err(Error::bad_payload(format!(
                "failed reading payload data at {src_off} (+{batch_len}): {}",
                err_text(&e)
            )));
        }
        if !is_http {
            lock(prog).done_bytes = bytes_before.wrapping_add(batch_len);
        }

        for op in &ops[i..j] {
            let rel = op.data_offset.wrapping_sub(batch_start);
            let blob = usize::try_from(rel)
                .ok()
                .zip(usize::try_from(op.data_length).ok())
                .and_then(|(rel, len)| batch.get(rel..rel.checked_add(len)?))
                .ok_or_else(|| fail(Error::bad_payload("operation data outside its batch")))?;
            verify_op_sha256(op, blob).map_err(fail)?;
            apply_op(fout, block_size, op, blob).map_err(fail)?;
        }

        i = j;
        let mut p = lock(prog);
        p.done_ops = i;
        p.tick(i == ops.len());
    }
    Ok(())
}

fn read_batch(reader: &mut Reader, off: u64, len: u64, buf: &mut Vec<u8>) -> Result<()> {
    // Bounds first, so a hostile length cannot drive the allocation.
    check_range(reader.size(), off, len)?;
    let n = usize::try_from(len).map_err(|_| Error::bad_payload("payload data batch too large"))?;
    buf.clear();
    buf.try_reserve_exact(n)
        .map_err(|_| Error::bad_payload("out of memory for payload data batch"))?;
    buf.resize(n, 0);
    read_range(reader, off, buf)
}

fn verify_op_sha256(op: &InstallOp, blob: &[u8]) -> Result<()> {
    match op.data_sha256 {
        Some(h) if Sha256::digest(blob)[..] != h[..] => Err(Error::bad_payload(format!(
            "operation data SHA-256 mismatch at offset {}",
            op.data_offset
        ))),
        _ => Ok(()),
    }
}

fn apply_op(fout: &mut File, block_size: u32, op: &InstallOp, blob: &[u8]) -> Result<()> {
    if op.total_dst_blocks == 0 {
        return Ok(());
    }
    let dst_bytes = op.total_dst_blocks.wrapping_mul(block_size as u64);
    if dst_bytes > MAX_OP_OUTPUT {
        return Err(Error::bad_payload(format!(
            "operation output size too large: {dst_bytes}"
        )));
    }
    let dst_bytes = dst_bytes as usize;
    let kind = op.kind();

    if kind == Some(OpType::Replace) {
        if op.data_length > dst_bytes as u64 {
            // Upstream fails here without a message.
            return Err(Error::bad_payload(format!(
                "REPLACE data length {} exceeds destination size {dst_bytes}",
                op.data_length
            )));
        }
        if blob.len() == dst_bytes {
            return write_extents(fout, op, block_size, blob);
        }
        let mut padded = vec![0u8; dst_bytes];
        padded[..blob.len()].copy_from_slice(blob);
        return write_extents(fout, op, block_size, &padded);
    }

    let mut out = vec![0u8; dst_bytes];
    match kind {
        Some(OpType::ReplaceXz) => decompress_xz_exact(blob, &mut out)?,
        Some(OpType::ReplaceBz) => decompress_bz2_exact(blob, &mut out)?,
        Some(OpType::Zstd) => decompress_zstd_exact(blob, &mut out)?,
        Some(OpType::Zero | OpType::Discard) => {}
        _ => {
            return Err(Error::bad_payload(format!(
                "unsupported payload operation type={} (differential OTA requires --diff?)",
                op.op_type
            )))
        }
    }
    write_extents(fout, op, block_size, &out)
}

fn write_extents(fout: &mut File, op: &InstallOp, block_size: u32, data: &[u8]) -> Result<()> {
    let bs = block_size as u64;
    let bad =
        |what: String| Error::bad_payload(format!("failed writing operation extents: {what}"));
    let mut off = 0usize;
    for ext in &op.dst_extents {
        let ext_bytes = ext.num_blocks.wrapping_mul(bs);
        let file_off = ext.start_block.wrapping_mul(bs);
        let end = usize::try_from(ext_bytes)
            .ok()
            .and_then(|n| off.checked_add(n))
            .filter(|&end| end <= data.len())
            .ok_or_else(|| {
                bad(format!(
                    "extent exceeds operation output ({ext_bytes} bytes)"
                ))
            })?;
        if file_off > i64::MAX as u64 {
            return Err(bad(format!("offset {file_off} out of range")));
        }
        fout.seek(SeekFrom::Start(file_off))
            .and_then(|_| fout.write_all(&data[off..end]))
            .map_err(|e| bad(e.to_string()))?;
        off = end;
    }
    if off != data.len() {
        return Err(bad(format!(
            "extents cover {off} of {} output bytes",
            data.len()
        )));
    }
    Ok(())
}

// xz-embedded return codes used in upstream's message.
const XZ_STREAM_END: i32 = 1;
const XZ_DATA_ERROR: i32 = 7;
const XZ_BUF_ERROR: i32 = 8;

fn decompress_xz_exact(input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut r = lzma_rust2::XzReader::new(input, false);
    let mut got = 0usize;
    let ret = loop {
        if got == out.len() {
            let mut more = [0u8; 1];
            break match r.read(&mut more) {
                Ok(0) => XZ_STREAM_END,
                Ok(_) => XZ_BUF_ERROR,
                Err(_) => XZ_DATA_ERROR,
            };
        }
        match r.read(&mut out[got..]) {
            Ok(0) => break XZ_STREAM_END,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break XZ_DATA_ERROR,
        }
    };
    if ret != XZ_STREAM_END || got != out.len() {
        return Err(Error::decompress(format!(
            "XZ decompression failed (ret={ret}, got={got}, expected={})",
            out.len()
        )));
    }
    Ok(())
}

fn decompress_bz2_exact(input: &[u8], out: &mut [u8]) -> Result<()> {
    use bzip2::{Decompress, Error as BzError, Status};
    if u32::try_from(input.len()).is_err() || u32::try_from(out.len()).is_err() {
        return Err(Error::decompress("BZ2 input too large"));
    }
    let mut d = Decompress::new(false);
    let res = d.decompress(input, out);
    let produced = d.total_out();
    // libbzip2 BZ2_bzBuffToBuffDecompress codes; it reports the produced
    // length only on success.
    let (ret, got) = match res {
        Ok(Status::StreamEnd) => (0, produced),
        Ok(_) if produced == out.len() as u64 => (-8, out.len() as u64),
        Ok(_) => (-7, out.len() as u64),
        Err(BzError::Sequence) => (-1, out.len() as u64),
        Err(BzError::Param) => (-2, out.len() as u64),
        Err(BzError::Data) => (-4, out.len() as u64),
        Err(BzError::DataMagic) => (-5, out.len() as u64),
    };
    if ret != 0 || got != out.len() as u64 {
        return Err(Error::decompress(format!(
            "BZ2 decompression failed (ret={ret}, got={got}, expected={})",
            out.len()
        )));
    }
    Ok(())
}

fn decompress_zstd_exact(input: &[u8], out: &mut [u8]) -> Result<()> {
    use zstd::zstd_safe;
    let expected = out.len();
    let (what, got) = match zstd_safe::decompress(out, input) {
        Ok(got) if got == expected => return Ok(()),
        Ok(got) => ("size mismatch", got),
        Err(code) => (zstd_safe::get_error_name(code), code),
    };
    Err(Error::decompress(format!(
        "ZSTD decompression failed ({what}, got={got}, expected={expected})"
    )))
}

fn verify_partition_file(path: &Path, part: &PartitionUpdate) -> Result<()> {
    let Some(want) = part.new_hash else {
        return Ok(());
    };
    if part.new_size == 0 {
        return Ok(());
    }
    // Upstream fails the two cases below without a message.
    let mut f = File::open(path).map_err(|e| {
        fail_bytes(cat(&[
            b"cannot reopen ",
            path_bytes(path),
            format!(" for verification ({e})").as_bytes(),
        ]))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; VERIFY_CHUNK];
    let mut rem = part.new_size;
    while rem > 0 {
        let chunk = rem.min(VERIFY_CHUNK as u64) as usize;
        if f.read_exact(&mut buf[..chunk]).is_err() {
            return Err(fail_bytes(cat(&[
                b"partition ",
                &part.name,
                format!(" output is shorter than {} bytes", part.new_size).as_bytes(),
            ])));
        }
        hasher.update(&buf[..chunk]);
        rem -= chunk as u64;
    }
    if hasher.finalize()[..] != want[..] {
        return Err(fail_bytes(cat(&[
            b"partition ",
            &part.name,
            b" final SHA-256 mismatch!",
        ])));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{build_zip, field_bytes, field_varint, Entry};

    #[test]
    fn output_path_rejects_unsafe_partition_names() {
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"../boot",
            b"a/b",
            b"a\\b",
            b"C:boot",
        ] {
            assert!(output_path(None, bad).is_err(), "{:?}", bad);
            assert!(
                output_path(Some(Path::new("out")), bad).is_err(),
                "{:?}",
                bad
            );
        }
        assert_eq!(
            output_path(Some(Path::new("out")), b"boot").unwrap(),
            PathBuf::from("out/boot.img")
        );
    }
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    const BS: usize = 4096;

    fn pattern(seed: u8, n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8)
            .collect()
    }

    fn sha(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    struct TOp {
        ty: u32,
        data: Vec<u8>,
        exts: Vec<(u64, u64)>,
        sha: Option<[u8; 32]>,
    }

    fn op(ty: OpType, data: Vec<u8>, exts: &[(u64, u64)]) -> TOp {
        TOp {
            ty: ty as u32,
            sha: (!data.is_empty()).then(|| sha(&data)),
            data,
            exts: exts.to_vec(),
        }
    }

    struct TPart {
        name: &'static str,
        size: u64,
        hash: Option<[u8; 32]>,
        ops: Vec<TOp>,
    }

    /// Raw CrAU payload; blobs are laid out in operation order.
    fn build_payload(parts: &[TPart]) -> Vec<u8> {
        let mut blobs = Vec::new();
        let mut m = Vec::new();
        field_varint(3, BS as u64, &mut m);
        for p in parts {
            let mut pu = Vec::new();
            field_bytes(1, p.name.as_bytes(), &mut pu);
            let mut info = Vec::new();
            field_varint(1, p.size, &mut info);
            if let Some(h) = p.hash {
                field_bytes(2, &h, &mut info);
            }
            field_bytes(7, &info, &mut pu);
            for o in &p.ops {
                let mut ob = Vec::new();
                field_varint(1, o.ty as u64, &mut ob);
                if !o.data.is_empty() {
                    field_varint(2, blobs.len() as u64, &mut ob);
                    field_varint(3, o.data.len() as u64, &mut ob);
                    blobs.extend_from_slice(&o.data);
                }
                for &(start, num) in &o.exts {
                    let mut e = Vec::new();
                    field_varint(1, start, &mut e);
                    field_varint(2, num, &mut e);
                    field_bytes(6, &e, &mut ob);
                }
                if let Some(h) = o.sha {
                    field_bytes(8, &h, &mut ob);
                }
                field_bytes(8, &ob, &mut pu);
            }
            field_bytes(13, &pu, &mut m);
        }
        let mut v = b"CrAU".to_vec();
        v.extend_from_slice(&2u64.to_be_bytes());
        v.extend_from_slice(&(m.len() as u64).to_be_bytes());
        v.extend_from_slice(&3u32.to_be_bytes());
        v.extend_from_slice(&m);
        v.extend_from_slice(b"sig");
        v.extend_from_slice(&blobs);
        v
    }

    fn bz2(data: &[u8]) -> Vec<u8> {
        let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut w =
            lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6)).unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap()
    }

    /// The boot partition (8 blocks, one of each supported operation) and
    /// its expected image.
    fn boot_part() -> (TPart, Vec<u8>) {
        let b0 = pattern(1, BS);
        let b13 = pattern(2, 2 * BS);
        let b2 = pattern(3, BS);
        let b4 = pattern(4, BS);
        let b7 = pattern(5, 100);
        let ops = vec![
            op(OpType::Replace, b0.clone(), &[(0, 1)]),
            op(OpType::ReplaceBz, bz2(&b13), &[(1, 1), (3, 1)]),
            op(OpType::ReplaceXz, xz(&b2), &[(2, 1)]),
            op(
                OpType::Zstd,
                zstd::bulk::compress(&b4, 3).unwrap(),
                &[(4, 1)],
            ),
            op(OpType::Zero, Vec::new(), &[(5, 1)]),
            op(OpType::Discard, Vec::new(), &[(6, 1)]),
            op(OpType::Replace, b7.clone(), &[(7, 1)]),
        ];
        let mut img = Vec::new();
        for blk in [&b0[..], &b13[..BS], &b2, &b13[BS..], &b4] {
            img.extend_from_slice(blk);
        }
        img.resize(7 * BS, 0);
        img.extend_from_slice(&b7);
        img.resize(8 * BS, 0);
        let part = TPart {
            name: "boot",
            size: img.len() as u64,
            hash: Some(sha(&img)),
            ops,
        };
        (part, img)
    }

    fn vendor_part() -> (TPart, Vec<u8>) {
        let img = pattern(9, BS);
        let part = TPart {
            name: "vendor_boot",
            size: BS as u64,
            hash: Some(sha(&img)),
            ops: vec![op(OpType::Replace, img.clone(), &[(0, 1)])],
        };
        (part, img)
    }

    fn zip_of(payload: &[u8]) -> Vec<u8> {
        build_zip(
            &[
                Entry {
                    name: "META-INF/com/android/metadata",
                    data: b"ota-type=AB\n",
                    method: 0,
                },
                Entry {
                    name: "payload.bin",
                    data: payload,
                    method: 0,
                },
            ],
            false,
            b"",
        )
        .0
    }

    fn opts(source: &Path, parts: &str, out: Option<PathBuf>, verify: bool) -> DumpOpts {
        DumpOpts {
            source: source.to_str().unwrap().to_string(),
            partitions: Some(parts.to_string()),
            out_path: out,
            proxy_url: None,
            ca_cert_path: None,
            headers: Vec::new(),
            timeout_sec: 10,
            list_only: false,
            insecure: false,
            verify_hash: verify,
        }
    }

    fn write_src(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        p
    }

    fn err_string(r: Result<()>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn extracts_every_supported_op_from_raw_and_zip() {
        let dir = tempfile::tempdir().unwrap();
        let (boot, img) = boot_part();
        let raw = build_payload(&[boot]);
        for (name, bytes) in [("payload.bin", raw.clone()), ("ota.zip", zip_of(&raw))] {
            let src = write_src(dir.path(), name, &bytes);
            let out = dir.path().join(format!("{name}.boot.img"));
            dump(&opts(&src, "boot", Some(out.clone()), true)).unwrap();
            assert_eq!(fs::read(&out).unwrap(), img, "{name}");
            // Listing does not extract.
            let mut o = opts(&src, "boot", None, true);
            o.list_only = true;
            dump(&o).unwrap();
        }
    }

    #[test]
    fn blob_hash_mismatch_fails_even_without_verify() {
        let dir = tempfile::tempdir().unwrap();
        let (mut boot, _) = boot_part();
        boot.ops[2].sha = Some([0x11; 32]);
        let src = write_src(dir.path(), "p.bin", &build_payload(&[boot]));
        let out = dir.path().join("boot.img");
        let err = err_string(dump(&opts(&src, "boot", Some(out), false)));
        assert!(
            err.contains("operation data SHA-256 mismatch at offset"),
            "{err}"
        );
    }

    #[test]
    fn partition_hash_checked_unless_no_verify() {
        let dir = tempfile::tempdir().unwrap();
        let (mut boot, img) = boot_part();
        boot.hash = Some([0x22; 32]);
        let src = write_src(dir.path(), "p.bin", &build_payload(&[boot]));
        let out = dir.path().join("boot.img");
        let err = err_string(dump(&opts(&src, "boot", Some(out.clone()), true)));
        assert!(
            err.contains("partition boot final SHA-256 mismatch!"),
            "{err}"
        );
        fs::remove_file(&out).unwrap();
        dump(&opts(&src, "boot", Some(out.clone()), false)).unwrap();
        assert_eq!(fs::read(&out).unwrap(), img);
    }

    #[test]
    fn incremental_ops_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (ty, data) in [
            (OpType::SourceBsdiff, pattern(7, 64)),
            (OpType::SourceCopy, Vec::new()),
        ] {
            let part = TPart {
                name: "boot",
                size: BS as u64,
                hash: None,
                ops: vec![op(ty, data, &[(0, 1)])],
            };
            let src = write_src(dir.path(), "p.bin", &build_payload(&[part]));
            let out = dir.path().join("boot.img");
            let err = err_string(dump(&opts(&src, "", Some(out), true)));
            assert!(
                err.contains(&format!(
                    "unsupported payload operation type={} (differential OTA requires --diff?)",
                    ty as u32
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn all_partitions_to_created_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (boot, boot_img) = boot_part();
        let (vendor, vendor_img) = vendor_part();
        let src = write_src(dir.path(), "p.bin", &build_payload(&[boot, vendor]));
        let out = dir.path().join("a").join("b");
        dump(&opts(&src, "all", Some(out.clone()), true)).unwrap();
        assert_eq!(fs::read(out.join("boot.img")).unwrap(), boot_img);
        assert_eq!(fs::read(out.join("vendor_boot.img")).unwrap(), vendor_img);

        // One partition with a trailing separator, or an existing directory,
        // still means a directory.
        let slash = PathBuf::from(format!("{}/", dir.path().join("c").display()));
        dump(&opts(&src, "vendor_boot", Some(slash), true)).unwrap();
        assert_eq!(
            fs::read(dir.path().join("c").join("vendor_boot.img")).unwrap(),
            vendor_img
        );
        dump(&opts(&src, " boot ", Some(out.clone()), true)).unwrap();

        // An existing file cannot become the output directory.
        let file = write_src(dir.path(), "f", b"x");
        let err = err_string(dump(&opts(&src, "all", Some(file), true)));
        assert!(err.contains("failed to create output directory: "), "{err}");
    }

    #[test]
    fn partition_selection_and_paths() {
        let (boot, _) = boot_part();
        let (vendor, _) = vendor_part();
        let raw = build_payload(&[boot, vendor]);
        let p = open_payload(&mut super::super::source::MemSource(raw)).unwrap();
        let names = |spec: Option<&str>| -> Vec<Vec<u8>> {
            select_partitions(&p, spec)
                .unwrap()
                .iter()
                .map(|pt| pt.name.clone())
                .collect()
        };
        assert_eq!(names(None), [b"boot".to_vec()]);
        assert_eq!(names(Some("")), [b"boot".to_vec()]);
        assert_eq!(
            names(Some(" vendor_boot ,, boot,boot,")),
            [b"vendor_boot".to_vec(), b"boot".to_vec(), b"boot".to_vec()]
        );
        assert_eq!(names(Some("all")).len(), 2);
        let err = select_partitions(&p, Some("boot, nope"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("partition 'nope' not found in payload manifest"),
            "{err}"
        );
        assert!(select_partitions(&p, Some(" all")).is_err());
        assert!(select_partitions(&p, Some(" , ")).is_err());

        assert_eq!(
            output_path(None, b"boot").unwrap(),
            PathBuf::from("boot.img")
        );
        assert_eq!(
            output_path(Some(Path::new("out")), b"boot").unwrap(),
            PathBuf::from("out/boot.img")
        );
    }

    #[test]
    fn unknown_partition_fails_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let (boot, _) = boot_part();
        let src = write_src(dir.path(), "p.bin", &build_payload(&[boot]));
        let out = dir.path().join("o");
        let err = err_string(dump(&opts(&src, "system", Some(out.clone()), true)));
        assert!(
            err.contains("partition 'system' not found in payload manifest"),
            "{err}"
        );
        assert!(!out.exists());
    }

    #[test]
    fn batches_contiguous_blobs_up_to_8_mib() {
        let mib = 1024 * 1024;
        let mk = |ty: OpType, off: u64, len: u64| InstallOp {
            op_type: ty as u32,
            data_offset: off,
            data_length: len,
            ..Default::default()
        };
        let ops = vec![
            mk(OpType::Replace, 0, 3 * mib),
            mk(OpType::ReplaceXz, 3 * mib, 3 * mib),
            mk(OpType::Zstd, 6 * mib, 3 * mib),
            mk(OpType::Replace, 9 * mib, 1),
            mk(OpType::Replace, 20 * mib, 1),
            mk(OpType::Zero, 20 * mib + 1, 0),
            mk(OpType::Replace, 20 * mib + 1, 1),
        ];
        assert_eq!(next_batch(&ops, 0), (2, 0, 6 * mib));
        assert_eq!(next_batch(&ops, 2), (4, 6 * mib, 3 * mib + 1));
        assert_eq!(next_batch(&ops, 4), (5, 20 * mib, 1));
        assert_eq!(next_batch(&ops, 6), (7, 20 * mib + 1, 1));
    }

    /// Minimal HTTP/1.1 server answering HEAD and single-range GETs.
    fn serve(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let body = Arc::new(body);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let body = Arc::clone(&body);
                thread::spawn(move || {
                    let mut r = BufReader::new(stream);
                    loop {
                        let mut head = Vec::new();
                        loop {
                            let mut line = String::new();
                            if r.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            head.push(line);
                        }
                        let n = body.len();
                        let range = head.iter().find_map(|l| {
                            let v = l.strip_prefix("Range: bytes=")?.trim();
                            let (a, b) = v.split_once('-')?;
                            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                        });
                        let w = r.get_mut();
                        let res = if head[0].starts_with("HEAD ") {
                            w.write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nAccept-Ranges: bytes\r\n\r\n"
                                )
                                .as_bytes(),
                            )
                        } else if let Some((a, b)) = range.filter(|&(a, b)| a <= b && b < n) {
                            w.write_all(
                                format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {a}-{b}/{n}\r\nContent-Length: {}\r\n\r\n",
                                    b - a + 1
                                )
                                .as_bytes(),
                            )
                            .and_then(|()| w.write_all(&body[a..=b]))
                        } else {
                            w.write_all(
                                b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n",
                            )
                        };
                        if res.and_then(|()| w.flush()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn extracts_over_loopback_http() {
        // Keep a configured proxy from intercepting loopback traffic.
        std::env::set_var("NO_PROXY", "127.0.0.1");
        std::env::set_var("no_proxy", "127.0.0.1");
        let dir = tempfile::tempdir().unwrap();
        let (boot, img) = boot_part();
        let (vendor, vendor_img) = vendor_part();
        let addr = serve(zip_of(&build_payload(&[boot, vendor])));
        let out = dir.path().join("boot.img");
        let mut o = opts(Path::new("x"), "boot", Some(out.clone()), true);
        o.source = format!("HTTP://{addr}/ota.zip");
        o.headers = vec!["X-Test: 1".to_string()];
        dump(&o).unwrap();
        assert_eq!(fs::read(&out).unwrap(), img);

        o.partitions = Some("vendor_boot".to_string());
        o.out_path = Some(dir.path().join("v"));
        dump(&o).unwrap();
        assert_eq!(fs::read(dir.path().join("v")).unwrap(), vendor_img);
    }

    #[test]
    fn http_source_detection() {
        for s in ["http://a", "HTTPS://a", "HtTp://"] {
            assert!(is_http_source(s), "{s}");
        }
        for s in ["", "http:/a", "ftp://a", "./http://a", "https:"] {
            assert!(!is_http_source(s), "{s}");
        }
    }
}
