//! Random-access byte sources for OTA payload reading.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use kptools_base::{Error, Result};

use super::payload_err;

/// Random-access byte source (local file or HTTP Range client).
pub trait RangeSource {
    /// Total size of the source in bytes.
    fn size(&self) -> u64;
    /// Reads exactly `buf.len()` bytes at `offset`, or fails.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
    /// Bytes transferred over the network so far, for progress output.
    fn transferred(&self) -> u64 {
        0
    }
}

/// Reads `buf.len()` bytes at `offset`, rejecting ranges outside the source.
///
/// Empty reads always succeed, matching upstream `reader_read`.
pub fn read_range(src: &mut dyn RangeSource, offset: u64, buf: &mut [u8]) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    check_range(src.size(), offset, buf.len() as u64)?;
    src.read_at(offset, buf)
}

/// Fails unless `[offset, offset + len)` lies inside a source of `size` bytes.
pub(crate) fn check_range(size: u64, offset: u64, len: u64) -> Result<()> {
    if len != 0 && (offset >= size || len > size - offset) {
        return Err(payload_err(format!(
            "read out of range at {offset} (+{len}), source size {size}"
        )));
    }
    Ok(())
}

/// Local file source.
#[derive(Debug)]
pub struct FileSource {
    file: File,
    size: u64,
}

impl FileSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut file = File::open(path).map_err(|e| {
            Error::Io(io::Error::new(
                e.kind(),
                format!("open input failed: {} ({e})", path.display()),
            ))
        })?;
        let size = file.seek(SeekFrom::End(0))?;
        if size == 0 {
            return Err(payload_err(format!(
                "empty or unreadable input file: {}",
                path.display()
            )));
        }
        Ok(Self { file, size })
    }
}

impl RangeSource for FileSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        check_range(self.size, offset, buf.len() as u64)?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) struct MemSource(pub Vec<u8>);

#[cfg(test)]
impl RangeSource for MemSource {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(self.size(), offset, buf.len() as u64)?;
        let start = offset as usize;
        buf.copy_from_slice(&self.0[start..start + buf.len()]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn file_source_reads_exact_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("src.bin");
        std::fs::File::create(&path)
            .unwrap()
            .write_all(b"0123456789")
            .unwrap();
        let mut src = FileSource::open(&path).unwrap();
        assert_eq!(src.size(), 10);
        let mut buf = [0u8; 4];
        read_range(&mut src, 3, &mut buf).unwrap();
        assert_eq!(&buf, b"3456");
        assert!(read_range(&mut src, 7, &mut buf).is_err());
        assert!(read_range(&mut src, 10, &mut [0u8; 1]).is_err());
        assert!(read_range(&mut src, u64::MAX, &mut buf).is_err());
        read_range(&mut src, 99, &mut []).unwrap();
        assert_eq!(src.transferred(), 0);
    }

    #[test]
    fn file_source_rejects_empty_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.bin");
        std::fs::File::create(&empty).unwrap();
        let err = FileSource::open(&empty).unwrap_err().to_string();
        assert!(err.contains("empty or unreadable input file"), "{err}");
        let err = FileSource::open(dir.path().join("missing.bin"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("open input failed"), "{err}");
    }
}
