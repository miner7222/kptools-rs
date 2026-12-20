//! Minimal protobuf wire decoder for the `update_metadata.proto` fields
//! the OTA dumper needs. Unknown fields are skipped.

use kptools_base::Result;

use super::payload_err;

pub const SHA256_SIZE: usize = 32;

/// `InstallOperation.Type` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OpType {
    Replace = 0,
    ReplaceBz = 1,
    Move = 2,
    Bsdiff = 3,
    SourceCopy = 4,
    SourceBsdiff = 5,
    Zero = 6,
    Discard = 7,
    ReplaceXz = 8,
    Puffdiff = 9,
    BrotliBsdiff = 10,
    Zucchini = 11,
    Lz4diffBsdiff = 12,
    Lz4diffPuffdiff = 13,
    Zstd = 14,
}

impl OpType {
    pub fn from_raw(v: u32) -> Option<Self> {
        use OpType::*;
        Some(match v {
            0 => Replace,
            1 => ReplaceBz,
            2 => Move,
            3 => Bsdiff,
            4 => SourceCopy,
            5 => SourceBsdiff,
            6 => Zero,
            7 => Discard,
            8 => ReplaceXz,
            9 => Puffdiff,
            10 => BrotliBsdiff,
            11 => Zucchini,
            12 => Lz4diffBsdiff,
            13 => Lz4diffPuffdiff,
            14 => Zstd,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallOp {
    /// Raw type value; see [`OpType::from_raw`].
    pub op_type: u32,
    pub data_offset: u64,
    pub data_length: u64,
    pub data_sha256: Option<[u8; SHA256_SIZE]>,
    pub dst_extents: Vec<Extent>,
    /// Sum of `dst_extents[].num_blocks` (wrapping, as upstream).
    pub total_dst_blocks: u64,
}

impl InstallOp {
    pub fn kind(&self) -> Option<OpType> {
        OpType::from_raw(self.op_type)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionUpdate {
    /// Raw name bytes up to the first NUL.
    pub name: Vec<u8>,
    pub new_size: u64,
    pub new_hash: Option<[u8; SHA256_SIZE]>,
    pub operations: Vec<InstallOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub block_size: u32,
    pub minor_version: u32,
    /// Raw bytes up to the first NUL.
    pub security_patch_level: Option<Vec<u8>>,
    pub partitions: Vec<PartitionUpdate>,
}

struct Pb<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Pb<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Up to ten bytes; bits beyond 64 are dropped like upstream.
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        while !self.at_end() {
            let b = self.buf[self.pos];
            self.pos += 1;
            if shift >= 64 {
                return None;
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
        }
        None
    }

    fn len_slice(&mut self) -> Option<&'a [u8]> {
        let len = self.varint()?;
        if len > self.remaining() as u64 {
            return None;
        }
        let start = self.pos;
        self.pos += len as usize;
        Some(&self.buf[start..self.pos])
    }

    fn skip_bytes(&mut self, n: usize) -> Option<()> {
        if self.remaining() < n {
            return None;
        }
        self.pos += n;
        Some(())
    }

    fn skip(&mut self, wire_type: u32) -> Option<()> {
        match wire_type {
            0 => self.varint().map(|_| ()),
            1 => self.skip_bytes(8),
            2 => self.len_slice().map(|_| ()),
            5 => self.skip_bytes(4),
            _ => None,
        }
    }

    /// Returns `(field_number, wire_type)`; the field number is truncated to
    /// 32 bits like upstream.
    fn tag(&mut self) -> Option<(u32, u32)> {
        let tag = self.varint()?;
        Some(((tag >> 3) as u32, (tag & 7) as u32))
    }
}

/// Bytes up to the first NUL, as upstream handles them as C strings.
fn c_string(bytes: &[u8]) -> Vec<u8> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end].to_vec()
}

/// Appends like upstream's growing realloc: an allocation failure is a
/// parse error instead of an abort.
fn push<T>(v: &mut Vec<T>, item: T) -> Option<()> {
    v.try_reserve(1).ok()?;
    v.push(item);
    Some(())
}

fn sha256_of(bytes: &[u8]) -> Option<[u8; SHA256_SIZE]> {
    bytes.try_into().ok()
}

fn parse_extent(buf: &[u8]) -> Option<Extent> {
    let mut s = Pb::new(buf);
    let mut ext = Extent::default();
    while !s.at_end() {
        match s.tag()? {
            (1, 0) => ext.start_block = s.varint()?,
            (2, 0) => ext.num_blocks = s.varint()?,
            (_, w) => s.skip(w)?,
        }
    }
    Some(ext)
}

fn parse_install_op(buf: &[u8]) -> Option<InstallOp> {
    let mut s = Pb::new(buf);
    let mut op = InstallOp::default();
    while !s.at_end() {
        match s.tag()? {
            (1, 0) => op.op_type = s.varint()? as u32,
            (2, 0) => op.data_offset = s.varint()?,
            (3, 0) => op.data_length = s.varint()?,
            (6, 2) => {
                let ext = parse_extent(s.len_slice()?)?;
                op.total_dst_blocks = op.total_dst_blocks.wrapping_add(ext.num_blocks);
                push(&mut op.dst_extents, ext)?;
            }
            (8, 2) => {
                if let Some(h) = sha256_of(s.len_slice()?) {
                    op.data_sha256 = Some(h);
                }
            }
            (_, w) => s.skip(w)?,
        }
    }
    Some(op)
}

fn parse_partition_info(
    buf: &[u8],
    size: &mut u64,
    hash: &mut Option<[u8; SHA256_SIZE]>,
) -> Option<()> {
    let mut s = Pb::new(buf);
    while !s.at_end() {
        match s.tag()? {
            (1, 0) => *size = s.varint()?,
            (2, 2) => {
                if let Some(h) = sha256_of(s.len_slice()?) {
                    *hash = Some(h);
                }
            }
            (_, w) => s.skip(w)?,
        }
    }
    Some(())
}

fn parse_partition_update(buf: &[u8]) -> Option<PartitionUpdate> {
    let mut s = Pb::new(buf);
    let mut name = None;
    let mut part = PartitionUpdate::default();
    while !s.at_end() {
        match s.tag()? {
            (1, 2) => name = Some(c_string(s.len_slice()?)),
            (7, 2) => parse_partition_info(s.len_slice()?, &mut part.new_size, &mut part.new_hash)?,
            (8, 2) => push(&mut part.operations, parse_install_op(s.len_slice()?)?)?,
            (_, w) => s.skip(w)?,
        }
    }
    part.name = name?;
    Some(part)
}

fn parse_manifest_inner(buf: &[u8]) -> Option<Manifest> {
    let mut s = Pb::new(buf);
    let mut m = Manifest {
        block_size: 4096,
        minor_version: 0,
        security_patch_level: None,
        partitions: Vec::new(),
    };
    while !s.at_end() {
        match s.tag()? {
            (3, 0) => m.block_size = s.varint()? as u32,
            (12, 0) => m.minor_version = s.varint()? as u32,
            (13, 2) => push(&mut m.partitions, parse_partition_update(s.len_slice()?)?)?,
            (18, 2) => m.security_patch_level = Some(c_string(s.len_slice()?)),
            (_, w) => s.skip(w)?,
        }
    }
    Some(m)
}

/// Decodes a `DeltaArchiveManifest`.
pub fn parse_manifest(buf: &[u8]) -> Result<Manifest> {
    parse_manifest_inner(buf)
        .ok_or_else(|| payload_err("failed to parse DeltaArchiveManifest protobuf"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn tag(field: u64, wire_type: u64, out: &mut Vec<u8>) {
        varint((field << 3) | wire_type, out);
    }

    #[test]
    fn varint_limits() {
        // Ten bytes are accepted; the eleventh is rejected.
        let mut ten = vec![0xffu8; 9];
        ten.push(0x01);
        assert_eq!(Pb::new(&ten).varint(), Some(u64::MAX));
        let mut eleven = vec![0x80u8; 10];
        eleven.push(0x00);
        assert_eq!(Pb::new(&eleven).varint(), None);
        assert_eq!(Pb::new(&[0x80, 0x80]).varint(), None);
        let mut enc = Vec::new();
        varint(300, &mut enc);
        assert_eq!(Pb::new(&enc).varint(), Some(300));
    }

    #[test]
    fn skips_unknown_fields_and_rejects_groups() {
        // field 99 varint, field 100 fixed64, field 101 fixed32, field 102 bytes
        let mut b = Vec::new();
        tag(99, 0, &mut b);
        varint(12345, &mut b);
        tag(100, 1, &mut b);
        b.extend_from_slice(&[0; 8]);
        tag(101, 5, &mut b);
        b.extend_from_slice(&[0; 4]);
        tag(102, 2, &mut b);
        b.extend_from_slice(&[3, 1, 2, 3]);
        tag(3, 0, &mut b);
        varint(512, &mut b);
        let m = parse_manifest(&b).unwrap();
        assert_eq!(m.block_size, 512);
        assert!(m.partitions.is_empty());

        for wt in [3u64, 4, 6, 7] {
            let mut g = Vec::new();
            tag(50, wt, &mut g);
            assert!(parse_manifest(&g).is_err(), "wire type {wt}");
        }
        // Truncated fixed64 and oversized length.
        assert!(parse_manifest(&[0xa1, 0x06, 0, 0]).is_err());
        assert!(parse_manifest(&[0x6a, 0x05, 0x0a]).is_err());
    }

    #[test]
    fn partition_requires_name_and_keeps_only_32_byte_hashes() {
        // PartitionUpdate without name
        let mut part = Vec::new();
        tag(7, 2, &mut part);
        part.extend_from_slice(&[2, 0x08, 0x10]);
        let mut m = Vec::new();
        tag(13, 2, &mut m);
        varint(part.len() as u64, &mut m);
        m.extend_from_slice(&part);
        let err = parse_manifest(&m).unwrap_err().to_string();
        assert!(
            err.contains("failed to parse DeltaArchiveManifest protobuf"),
            "{err}"
        );

        // Named partition, 31-byte hash ignored, op with short sha ignored.
        let mut info = Vec::new();
        tag(1, 0, &mut info);
        varint(4096, &mut info);
        tag(2, 2, &mut info);
        varint(31, &mut info);
        info.extend_from_slice(&[0x11; 31]);
        let mut op = Vec::new();
        tag(1, 0, &mut op);
        varint(0x1_0000_0008, &mut op); // truncated to 8 like upstream
        tag(8, 2, &mut op);
        varint(1, &mut op);
        op.push(0);
        let mut part = Vec::new();
        tag(1, 2, &mut part);
        part.extend_from_slice(&[4, b'b', b'o', 0, b't']);
        tag(7, 2, &mut part);
        varint(info.len() as u64, &mut part);
        part.extend_from_slice(&info);
        tag(8, 2, &mut part);
        varint(op.len() as u64, &mut part);
        part.extend_from_slice(&op);
        let mut m = Vec::new();
        tag(13, 2, &mut m);
        varint(part.len() as u64, &mut m);
        m.extend_from_slice(&part);
        let m = parse_manifest(&m).unwrap();
        let p = &m.partitions[0];
        assert_eq!(p.name, b"bo");
        assert_eq!(p.new_size, 4096);
        assert_eq!(p.new_hash, None);
        assert_eq!(p.operations[0].op_type, 8);
        assert_eq!(p.operations[0].kind(), Some(OpType::ReplaceXz));
        assert_eq!(p.operations[0].data_sha256, None);
    }

    #[test]
    fn op_type_values() {
        assert_eq!(OpType::from_raw(0), Some(OpType::Replace));
        assert_eq!(OpType::from_raw(14), Some(OpType::Zstd));
        assert_eq!(OpType::from_raw(15), None);
        assert_eq!(OpType::Lz4diffPuffdiff as u32, 13);
    }
}
