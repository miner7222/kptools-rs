//! x86_64 bzImage loader/repacker and KernelPatch payload injector.
//!
//! Port of upstream `tools/x86_64.{c,h}`.
//! Compression stays in-process through `flate2`, with `zopfli` as the
//! stronger fallback; unlike upstream we never shell out to `gzip` or `7z`.

use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::path::Path;

use flate2::{Compression, GzBuilder};
use kptools_base::{
    io::{read_file, write_file},
    logi, logw, Error, Result,
};

use crate::kallsym::{analyze_kallsym_info, get_symbol_offset, ArchType, Kallsym};
use crate::preset::{
    Preset, SetupPreset, CONFIG_FLAG_X86_64, HDR_BACKUP_SIZE, KP_MAGIC, KP_X86_ENTRY_OFFSET,
    MAGIC_LEN,
};

const X86_BOOT_FLAG_OFFSET: usize = 0x1fe;
const X86_SETUP_SECTS_OFFSET: usize = 0x1f1;
const X86_HEADER_MAGIC_OFFSET: usize = 0x202;
const X86_PAYLOAD_OFFSET_OFFSET: usize = 0x248;
const X86_PAYLOAD_LENGTH_OFFSET: usize = 0x24c;
const X86_SYSSIZE_OFFSET: usize = 0x1f4;
const CALL_PATCH_SIZE: usize = 5;
const TRAMPOLINE_SIZE: usize = 16;
/// Space reserved behind the blob for its .bss and intra-payload gaps: the blob
/// is NOBITS beyond .kp.data, so the relay must not land on it.
const X86_PAYLOAD_RESERVE: u64 = 0x8000;
const X86_KPIMG_MAX_SIZE: u64 = X86_PAYLOAD_RESERVE - 0x4800;
/// Zopfli iteration counts, weakest first (see `fit_x86_payload`).
const ZOPFLI_ITERATIONS: [u64; 3] = [1, 3, 5];

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const EM_X86_64: u16 = 62;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
const SHF_ALLOC: u64 = 2;
const SHT_NOBITS: u32 = 8;

#[derive(Default, Debug)]
pub struct X86Bzimage {
    pub bzimage: Vec<u8>,
    pub payload_start: usize,
    pub payload_size: usize,
    pub elf: Vec<u8>,
    pub flat: Vec<u8>,
    pub phys_base: u64,
    pub virt_base: u64,
    pub suffix_payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct ProgramHeader {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

fn get_le16(data: &[u8], off: usize) -> Result<u16> {
    let bytes = data
        .get(off..off + 2)
        .ok_or_else(|| Error::bad_kernel("truncated x86 image"))?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn get_le32(data: &[u8], off: usize) -> Result<u32> {
    let bytes = data
        .get(off..off + 4)
        .ok_or_else(|| Error::bad_kernel("truncated x86 image"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn get_le64(data: &[u8], off: usize) -> Result<u64> {
    let bytes = data
        .get(off..off + 8)
        .ok_or_else(|| Error::bad_kernel("truncated ELF"))?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn put_le32(data: &mut [u8], off: usize, value: u32) -> Result<()> {
    let dst = data
        .get_mut(off..off + 4)
        .ok_or_else(|| Error::bad_kernel("truncated x86 image"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_rel32(dst: &mut [u8], opcode: u8, source: u64, target: u64) -> Result<()> {
    if dst.len() < 5 {
        return Err(Error::bad_kernel("short rel32 patch site"));
    }
    let displacement = target as i128 - (source as i128 + 5);
    if displacement < i32::MIN as i128 || displacement > i32::MAX as i128 {
        return Err(Error::bad_kernel("x86 trampoline is outside rel32 range"));
    }
    dst[0] = opcode;
    dst[1..5].copy_from_slice(&(displacement as i32).to_le_bytes());
    Ok(())
}

pub fn is_x86_bzimage(data: &[u8]) -> bool {
    data.len() > X86_PAYLOAD_LENGTH_OFFSET + 4
        && get_le16(data, X86_BOOT_FLAG_OFFSET).ok() == Some(0xaa55)
        && data.get(X86_HEADER_MAGIC_OFFSET..X86_HEADER_MAGIC_OFFSET + 4) == Some(b"HdrS")
}

fn gzip_decompress(src: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::GzDecoder::new(src);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| Error::decompress(format!("decompress x86 payload failed: {e}")))?;
    Ok(out)
}

fn gzip_compress(src: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::best());
    encoder
        .write_all(src)
        .map_err(|e| Error::compress(format!("compress x86 payload failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| Error::compress(format!("finish x86 gzip failed: {e}")))
}

fn zopfli_gzip_compress(src: &[u8], iterations: u64) -> Result<Vec<u8>> {
    let iteration_count = NonZeroU64::new(iterations)
        .ok_or_else(|| Error::invalid_arg("zopfli iteration count must be non-zero"))?;
    let options = zopfli::Options {
        iteration_count,
        ..Default::default()
    };
    let mut out = Vec::new();
    zopfli::compress(options, zopfli::Format::Gzip, src, &mut out)
        .map_err(|e| Error::compress(format!("zopfli x86 payload failed: {e}")))?;
    Ok(out)
}

fn parse_program_headers(elf: &[u8]) -> Result<Vec<ProgramHeader>> {
    if elf.len() < ELF64_EHDR_SIZE
        || &elf[..4] != b"\x7fELF"
        || elf[4] != ELFCLASS64
        || elf[5] != ELFDATA2LSB
    {
        return Err(Error::bad_kernel(
            "x86 payload is not a little-endian ELF64 image",
        ));
    }
    if get_le16(elf, 18)? != EM_X86_64 {
        return Err(Error::bad_kernel(
            "x86 payload ELF machine is not EM_X86_64",
        ));
    }
    let phoff = get_le64(elf, 32)? as usize;
    let phentsize = get_le16(elf, 54)? as usize;
    let phnum = get_le16(elf, 56)? as usize;
    if phentsize != ELF64_PHDR_SIZE
        || phoff > elf.len()
        || phnum
            .checked_mul(phentsize)
            .and_then(|n| phoff.checked_add(n))
            .is_none_or(|end| end > elf.len())
    {
        return Err(Error::bad_kernel("invalid ELF64 program header table"));
    }
    let mut out = Vec::with_capacity(phnum);
    for index in 0..phnum {
        let p = phoff + index * phentsize;
        out.push(ProgramHeader {
            p_type: get_le32(elf, p)?,
            p_flags: get_le32(elf, p + 4)?,
            p_offset: get_le64(elf, p + 8)?,
            p_vaddr: get_le64(elf, p + 16)?,
            p_paddr: get_le64(elf, p + 24)?,
            p_filesz: get_le64(elf, p + 32)?,
            p_memsz: get_le64(elf, p + 40)?,
        });
    }
    Ok(out)
}

fn map_elf_load_segments(image: &mut X86Bzimage) -> Result<()> {
    let phdrs = parse_program_headers(&image.elf)?;
    let mut phys_base = u64::MAX;
    let mut phys_end = 0u64;
    let mut virt_base = 0u64;
    for ph in &phdrs {
        if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
            continue;
        }
        let file_end = ph
            .p_offset
            .checked_add(ph.p_filesz)
            .ok_or_else(|| Error::overflow("ELF segment file range"))?;
        if file_end > image.elf.len() as u64 {
            return Err(Error::bad_kernel("ELF PT_LOAD exceeds payload"));
        }
        if ph.p_paddr < phys_base {
            phys_base = ph.p_paddr;
            virt_base = ph.p_vaddr;
        }
        let span = ph.p_memsz.max(ph.p_filesz);
        phys_end = phys_end.max(
            ph.p_paddr
                .checked_add(span)
                .ok_or_else(|| Error::overflow("ELF physical range"))?,
        );
    }
    if phys_base == u64::MAX || phys_end <= phys_base || phys_end - phys_base > usize::MAX as u64 {
        return Err(Error::bad_kernel("invalid x86 ELF load span"));
    }
    let mut flat = vec![0u8; (phys_end - phys_base) as usize];
    for ph in &phdrs {
        if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
            continue;
        }
        let dst = (ph.p_paddr - phys_base) as usize;
        let len = ph.p_filesz as usize;
        let src = ph.p_offset as usize;
        if dst.checked_add(len).is_none_or(|end| end > flat.len()) {
            return Err(Error::bad_kernel("ELF flat copy exceeds image"));
        }
        flat[dst..dst + len].copy_from_slice(&image.elf[src..src + len]);
    }
    image.flat = flat;
    image.phys_base = phys_base;
    image.virt_base = virt_base;
    logi!(
        "x86 bzImage payload: 0x{:x}+0x{:x}, ELF: 0x{:x}, flat: 0x{:x}, phys: 0x{:x}, virt: 0x{:x}",
        image.payload_start,
        image.payload_size,
        image.elf.len(),
        image.flat.len(),
        image.phys_base,
        image.virt_base
    );
    Ok(())
}

pub fn load_x86_bzimage(path: &Path) -> Result<X86Bzimage> {
    let bzimage = read_file(path)?;
    if !is_x86_bzimage(&bzimage) {
        return Err(Error::bad_kernel("not an x86 bzImage"));
    }
    let setup_sects = match bzimage[X86_SETUP_SECTS_OFFSET] {
        0 => 4usize,
        n => n as usize,
    };
    let protected_start = (setup_sects + 1) * 512;
    let payload_offset = get_le32(&bzimage, X86_PAYLOAD_OFFSET_OFFSET)? as usize;
    let payload_size = get_le32(&bzimage, X86_PAYLOAD_LENGTH_OFFSET)? as usize;
    let payload_start = protected_start
        .checked_add(payload_offset)
        .ok_or_else(|| Error::overflow("x86 payload offset"))?;
    if payload_start
        .checked_add(payload_size)
        .is_none_or(|end| end > bzimage.len())
    {
        return Err(Error::bad_kernel("x86 payload exceeds bzImage"));
    }
    let elf = gzip_decompress(&bzimage[payload_start..payload_start + payload_size])?;
    let mut image = X86Bzimage {
        bzimage,
        payload_start,
        payload_size,
        elf,
        ..Default::default()
    };
    map_elf_load_segments(&mut image)?;
    Ok(image)
}

pub fn sync_x86_flat_to_elf(image: &mut X86Bzimage) -> Result<()> {
    for ph in parse_program_headers(&image.elf)? {
        if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
            continue;
        }
        if ph.p_paddr < image.phys_base {
            return Err(Error::bad_kernel("ELF segment precedes physical base"));
        }
        let src = (ph.p_paddr - image.phys_base) as usize;
        let dst = ph.p_offset as usize;
        let len = ph.p_filesz as usize;
        if src
            .checked_add(len)
            .is_none_or(|end| end > image.flat.len())
            || dst.checked_add(len).is_none_or(|end| end > image.elf.len())
        {
            return Err(Error::bad_kernel("x86 sync range exceeds image"));
        }
        image.elf[dst..dst + len].copy_from_slice(&image.flat[src..src + len]);
    }
    Ok(())
}

fn flat_offset_to_va(image: &X86Bzimage, flat_offset: u64) -> Result<u64> {
    for ph in parse_program_headers(&image.elf)? {
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 || ph.p_paddr < image.phys_base {
            continue;
        }
        let segment_offset = ph.p_paddr - image.phys_base;
        if flat_offset >= segment_offset && flat_offset - segment_offset < ph.p_memsz {
            return Ok(ph.p_vaddr + (flat_offset - segment_offset));
        }
    }
    Err(Error::bad_kernel(
        "cannot map x86 flat offset to virtual address",
    ))
}

fn flat_offset_section_name(image: &X86Bzimage, flat_offset: u64) -> &str {
    let Ok(va) = flat_offset_to_va(image, flat_offset) else {
        return "<unknown>";
    };
    let Ok(shoff) = get_le64(&image.elf, 40).and_then(|v| {
        usize::try_from(v).map_err(|_| Error::bad_kernel("ELF section table offset overflow"))
    }) else {
        return "<unknown>";
    };
    let (Ok(shentsize), Ok(shnum), Ok(shstrndx)) = (
        get_le16(&image.elf, 58).map(usize::from),
        get_le16(&image.elf, 60).map(usize::from),
        get_le16(&image.elf, 62).map(usize::from),
    ) else {
        return "<unknown>";
    };
    if shoff == 0
        || shentsize != ELF64_SHDR_SIZE
        || shstrndx >= shnum
        || shoff > image.elf.len()
        || shnum
            .checked_mul(ELF64_SHDR_SIZE)
            .is_none_or(|size| size > image.elf.len() - shoff)
    {
        return "<unknown>";
    }

    let strtab = shoff + shstrndx * ELF64_SHDR_SIZE;
    let (Ok(names_offset), Ok(names_size)) = (
        get_le64(&image.elf, strtab + 24).and_then(|v| {
            usize::try_from(v).map_err(|_| Error::bad_kernel("ELF string table offset overflow"))
        }),
        get_le64(&image.elf, strtab + 32).and_then(|v| {
            usize::try_from(v).map_err(|_| Error::bad_kernel("ELF string table size overflow"))
        }),
    ) else {
        return "<unknown>";
    };
    if names_offset > image.elf.len() || names_size > image.elf.len() - names_offset {
        return "<unknown>";
    }
    let names = &image.elf[names_offset..names_offset + names_size];

    for index in 0..shnum {
        let sh = shoff + index * ELF64_SHDR_SIZE;
        let (Ok(name), Ok(flags), Ok(addr), Ok(size)) = (
            get_le32(&image.elf, sh).map(|v| v as usize),
            get_le64(&image.elf, sh + 8),
            get_le64(&image.elf, sh + 16),
            get_le64(&image.elf, sh + 32),
        ) else {
            return "<unknown>";
        };
        if flags & SHF_ALLOC == 0
            || size == 0
            || va < addr
            || va - addr >= size
            || name >= names.len()
        {
            continue;
        }
        let end = names[name..]
            .iter()
            .position(|&byte| byte == 0)
            .map_or(names.len(), |len| name + len);
        return std::str::from_utf8(&names[name..end]).unwrap_or("<unknown>");
    }
    "<gap>"
}

fn flat_range_ok(image: &X86Bzimage, offset: u64, size: u64) -> bool {
    offset <= image.flat.len() as u64 && size <= image.flat.len() as u64 - offset
}

struct SectionHeader<'a> {
    /// `None` when `sh_name` lies outside the section name table.
    name: Option<&'a [u8]>,
    sh_type: u32,
    flags: u64,
    addr: u64,
    size: u64,
}

fn parse_section_headers(elf: &[u8]) -> Option<Vec<SectionHeader<'_>>> {
    let shoff = usize::try_from(get_le64(elf, 40).ok()?).ok()?;
    let shentsize = usize::from(get_le16(elf, 58).ok()?);
    let shnum = usize::from(get_le16(elf, 60).ok()?);
    let shstrndx = usize::from(get_le16(elf, 62).ok()?);
    if shoff == 0
        || shentsize != ELF64_SHDR_SIZE
        || shstrndx >= shnum
        || shoff > elf.len()
        || shnum.checked_mul(ELF64_SHDR_SIZE)? > elf.len() - shoff
    {
        return None;
    }
    let strtab = shoff + shstrndx * ELF64_SHDR_SIZE;
    let names_offset = usize::try_from(get_le64(elf, strtab + 24).ok()?).ok()?;
    let names_size = usize::try_from(get_le64(elf, strtab + 32).ok()?).ok()?;
    if names_offset > elf.len() || names_size > elf.len() - names_offset {
        return None;
    }
    let names = &elf[names_offset..names_offset + names_size];

    let mut out = Vec::with_capacity(shnum);
    for index in 0..shnum {
        let sh = shoff + index * ELF64_SHDR_SIZE;
        let name_offset = get_le32(elf, sh).ok()? as usize;
        let name = (name_offset < names.len()).then(|| {
            let tail = &names[name_offset..];
            let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            &tail[..len]
        });
        out.push(SectionHeader {
            name,
            sh_type: get_le32(elf, sh + 4).ok()?,
            flags: get_le64(elf, sh + 8).ok()?,
            addr: get_le64(elf, sh + 16).ok()?,
            size: get_le64(elf, sh + 32).ok()?,
        });
    }
    Some(out)
}

fn is_init_section_name(name: &[u8]) -> bool {
    name.starts_with(b".init") || name.starts_with(b".exit")
}

/// Payload placement.
///
/// The blob has to live in memory that is mapped executable, has file
/// contents, is not part of a live section and is never reclaimed. Every
/// allocated section with contents counts as occupied (init sections
/// included), a gap inside the `[__init_begin, __init_end)` span that
/// `free_initmem()` releases is rejected even where no section covers it, and
/// the largest surviving gap that fits wins. `start_kernel` itself lives in
/// `.init.text`, so the blob must go into a different, permanent segment.
///
/// Returns the flat offset and size of the chosen gap.
fn find_x86_payload_gap(image: &X86Bzimage, need: u64) -> Option<(u64, u64)> {
    let phdrs = parse_program_headers(&image.elf).ok()?;
    let shdrs = parse_section_headers(&image.elf)?;

    // Span that free_initmem() releases.
    let mut init_lo = u64::MAX;
    let mut init_hi = 0u64;
    for sh in &shdrs {
        let Some(name) = sh.name else { continue };
        if sh.flags & SHF_ALLOC == 0 || !is_init_section_name(name) || sh.size == 0 {
            continue;
        }
        init_lo = init_lo.min(sh.addr);
        init_hi = init_hi.max(sh.addr.wrapping_add(sh.size));
    }
    let has_init_span = init_hi > init_lo;

    let occupied: Vec<&SectionHeader<'_>> = shdrs
        .iter()
        .filter(|sh| {
            sh.flags & SHF_ALLOC != 0
                && sh.size != 0
                && sh.sh_type != SHT_NOBITS
                && sh.name.is_some()
        })
        .collect();
    // Upstream sets this from any occupied init section in the whole image,
    // not only from those inside the segment being scanned.
    let has_init_section = occupied
        .iter()
        .any(|sh| sh.name.is_some_and(is_init_section_name));

    let mut best_flat = 0u64;
    let mut best_size = 0u64;
    for pass in 0..2 {
        for ph in &phdrs {
            if ph.p_type != PT_LOAD || ph.p_flags & PF_X == 0 || ph.p_filesz == 0 {
                continue;
            }
            let seg_flat = ph.p_paddr.wrapping_sub(image.phys_base);
            let seg_va = ph.p_vaddr;
            let seg_va_end = seg_va.wrapping_add(ph.p_filesz);
            let seg_end = seg_flat.wrapping_add(ph.p_filesz);
            if !flat_range_ok(image, seg_flat, ph.p_filesz) {
                continue;
            }
            // Pass 0 skips segments that touch the reclaimed span entirely: a
            // permanent .text is always preferable to a hole in init memory.
            if pass == 0 && has_init_span && seg_va_end > init_lo && seg_va < init_hi {
                continue;
            }
            if pass == 0 && has_init_section {
                continue;
            }

            let mut ranges: Vec<(u64, u64)> = Vec::new();
            for sh in &occupied {
                if sh.addr < seg_va || sh.addr >= seg_va_end {
                    continue;
                }
                let start = seg_flat + (sh.addr - seg_va);
                let end = start.wrapping_add(sh.size).min(seg_end);
                if end > start {
                    ranges.push((start, end));
                }
            }
            ranges.sort_by_key(|range| range.0);

            let mut cursor = seg_flat;
            for i in 0..=ranges.len() {
                let gap_end = ranges.get(i).map_or(seg_end, |range| range.0);
                if gap_end > cursor {
                    let size = gap_end - cursor;
                    if size >= need && size > best_size {
                        let gap_va = seg_va.wrapping_add(cursor - seg_flat);
                        let gap_va_end = gap_va.wrapping_add(size);
                        let in_init = has_init_span && gap_va_end > init_lo && gap_va < init_hi;
                        if !in_init {
                            best_flat = cursor;
                            best_size = size;
                        }
                    }
                }
                if let Some(&(_, end)) = ranges.get(i) {
                    cursor = cursor.max(end);
                }
            }
        }
        if best_size != 0 {
            break;
        }
    }
    (best_size != 0).then_some((best_flat, best_size))
}

/// Places the blob at the start of the largest permanent gap and the relay
/// right after its reserved window. Returns (payload, trampoline, gap size).
fn place_x86_payload(image: &X86Bzimage, runtime_size: u64) -> Result<(u64, u64, u64)> {
    if runtime_size > X86_KPIMG_MAX_SIZE {
        return Err(Error::bad_kpimg(format!(
            "x86 kpimg exceeds reserved payload+bss window: 0x{runtime_size:x} (max 0x{X86_KPIMG_MAX_SIZE:x})"
        )));
    }
    let need = X86_PAYLOAD_RESERVE + TRAMPOLINE_SIZE as u64;
    let (payload_flat, gap_size) = find_x86_payload_gap(image, need).ok_or_else(|| {
        Error::bad_kernel(format!(
            "no permanent executable gap for kpimg (need 0x{need:x})"
        ))
    })?;
    let trampoline_flat = payload_flat + X86_PAYLOAD_RESERVE;
    if !flat_range_ok(image, payload_flat, runtime_size)
        || !flat_range_ok(image, trampoline_flat, TRAMPOLINE_SIZE as u64)
    {
        return Err(Error::bad_kernel("x86 payload gap is out of range"));
    }
    Ok((payload_flat, trampoline_flat, gap_size))
}

/// Both start_kernel->trampoline and trampoline->payload entry stay strictly
/// PC-relative so the kernel boots both with nokaslr and under KASLR.
fn write_x86_trampoline(
    trampoline: &mut [u8],
    trampoline_va: u64,
    payload_entry: u64,
) -> Result<()> {
    trampoline.fill(0x90);
    put_rel32(trampoline, 0xe9, trampoline_va, payload_entry)
}

struct X86Layout {
    gap_size: u64,
    kpimg_size: u64,
    payload_flat: u64,
    start_kernel: u64,
    payload_slot_size: u64,
    trampoline_flat: u64,
}

/// x86 use of the shared preset fields; `remove_x86_kpimg` reads them back.
fn apply_x86_layout(setup: &mut SetupPreset, layout: &X86Layout) {
    setup.kimg_size = layout.gap_size as i64;
    setup.kpimg_size = layout.kpimg_size as i64;
    setup.kernel_size = layout.gap_size as i64;
    setup.page_shift = 12;
    setup.setup_offset = layout.payload_flat as i64;
    setup.start_offset = layout.start_kernel as i64;
    setup.extra_size = layout.payload_slot_size as i64;
    setup.map_offset = layout.start_kernel as i64;
    setup.map_max_size = 0;
    setup.paging_init_offset = layout.trampoline_flat as i64;
}

pub fn inject_x86_kpimg(image: &mut X86Bzimage, kpimg: &mut [u8]) -> Result<()> {
    if kpimg.len() <= KP_X86_ENTRY_OFFSET || kpimg.len() < core::mem::size_of::<Preset>() {
        return Err(Error::bad_kpimg("x86 kpimg is too small"));
    }
    let mut preset: Preset = *bytemuck::from_bytes(&kpimg[..core::mem::size_of::<Preset>()]);
    let flags = preset.header.config_flags;
    if preset.header.magic != *KP_MAGIC || flags & CONFIG_FLAG_X86_64 == 0 {
        return Err(Error::bad_kpimg("kpimg is not an x86_64 payload"));
    }

    let mut kallsym = Kallsym::default();
    analyze_kallsym_info(&mut kallsym, &mut image.flat, ArchType::X86_64, true)?;
    let start_kernel = get_symbol_offset(&kallsym, &image.flat, "start_kernel")
        .ok_or_else(|| Error::kallsym("x86 start_kernel is unavailable"))?;
    if start_kernel < 0 || !flat_range_ok(image, start_kernel as u64, HDR_BACKUP_SIZE as u64) {
        return Err(Error::bad_kernel("x86 start_kernel is out of range"));
    }
    let call_site_offset = start_kernel as usize;
    let ftrace_nop = [0x0f, 0x1f, 0x44, 0x00, 0x00];
    if image.flat[call_site_offset..call_site_offset + CALL_PATCH_SIZE] != ftrace_nop {
        return Err(Error::bad_kernel(
            "unsupported x86 start_kernel prologue; expected five-byte ftrace NOP",
        ));
    }

    // The whole kpimg goes in, preset included.
    let runtime_size = kpimg.len() as u64;
    let (payload_flat, trampoline_flat, gap_size) = place_x86_payload(image, runtime_size)?;
    let payload_phys = image.phys_base + payload_flat;
    let trampoline_phys = image.phys_base + trampoline_flat;
    let call_site_va = flat_offset_to_va(image, start_kernel as u64)?;
    let trampoline_va = flat_offset_to_va(image, trampoline_flat)?;
    let payload_entry = flat_offset_to_va(image, payload_flat + KP_X86_ENTRY_OFFSET as u64)?;

    apply_x86_layout(
        &mut preset.setup,
        &X86Layout {
            gap_size,
            kpimg_size: kpimg.len() as u64,
            payload_flat,
            start_kernel: start_kernel as u64,
            payload_slot_size: image.payload_size as u64,
            trampoline_flat,
        },
    );
    preset
        .setup
        .header_backup
        .copy_from_slice(&image.flat[call_site_offset..call_site_offset + HDR_BACKUP_SIZE]);

    // Populate the architecture-neutral bootstrap symbols used by the first
    // x86 runtime stage. They remain flat-image offsets, matching arm64's
    // kernel-relative preset convention. Missing optional symbols stay zero.
    if let Some(off) = get_symbol_offset(&kallsym, &image.flat, "kallsyms_lookup_name") {
        if off >= 0 {
            preset.setup.kallsyms_lookup_name_offset = off as i64;
            preset.setup.patch_config.kallsyms_lookup_name = off as u64;
        }
    }
    let printk = get_symbol_offset(&kallsym, &image.flat, "printk")
        .or_else(|| get_symbol_offset(&kallsym, &image.flat, "_printk"));
    if let Some(off) = printk {
        if off >= 0 {
            preset.setup.printk_offset = off as i64;
            preset.setup.patch_config.printk = off as u64;
        }
    }

    let tramp = trampoline_flat as usize;
    write_x86_trampoline(
        &mut image.flat[tramp..tramp + TRAMPOLINE_SIZE],
        trampoline_va,
        payload_entry,
    )?;
    put_rel32(
        &mut image.flat[call_site_offset..call_site_offset + CALL_PATCH_SIZE],
        0xe8,
        call_site_va,
        trampoline_va,
    )?;

    kpimg[..core::mem::size_of::<Preset>()].copy_from_slice(bytemuck::bytes_of(&preset));
    let payload_at = payload_flat as usize;
    image.flat[payload_at..payload_at + kpimg.len()].copy_from_slice(kpimg);
    let section_name = flat_offset_section_name(image, payload_flat);
    let kallsyms_lookup_name_offset = preset.setup.kallsyms_lookup_name_offset;
    let printk_offset = preset.setup.printk_offset;
    logi!("x86 kpimg injected: segment {}, section {}, start_kernel 0x{:x}, trampoline 0x{:x}, payload 0x{:x}+0x{:x}, entry 0x{:x}, kallsyms_lookup_name 0x{:x}, printk 0x{:x}",
        0, section_name, call_site_va, trampoline_phys, payload_phys, kpimg.len(), payload_entry,
        kallsyms_lookup_name_offset, printk_offset);
    Ok(())
}

pub fn remove_x86_kpimg(image: &mut X86Bzimage) -> Result<()> {
    let preset_size = core::mem::size_of::<Preset>();
    let mut found = None;
    for offset in 0..=image.flat.len().saturating_sub(preset_size) {
        if image.flat.get(offset..offset + MAGIC_LEN) != Some(KP_MAGIC.as_slice()) {
            continue;
        }
        let candidate: Preset = *bytemuck::from_bytes(&image.flat[offset..offset + preset_size]);
        let flags = candidate.header.config_flags;
        let setup_offset = candidate.setup.setup_offset;
        if flags & CONFIG_FLAG_X86_64 != 0 && setup_offset == offset as i64 {
            found = Some((offset, candidate));
            break;
        }
    }
    let (preset_offset, preset) =
        found.ok_or_else(|| Error::bad_preset("x86 kpimg preset not found"))?;
    let blob_size = preset.setup.kpimg_size;
    let trampoline_offset = preset.setup.paging_init_offset;
    let entry_offset = preset.setup.map_offset;
    let payload_slot_size = preset.setup.extra_size;
    if blob_size <= 0
        || trampoline_offset < 0
        || entry_offset < 0
        || !flat_range_ok(image, preset_offset as u64, blob_size as u64)
        || !flat_range_ok(image, trampoline_offset as u64, TRAMPOLINE_SIZE as u64)
        || !flat_range_ok(image, entry_offset as u64, HDR_BACKUP_SIZE as u64)
    {
        return Err(Error::bad_preset(
            "x86 kpimg preset describes an out-of-range region",
        ));
    }
    let backup = preset.setup.header_backup;
    image.flat[preset_offset..preset_offset + blob_size as usize].fill(0);
    image.flat[trampoline_offset as usize..trampoline_offset as usize + TRAMPOLINE_SIZE].fill(0);
    image.flat[entry_offset as usize..entry_offset as usize + HDR_BACKUP_SIZE]
        .copy_from_slice(&backup);
    if payload_slot_size > 0
        && image.payload_start + payload_slot_size as usize <= image.bzimage.len()
    {
        image.payload_size = payload_slot_size as usize;
    }
    logi!("x86 kpimg removed: blob 0x{preset_offset:x}+0x{blob_size:x}, trampoline 0x{trampoline_offset:x}, restored call site 0x{:x}", image.phys_base + entry_offset as u64);
    Ok(())
}

/// The payload slot cannot shift the suffix forward: head_64.S before
/// input_data holds hardcoded PC-relative offsets into suffix/.bss, and
/// startup_64 only copies _edata bytes before decompressing vmlinux in place
/// from z_extract_offset. The result is zero-padded to exactly `slot` bytes.
fn compress_x86_payload(elf: &[u8], slot: usize) -> Result<Vec<u8>> {
    let payload = gzip_compress(elf)?;
    logi!(
        "x86 payload compressed: flate2 best 0x{:x} (slot 0x{:x})",
        payload.len(),
        slot
    );
    // External compressors (gzip, 7z) are intentionally not used; zopfli is the in-process fallback.
    fit_x86_payload(payload, slot, &ZOPFLI_ITERATIONS, |iterations| {
        zopfli_gzip_compress(elf, iterations)
    })
}

/// Tries the fallback levels in order only while the payload does not fit
/// (a failing level is skipped),
/// keeping the smallest stream (the earlier one on ties) and stopping at the
/// first fit. Weaker levels go first because over-shrinking the stream can let
/// nokaslr in-place decompression overtake unread input at z_extract_offset.
fn fit_x86_payload(
    mut payload: Vec<u8>,
    slot: usize,
    levels: &[u64],
    mut fallback: impl FnMut(u64) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if payload.len() > slot {
        for &level in levels {
            let candidate = match fallback(level) {
                Ok(candidate) => candidate,
                Err(e) => {
                    logw!("x86 payload zopfli i={} failed: {}", level, e);
                    continue;
                }
            };
            logi!(
                "x86 payload compressed: zopfli i={} 0x{:x} (slot 0x{:x})",
                level,
                candidate.len(),
                slot
            );
            if candidate.len() < payload.len() {
                payload = candidate;
            }
            if payload.len() <= slot {
                break;
            }
        }
    }
    if payload.len() > slot {
        return Err(Error::compress(format!(
            "x86 payload does not fit the bzImage slot: best 0x{:x}, slot 0x{:x} (over by 0x{:x})",
            payload.len(),
            slot,
            payload.len() - slot
        )));
    }
    // Pad up to the slot so the stream behind it starts at the same offset.
    payload.resize(slot, 0);
    Ok(payload)
}

fn payload_len_u32(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| {
        Error::overflow(format!(
            "x86 payload size 0x{len:x} does not fit the bzImage length field"
        ))
    })
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

pub fn write_x86_bzimage(image: &mut X86Bzimage, path: &Path) -> Result<()> {
    sync_x86_flat_to_elf(image)?;
    let payload = compress_x86_payload(&image.elf, image.payload_size)?;
    let payload_len = payload_len_u32(payload.len())?;

    let suffix_start = image
        .payload_start
        .checked_add(image.payload_size)
        .ok_or_else(|| Error::overflow("x86 suffix offset"))?;
    if suffix_start > image.bzimage.len() || image.bzimage.len() - suffix_start < 4 {
        return Err(Error::bad_kernel(
            "x86 bzImage suffix/checksum is truncated",
        ));
    }
    let suffix_data_size = image.bzimage.len() - suffix_start - 4;
    let suffix_padding = if image.suffix_payload.is_empty() {
        0
    } else {
        (16 - (suffix_data_size & 15)) & 15
    };
    let output_size = image.payload_start
        + payload.len()
        + suffix_data_size
        + suffix_padding
        + image.suffix_payload.len()
        + 4;
    let mut output = vec![0u8; output_size];
    output[..image.payload_start].copy_from_slice(&image.bzimage[..image.payload_start]);
    let mut cursor = image.payload_start;
    output[cursor..cursor + payload.len()].copy_from_slice(&payload);
    cursor += payload.len();
    output[cursor..cursor + suffix_data_size]
        .copy_from_slice(&image.bzimage[suffix_start..suffix_start + suffix_data_size]);
    cursor += suffix_data_size + suffix_padding;
    if !image.suffix_payload.is_empty() {
        output[cursor..cursor + image.suffix_payload.len()].copy_from_slice(&image.suffix_payload);
    }
    put_le32(&mut output, X86_PAYLOAD_LENGTH_OFFSET, payload_len)?;
    let setup_sects = match output[X86_SETUP_SECTS_OFFSET] {
        0 => 4usize,
        n => n as usize,
    };
    let protected_size = output_size - (setup_sects + 1) * 512;
    put_le32(
        &mut output,
        X86_SYSSIZE_OFFSET,
        protected_size.div_ceil(16) as u32,
    )?;
    let checksum = !crc32(&output[..output_size - 4]);
    put_le32(&mut output, output_size - 4, checksum)?;
    write_file(path, &output)?;
    logi!(
        "x86 bzImage repacked: payload 0x{:x} -> 0x{:x}, image 0x{:x} -> 0x{:x}",
        image.payload_size,
        payload.len(),
        image.bzimage.len(),
        output_size
    );
    Ok(())
}

pub fn free_x86_bzimage(image: &mut X86Bzimage) {
    *image = X86Bzimage::default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bzimage_header() {
        let mut image = vec![0u8; 0x300];
        image[X86_BOOT_FLAG_OFFSET..X86_BOOT_FLAG_OFFSET + 2]
            .copy_from_slice(&0xaa55u16.to_le_bytes());
        image[X86_HEADER_MAGIC_OFFSET..X86_HEADER_MAGIC_OFFSET + 4].copy_from_slice(b"HdrS");
        assert!(is_x86_bzimage(&image));
        image[X86_HEADER_MAGIC_OFFSET] = b'X';
        assert!(!is_x86_bzimage(&image));
    }

    #[test]
    fn rel32_encoding() {
        let mut buf = [0u8; 5];
        put_rel32(&mut buf, 0xe8, 0x1000, 0x1100).unwrap();
        assert_eq!(buf[0], 0xe8);
        assert_eq!(i32::from_le_bytes(buf[1..5].try_into().unwrap()), 0xfb);
    }

    #[test]
    fn flate2_gzip_roundtrip() {
        let src = b"kernelpatch x86 payload".repeat(128);
        let gz = gzip_compress(&src).unwrap();
        assert_eq!(gzip_decompress(&gz).unwrap(), src);
    }

    #[test]
    fn crc32_matches_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    const VA: u64 = 0xffff_ffff_8100_0000;
    const PA: u64 = 0x100_0000;
    const SHT_PROGBITS: u32 = 1;
    const SHF_EXECINSTR: u64 = 4;

    /// (flags, flat offset, size) per segment; (name, type, flags, flat offset, size) per section.
    fn synth_image(segs: &[(u32, u64, u64)], secs: &[(&str, u32, u64, u64, u64)]) -> X86Bzimage {
        let mut strtab = vec![0u8];
        let mut name_offsets = Vec::new();
        for (name, ..) in secs.iter().copied().chain([(".shstrtab", 3, 0, 0, 0)]) {
            name_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let phoff = ELF64_EHDR_SIZE;
        let shoff = phoff + segs.len() * ELF64_PHDR_SIZE;
        let shnum = secs.len() + 2; // null + sections + .shstrtab
        let stroff = shoff + shnum * ELF64_SHDR_SIZE;
        let mut elf = vec![0u8; stroff + strtab.len()];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        elf[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
        elf[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        elf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
        elf[62..64].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());
        let mut flat_len = 0;
        for (i, &(flags, off, size)) in segs.iter().enumerate() {
            let p = phoff + i * ELF64_PHDR_SIZE;
            elf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&(VA + off).to_le_bytes());
            elf[p + 24..p + 32].copy_from_slice(&(PA + off).to_le_bytes());
            elf[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            elf[p + 40..p + 48].copy_from_slice(&size.to_le_bytes());
            flat_len = flat_len.max(off + size);
        }
        let rows = secs
            .iter()
            .map(|&(_, t, f, off, size)| (t, f, VA + off, 0u64, size))
            .chain([(3, 0, 0, stroff as u64, strtab.len() as u64)]);
        for (i, (sh_type, flags, addr, offset, size)) in rows.enumerate() {
            let sh = shoff + (i + 1) * ELF64_SHDR_SIZE;
            elf[sh..sh + 4].copy_from_slice(&name_offsets[i].to_le_bytes());
            elf[sh + 4..sh + 8].copy_from_slice(&sh_type.to_le_bytes());
            elf[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
            elf[sh + 16..sh + 24].copy_from_slice(&addr.to_le_bytes());
            elf[sh + 24..sh + 32].copy_from_slice(&offset.to_le_bytes());
            elf[sh + 32..sh + 40].copy_from_slice(&size.to_le_bytes());
        }
        elf[stroff..].copy_from_slice(&strtab);
        X86Bzimage {
            elf,
            flat: vec![0u8; flat_len as usize],
            phys_base: PA,
            virt_base: VA,
            ..Default::default()
        }
    }

    const TEXT: u64 = SHF_ALLOC | SHF_EXECINSTR;
    const RX: u32 = PF_X | 4;

    /// Text segment with gaps 0xc000 @0x4000 and 0xf000 @0x11000 (a NOBITS
    /// section and a non-alloc section inside the latter do not occupy it);
    /// init segment with an uncovered 0x2f000 hole inside the init span and a
    /// 0x9000 tail gap behind it.
    fn layout_with_init() -> X86Bzimage {
        synth_image(
            &[
                (RX, 0, 0x20000),
                (RX, 0x20000, 0x3a000),
                (4, 0x5a000, 0x10000),
            ],
            &[
                (".text", SHT_PROGBITS, TEXT, 0, 0x4000),
                (".altinstr", SHT_PROGBITS, SHF_ALLOC, 0x10000, 0x1000),
                (".bss_like", SHT_NOBITS, SHF_ALLOC, 0x12000, 0x1000),
                (".comment", SHT_PROGBITS, 0, 0x13000, 0x1000),
                (".init.text", SHT_PROGBITS, TEXT, 0x20000, 0x1000),
                (".init.data", SHT_PROGBITS, SHF_ALLOC, 0x50000, 0x1000),
                (".data", SHT_PROGBITS, SHF_ALLOC, 0x5a000, 0x1000),
            ],
        )
    }

    #[test]
    fn payload_gap_skips_sections_and_init_span() {
        let image = layout_with_init();
        assert_eq!(
            find_x86_payload_gap(&image, 0x8010),
            Some((0x11000, 0xf000))
        );
        // Only the uncovered hole inside the init span would fit: rejected.
        assert_eq!(find_x86_payload_gap(&image, 0xf001), None);
        // Non-executable segments are never candidates.
        let data_only = synth_image(
            &[(4, 0, 0x20000)],
            &[(".text", SHT_PROGBITS, TEXT, 0, 0x10)],
        );
        assert_eq!(find_x86_payload_gap(&data_only, 0x10), None);
    }

    #[test]
    fn payload_gap_prefers_permanent_segment_in_first_pass() {
        // Without any init section, pass 0 already picks the permanent segment's
        // largest gap; a bigger gap in a later segment still wins on size.
        let image = synth_image(
            &[(RX, 0, 0x10000), (RX, 0x10000, 0x20000)],
            &[
                (".text", SHT_PROGBITS, TEXT, 0, 0x1000),
                (".rodata", SHT_PROGBITS, SHF_ALLOC, 0x10000, 0x8000),
            ],
        );
        assert_eq!(
            find_x86_payload_gap(&image, 0x100),
            Some((0x18000, 0x18000))
        );
        // Equal sizes: the first gap found is kept.
        let image = synth_image(
            &[(RX, 0, 0x10000), (RX, 0x10000, 0x10000)],
            &[
                (".text", SHT_PROGBITS, TEXT, 0, 0x8000),
                (".text2", SHT_PROGBITS, TEXT, 0x10000, 0x8000),
            ],
        );
        assert_eq!(find_x86_payload_gap(&image, 0x100), Some((0x8000, 0x8000)));
    }

    #[test]
    fn payload_gap_needs_section_table() {
        let mut image = layout_with_init();
        image.elf[40..48].fill(0);
        assert_eq!(find_x86_payload_gap(&image, 0x10), None);
    }

    #[test]
    fn payload_placement_reserves_bss_window() {
        let image = layout_with_init();
        assert_eq!(
            place_x86_payload(&image, X86_KPIMG_MAX_SIZE).unwrap(),
            (0x11000, 0x11000 + X86_PAYLOAD_RESERVE, 0xf000)
        );
        let err = place_x86_payload(&image, X86_KPIMG_MAX_SIZE + 1).unwrap_err();
        assert!(
            err.to_string()
                .contains("exceeds reserved payload+bss window"),
            "{err}"
        );

        let small = synth_image(
            &[(RX, 0, 0x8000)],
            &[(".text", SHT_PROGBITS, TEXT, 0, 0x10)],
        );
        let err = place_x86_payload(&small, 0x100).unwrap_err();
        assert!(
            err.to_string()
                .contains("no permanent executable gap for kpimg (need 0x8010)"),
            "{err}"
        );
    }

    #[test]
    fn trampoline_is_pc_relative_jmp() {
        let mut buf = [0u8; TRAMPOLINE_SIZE];
        write_x86_trampoline(&mut buf, 0x1000, 0x2000).unwrap();
        assert_eq!(buf[0], 0xe9);
        assert_eq!(
            i32::from_le_bytes(buf[1..5].try_into().unwrap()),
            0x2000 - 0x1005
        );
        assert!(buf[5..].iter().all(|&b| b == 0x90));
    }

    #[test]
    fn fit_keeps_primary_when_it_fits() {
        let out =
            fit_x86_payload(vec![1; 10], 12, &[1, 3], |_| panic!("no fallback expected")).unwrap();
        assert_eq!(
            out,
            [1u8; 10].iter().copied().chain([0, 0]).collect::<Vec<_>>()
        );
    }

    #[test]
    fn fit_tries_levels_in_order_until_one_fits() {
        let mut tried = Vec::new();
        let sizes = [(1u64, 30usize), (3, 15), (5, 8)];
        let out = fit_x86_payload(vec![7; 20], 16, &[1, 3, 5], |level| {
            tried.push(level);
            let size = sizes.iter().find(|s| s.0 == level).unwrap().1;
            Ok(vec![level as u8; size])
        })
        .unwrap();
        // Level 1 is larger than the primary and ignored; level 3 fits first.
        assert_eq!(tried, [1, 3]);
        assert_eq!(out.len(), 16);
        assert_eq!(&out[..15], &[3u8; 15]);
        assert_eq!(out[15], 0);
    }

    #[test]
    fn fit_reports_best_when_nothing_fits() {
        let err = fit_x86_payload(vec![0; 20], 10, &[1, 3, 5], |level| {
            Ok(vec![0; 20 - level as usize])
        })
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "x86 payload does not fit the bzImage slot: best 0xf, slot 0xa (over by 0x5)"
            ),
            "{err}"
        );
    }

    #[test]
    fn fit_skips_failing_levels() {
        let mut tried = Vec::new();
        let out = fit_x86_payload(vec![7; 20], 12, &[1, 3, 5], |level| {
            tried.push(level);
            if level == 5 {
                Ok(vec![5; 10])
            } else {
                Err(Error::compress("synthetic failure"))
            }
        })
        .unwrap();
        assert_eq!(tried, [1, 3, 5]);
        assert_eq!(out.len(), 12);
        assert_eq!(&out[..10], &[5u8; 10]);

        // All levels failing keeps the does-not-fit error.
        let err = fit_x86_payload(vec![7; 20], 12, &[1, 3], |_| {
            Err(Error::compress("synthetic failure"))
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("does not fit the bzImage slot"),
            "{err}"
        );
    }

    #[test]
    fn layout_writes_preset_fields_read_back_by_removal() {
        let mut setup: SetupPreset = bytemuck::Zeroable::zeroed();
        setup.map_max_size = 7;
        apply_x86_layout(
            &mut setup,
            &X86Layout {
                gap_size: 0xc000,
                kpimg_size: 0x2345,
                payload_flat: 0x4000,
                start_kernel: 0x1230,
                payload_slot_size: 0x9_0000,
                trampoline_flat: 0x4ff0,
            },
        );
        let (kimg, kpimg, kernel, shift) = (
            setup.kimg_size,
            setup.kpimg_size,
            setup.kernel_size,
            setup.page_shift,
        );
        assert_eq!((kimg, kpimg, kernel, shift), (0xc000, 0x2345, 0xc000, 12));
        let (setup_off, start, extra, map) = (
            setup.setup_offset,
            setup.start_offset,
            setup.extra_size,
            setup.map_offset,
        );
        assert_eq!(
            (setup_off, start, extra, map),
            (0x4000, 0x1230, 0x9_0000, 0x1230)
        );
        let (map_max, tramp) = (setup.map_max_size, setup.paging_init_offset);
        assert_eq!((map_max, tramp), (0, 0x4ff0));
    }

    #[test]
    fn payload_length_field_is_u32() {
        assert_eq!(payload_len_u32(0x1234).unwrap(), 0x1234);
        assert_eq!(payload_len_u32(u32::MAX as usize).unwrap(), u32::MAX);
        // A length above u32::MAX only exists where usize is wider.
        #[cfg(target_pointer_width = "64")]
        {
            let err = payload_len_u32(u32::MAX as usize + 1).unwrap_err();
            assert!(
                err.to_string()
                    .contains("does not fit the bzImage length field"),
                "{err}"
            );
        }
    }

    fn word_soup(len: usize) -> Vec<u8> {
        const WORDS: [&str; 12] = [
            "kernel ",
            "patch ",
            "x86 ",
            "start_kernel ",
            "trampoline ",
            "payload ",
            "slot ",
            "gzip ",
            "zopfli ",
            "bzImage ",
            "\n",
            "0x1f ",
        ];
        let mut state = 0x1234_5678u32;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            out.extend_from_slice(WORDS[(state >> 16) as usize % WORDS.len()].as_bytes());
        }
        out
    }

    #[test]
    fn zopfli_fallback_fits_where_flate2_does_not() {
        let src = word_soup(64 * 1024);
        let flate2_size = gzip_compress(&src).unwrap().len();
        let zopfli_size = zopfli_gzip_compress(&src, ZOPFLI_ITERATIONS[0])
            .unwrap()
            .len();
        assert!(
            zopfli_size < flate2_size,
            "zopfli 0x{zopfli_size:x} flate2 0x{flate2_size:x}"
        );

        let slot = flate2_size - 1;
        let out = compress_x86_payload(&src, slot).unwrap();
        assert_eq!(out.len(), slot);
        // Zero padding after the stream does not disturb decompression.
        assert_eq!(gzip_decompress(&out).unwrap(), src);

        let err = compress_x86_payload(&src, zopfli_size / 2).unwrap_err();
        assert!(
            err.to_string().contains("does not fit the bzImage slot"),
            "{err}"
        );
    }
}
