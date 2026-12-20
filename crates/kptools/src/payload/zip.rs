//! ZIP / ZIP64 locator for a stored entry, reading only the bytes it needs.

use kptools_base::Result;

use super::payload_err;
use super::source::{read_range, RangeSource};

const ZIP_EOCD_SIZE: usize = 22;
const ZIP64_LOCATOR_SIZE: usize = 20;
const ZIP64_EOCD_SIZE: usize = 56;
const ZIP_CDFH_SIZE: usize = 46;
const ZIP_LFH_SIZE: usize = 30;
const ZIP_MAX_COMMENT: usize = 65535;
const ZIP_STORED: u16 = 0;
const ZIP_MAX_CD_SIZE: u64 = 128 * 1024 * 1024;
const ZIP_FAST_PROBE: u64 = 4096;

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Finds the EOCD record whose comment length ends exactly at `total_size`,
/// scanning backwards from the latest possible position.
fn find_eocd_in_buf(buf: &[u8], buf_start_off: u64, total_size: u64) -> Option<usize> {
    if buf.len() < ZIP_EOCD_SIZE {
        return None;
    }
    (0..=buf.len() - ZIP_EOCD_SIZE).rev().find(|&i| {
        buf[i..i + 4] == *b"PK\x05\x06" && {
            let clen = le16(buf, i + 20) as u64;
            // A candidate whose end does not fit in u64 cannot end at total_size.
            buf_start_off
                .checked_add(i as u64 + ZIP_EOCD_SIZE as u64 + clen)
                .is_some_and(|end| end == total_size)
        }
    })
}

/// Returns `(data_offset, uncompressed_size)` of the stored entry `target_name`.
pub(crate) fn locate_zip_entry(src: &mut dyn RangeSource, target_name: &str) -> Result<(u64, u64)> {
    let size = src.size();
    let not_zip =
        || payload_err("ZIP end of central directory not found (not an OTA ZIP or CrAU payload)");
    if size < ZIP_EOCD_SIZE as u64 {
        return Err(not_zip());
    }

    // Fast probe: the last 4 KiB covers the EOCD plus typical OTA comments in one read.
    let tail_sz = size.min(ZIP_FAST_PROBE);
    let tail_off = size - tail_sz;
    let mut tail = vec![0u8; tail_sz as usize];
    let mut found = None;
    if read_range(src, tail_off, &mut tail).is_ok() {
        found = find_eocd_in_buf(&tail, tail_off, size).map(|pos| (tail_off, pos));
    }
    if found.is_none() && size > tail_sz {
        let full_tail = size.min((ZIP_MAX_COMMENT + ZIP_EOCD_SIZE) as u64);
        let full_off = size - full_tail;
        tail = vec![0u8; full_tail as usize];
        read_range(src, full_off, &mut tail)?;
        found = find_eocd_in_buf(&tail, full_off, size).map(|pos| (full_off, pos));
    }
    let (buf_off, pos) = found.ok_or_else(not_zip)?;
    let eocd_off = buf_off + pos as u64;
    let eocd = &tail[pos..pos + ZIP_EOCD_SIZE];

    let mut cd_num = le16(eocd, 10) as u64;
    let mut cd_sz = le32(eocd, 12) as u64;
    let mut cd_off = le32(eocd, 16) as u64;

    if cd_num == 0xffff || cd_sz == 0xffff_ffff || cd_off == 0xffff_ffff {
        if eocd_off < ZIP64_LOCATOR_SIZE as u64 {
            return Err(payload_err(
                "ZIP64 end of central directory locator missing",
            ));
        }
        let mut loc = [0u8; ZIP64_LOCATOR_SIZE];
        read_range(src, eocd_off - ZIP64_LOCATOR_SIZE as u64, &mut loc)?;
        if loc[..4] != *b"PK\x06\x07" {
            return Err(payload_err(
                "invalid ZIP64 end of central directory locator",
            ));
        }
        let eocd64_off = le64(&loc, 8);

        let mut e64 = [0u8; ZIP64_EOCD_SIZE];
        read_range(src, eocd64_off, &mut e64)?;
        if e64[..4] != *b"PK\x06\x06" {
            return Err(payload_err(format!(
                "invalid ZIP64 end of central directory record at {eocd64_off}"
            )));
        }
        cd_num = le64(&e64, 32);
        cd_sz = le64(&e64, 40);
        cd_off = le64(&e64, 48);
    }

    if cd_sz == 0 || cd_sz > ZIP_MAX_CD_SIZE || cd_off >= size || cd_sz > size - cd_off {
        return Err(payload_err(format!(
            "invalid ZIP central directory (off={cd_off}, size={cd_sz})"
        )));
    }

    let mut cd = vec![0u8; cd_sz as usize];
    read_range(src, cd_off, &mut cd)?;
    let cd_len = cd.len();

    let target = target_name.as_bytes();
    let mut p = 0usize;
    let mut lfh_off = u64::MAX;
    let mut entry_size = 0u64;
    let mut method = 0u16;

    let mut i = 0u64;
    while i < cd_num && p + ZIP_CDFH_SIZE <= cd_len {
        if cd[p..p + 4] != *b"PK\x01\x02" {
            return Err(payload_err(format!(
                "corrupt ZIP central directory header at offset {p}"
            )));
        }
        let fn_len = le16(&cd, p + 28) as usize;
        let ex_len = le16(&cd, p + 30) as usize;
        let cm_len = le16(&cd, p + 32) as usize;
        let ent_sz = ZIP_CDFH_SIZE + fn_len + ex_len + cm_len;
        if p + ent_sz > cd_len {
            break;
        }

        let name_start = p + ZIP_CDFH_SIZE;
        if cd[name_start..name_start + fn_len] == *target {
            method = le16(&cd, p + 10);
            let mut comp_sz = le32(&cd, p + 20) as u64;
            let mut uncomp_sz = le32(&cd, p + 24) as u64;
            lfh_off = le32(&cd, p + 42) as u64;

            let mut ep = name_start + fn_len;
            let ee = ep + ex_len;
            while ep + 4 <= ee {
                let hid = le16(&cd, ep);
                let hsz = le16(&cd, ep + 2) as usize;
                if ep + 4 + hsz > ee {
                    break;
                }
                if hid == 0x0001 {
                    let ex = &cd[ep + 4..ep + 4 + hsz];
                    let mut ex_pos = 0usize;
                    if uncomp_sz == 0xffff_ffff && ex_pos + 8 <= hsz {
                        uncomp_sz = le64(ex, ex_pos);
                        ex_pos += 8;
                    }
                    if comp_sz == 0xffff_ffff && ex_pos + 8 <= hsz {
                        comp_sz = le64(ex, ex_pos);
                        ex_pos += 8;
                    }
                    // Trailing disk number field is irrelevant here.
                    if lfh_off == 0xffff_ffff && ex_pos + 8 <= hsz {
                        lfh_off = le64(ex, ex_pos);
                    }
                }
                ep += 4 + hsz;
            }
            entry_size = uncomp_sz;
            break;
        }
        p += ent_sz;
        i += 1;
    }

    if lfh_off == u64::MAX {
        return Err(payload_err(format!(
            "entry not found in ZIP: {target_name}"
        )));
    }
    if method != ZIP_STORED {
        return Err(payload_err(format!(
            "entry {target_name} is compressed (method={method}); only STORED entries support range seek"
        )));
    }

    let mut lfh = [0u8; ZIP_LFH_SIZE];
    if read_range(src, lfh_off, &mut lfh).is_err() || lfh[..4] != *b"PK\x03\x04" {
        return Err(payload_err(format!(
            "invalid local file header for {target_name} at {lfh_off}"
        )));
    }
    let lfh_fn_len = le16(&lfh, 26) as u64;
    let lfh_ex_len = le16(&lfh, 28) as u64;
    let data_off = lfh_off
        .saturating_add(ZIP_LFH_SIZE as u64)
        .saturating_add(lfh_fn_len + lfh_ex_len);
    Ok((data_off, entry_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eocd_candidate_end_overflow_is_rejected() {
        let mut buf = b"PK\x05\x06".to_vec();
        buf.resize(ZIP_EOCD_SIZE, 0);
        buf[20..22].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(find_eocd_in_buf(&buf, u64::MAX - 4, u64::MAX), None);
        // The same record ending exactly at the total size is found.
        buf[20..22].copy_from_slice(&0u16.to_le_bytes());
        let total = u64::MAX - 8;
        assert_eq!(
            find_eocd_in_buf(&buf, total - ZIP_EOCD_SIZE as u64, total),
            Some(0)
        );
    }
}
