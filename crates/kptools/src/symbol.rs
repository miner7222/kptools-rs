//! Symbol lookup helpers + map-area / patch-config fillers.
//!
//! Port of upstream `tools/symbol.{c,h}`.

use kptools_base::{logi, logw, Error, Result};

use crate::kallsym::{get_symbol_offset, get_symbol_offset_zero, on_each_symbol, Kallsym};
use crate::preset::{
    MapSymbol, PatchConfig, MAP_MAX_SIZE, MAP_SYM_MEMBLOCK_ALLOC_TRY_NID,
    MAP_SYM_MEMBLOCK_PHYS_ALLOC_TRY_NID, MAP_SYM_MEMBLOCK_VIRT_ALLOC_FROM_ALLOC_TRY_NID,
    MAP_SYM_MEMBLOCK_VIRT_ALLOC_TRY_NID,
};

pub fn find_suffixed_symbol(info: &Kallsym, img: &[u8], prefix: &str) -> i32 {
    let prefix_bytes = prefix.as_bytes();
    let mut found = 0;
    let _ = on_each_symbol(info, img, |_i, _ty, sym, offset| {
        if sym.len() <= prefix_bytes.len() || !sym.starts_with(prefix_bytes) {
            return 0;
        }
        let next = sym[prefix_bytes.len()];
        if next != b'.' && next != b'$' {
            return 0;
        }
        if sym.windows(7).any(|w| w == b".cfi_jt") {
            return 0;
        }
        found = offset;
        1
    });
    found
}

pub fn get_symbol_offset_exit(info: &Kallsym, img: &[u8], symbol: &str) -> Result<i32> {
    get_symbol_offset(info, img, symbol)
        .filter(|o| *o >= 0)
        .ok_or_else(|| Error::kallsym(format!("no symbol `{symbol}`")))
}

pub fn try_get_symbol_offset_zero(info: &Kallsym, img: &[u8], symbol: &str) -> i32 {
    let off = get_symbol_offset_zero(info, img, symbol);
    if off > 0 {
        off
    } else {
        find_suffixed_symbol(info, img, symbol)
    }
}

fn align_floor(v: i32, a: i32) -> i32 {
    (v / a) * a
}

fn align_ceil(v: i32, a: i32) -> i32 {
    if a == 0 {
        v
    } else {
        ((v + a - 1) / a) * a
    }
}

const NOP_INSN: u32 = 0xD503_201F;
const PAC_MASK: u32 = 0xFFFF_FD1F;
const PAC_PATTERN: u32 = 0xD503_211F;
const PACIASP: u32 = 0xD503_233F;
const PACIBSP: u32 = 0xD503_237F;
const BTI_C: u32 = 0xD503_245F;

pub fn is_usable_symbol_offset(offset: i32, imglen: i32) -> bool {
    imglen >= 0x1000 && offset > 0 && offset <= imglen - 0x1000
}

pub fn get_usable_symbol_offset_try(info: &Kallsym, img: &[u8], imglen: i32, symbol: &str) -> i32 {
    let offset = get_symbol_offset_zero(info, img, symbol);
    if is_usable_symbol_offset(offset, imglen) {
        return offset;
    }
    let offset = find_suffixed_symbol(info, img, symbol);
    if is_usable_symbol_offset(offset, imglen) {
        return offset;
    }
    0
}

const LOOKUP_ANCHOR_CANDIDATES: &[&str] = &[
    "show_stack",
    "dump_backtrace",
    "nmi_panic",
    "panic",
    "show_freq_kernel_log",
    "input_handle_event",
    "slow_avc_audit",
    "avc_denied",
    "tcp_init_sock",
    "udp_init_sock",
    "inet_create",
    "inet_release",
    "sock_init_data",
    "sk_alloc",
];

const MAP_ANCHOR_CANDIDATES: &[&str] = &[
    "tcp_init_sock",
    "udp_init_sock",
    "inet_create",
    "inet_release",
    "sock_init_data",
    "sk_alloc",
    "input_handle_event",
    "slow_avc_audit",
    "avc_denied",
    "nmi_panic",
    "panic",
    "kern_addr_valid",
    "set_memory_rw",
    "set_memory_ro",
    "free_initmem",
];

pub fn select_symbol_lookup_anchor_offset(
    info: &Kallsym,
    img: &[u8],
    imglen: i32,
) -> (i32, Option<&'static str>) {
    for name in LOOKUP_ANCHOR_CANDIDATES {
        let offset = get_usable_symbol_offset_try(info, img, imglen, name);
        if offset != 0 {
            return (offset, Some(*name));
        }
    }
    (0, None)
}

fn get_map_anchor_offset(info: &Kallsym, img: &[u8], imglen: i32) -> Result<(i32, &'static str)> {
    for name in MAP_ANCHOR_CANDIDATES {
        let offset = get_usable_symbol_offset_try(info, img, imglen, name);
        if offset != 0 {
            return Ok((offset, *name));
        }
    }
    Err(Error::kallsym("no usable map anchor symbol"))
}

/// Selects the map hole. Returns `(map_start, max_size, pac_end)`, where
/// `pac_end` is the text symbol boundary the PAC rewrite ran up to (for
/// non-GKI kernels it equals `map_start`: nothing was rewritten).
pub fn select_map_area(
    info: &Kallsym,
    img: &mut [u8],
    imglen: i32,
    is_gki: bool,
) -> Result<(i32, i32, i32)> {
    let (addr, selected) = get_map_anchor_offset(info, img, imglen)?;
    logi!("select map anchor: {selected}, offset: 0x{addr:08x}");

    // The hole must fit the whole map section so `map_prepare` cannot copy past
    // the NOP-synchronized area.
    let hole_size = MAP_MAX_SIZE as i32;
    if !is_gki {
        let map_start = align_ceil(addr, 16);
        return Ok((map_start, hole_size, map_start));
    }

    let map_start = align_floor(addr, 16);
    if hole_size <= 0 || map_start > imglen - hole_size || addr & 3 != 0 {
        return Err(Error::kallsym("map hole exceeds kernel image"));
    }
    // A hole may end inside a function: finish that function's rewrite up to
    // the next text symbol at or after hole_end, which itself stays untouched.
    let hole_end = map_start + hole_size;
    let mut symbol_end = imglen;
    on_each_symbol(info, img, |_i, ty, _sym, offset| {
        if matches!(ty, b't' | b'T' | b'w' | b'W') && offset >= hole_end && offset < symbol_end {
            symbol_end = offset;
        }
        0
    })?;
    if symbol_end == imglen || symbol_end & 3 != 0 {
        return Err(Error::kallsym(
            "no bounded text symbol end for map PAC rewrite",
        ));
    }

    let mut count = 0_u32;
    let mut offset = addr;
    while offset + 4 <= symbol_end {
        let at = offset as usize;
        let insn = u32::from_le_bytes(img[at..at + 4].try_into().unwrap());
        if insn & PAC_MASK == PAC_PATTERN {
            count += 1;
            // PACIASP/PACIBSP are also BTI landing pads: keep one.
            let new = if insn == PACIASP || insn == PACIBSP {
                BTI_C
            } else {
                NOP_INSN
            };
            img[at..at + 4].copy_from_slice(&new.to_le_bytes());
        }
        offset += 4;
    }
    logi!("rewrote {count} PAC hints through text symbol boundary: 0x{symbol_end:08x}");
    Ok((map_start, hole_size, symbol_end))
}

pub fn fillin_map_symbol(info: &Kallsym, img: &[u8]) -> Result<MapSymbol> {
    let mut symbol = MapSymbol {
        memblock_reserve_relo: 0,
        memblock_free_relo: 0,
        memblock_phys_alloc_relo: 0,
        memblock_virt_alloc_relo: 0,
        memblock_mark_nomap_relo: 0,
        memblock_phys_alloc_type: 0,
        memblock_virt_alloc_type: 0,
    };

    symbol.memblock_reserve_relo = try_get_symbol_offset_zero(info, img, "memblock_reserve") as u64;
    if symbol.memblock_reserve_relo == 0 {
        symbol.memblock_reserve_relo =
            get_symbol_offset_exit(info, img, "__memblock_reserve")? as u64;
    }
    // map.c frees a physical address; newer kernels name that ABI
    // memblock_phys_free and keep memblock_free for virtual pointers.
    symbol.memblock_free_relo = get_symbol_offset_zero(info, img, "memblock_phys_free") as u64;
    if symbol.memblock_free_relo == 0 {
        symbol.memblock_free_relo = get_symbol_offset_exit(info, img, "memblock_free")? as u64;
    }
    symbol.memblock_mark_nomap_relo =
        get_symbol_offset_zero(info, img, "memblock_mark_nomap") as u64;
    symbol.memblock_phys_alloc_relo =
        get_symbol_offset_zero(info, img, "memblock_phys_alloc_try_nid") as u64;
    if symbol.memblock_phys_alloc_relo != 0 {
        symbol.memblock_phys_alloc_type = MAP_SYM_MEMBLOCK_PHYS_ALLOC_TRY_NID;
    }
    symbol.memblock_virt_alloc_relo =
        get_symbol_offset_zero(info, img, "memblock_virt_alloc_try_nid") as u64;
    if symbol.memblock_virt_alloc_relo != 0 {
        symbol.memblock_virt_alloc_type = MAP_SYM_MEMBLOCK_VIRT_ALLOC_TRY_NID;
    }

    let alloc_try_nid = get_symbol_offset_zero(info, img, "memblock_alloc_try_nid") as u64;
    if symbol.memblock_phys_alloc_relo == 0 && alloc_try_nid != 0 {
        symbol.memblock_phys_alloc_relo = alloc_try_nid;
        symbol.memblock_phys_alloc_type = MAP_SYM_MEMBLOCK_ALLOC_TRY_NID;
    }
    if symbol.memblock_virt_alloc_relo == 0 && alloc_try_nid != 0 {
        symbol.memblock_virt_alloc_relo = alloc_try_nid;
        symbol.memblock_virt_alloc_type = MAP_SYM_MEMBLOCK_VIRT_ALLOC_FROM_ALLOC_TRY_NID;
    }
    if symbol.memblock_phys_alloc_relo == 0 {
        return Err(Error::kallsym(
            "no symbol memblock_phys_alloc_try_nid or memblock_alloc_try_nid",
        ));
    }
    if symbol.memblock_virt_alloc_relo == 0 {
        return Err(Error::kallsym(
            "no symbol memblock_virt_alloc_try_nid or memblock_alloc_try_nid",
        ));
    }
    if symbol.memblock_phys_alloc_type == MAP_SYM_MEMBLOCK_ALLOC_TRY_NID {
        logi!("use memblock_alloc_try_nid as map phys alloc");
    }
    Ok(symbol)
}

pub fn fillin_patch_config(
    info: &Kallsym,
    img: &[u8],
    imglen: i32,
    is_android: bool,
) -> Result<PatchConfig> {
    let mut cfg = PatchConfig {
        kallsyms_lookup_name: 0,
        printk: 0,
        panic: 0,
        rest_init: 0,
        cgroup_init: 0,
        kernel_init: 0,
        report_cfi_failure: 0,
        __cfi_slowpath_diag: 0,
        __cfi_slowpath: 0,
        copy_process: 0,
        cgroup_post_fork: 0,
        avc_denied: 0,
        slow_avc_audit: 0,
        input_handle_event: 0,
        patch_su_config: 0,
        pad: [0; crate::preset::PATCH_CONFIG_LEN - 14 * 8 - 1],
    };

    cfg.kallsyms_lookup_name =
        get_usable_symbol_offset_try(info, img, imglen, "kallsyms_lookup_name") as u64;
    cfg.printk = get_symbol_offset_zero(info, img, "printk") as u64;
    if cfg.printk == 0 {
        cfg.printk = get_symbol_offset_zero(info, img, "_printk") as u64;
    }
    if cfg.printk == 0 {
        return Err(Error::kallsym("no symbol printk"));
    }

    cfg.panic = get_symbol_offset_zero(info, img, "panic") as u64;
    if cfg.panic == 0 {
        return Err(Error::kallsym(
            "no symbol panic (KP core cannot hook panic, patch aborted)",
        ));
    }

    cfg.rest_init = try_get_symbol_offset_zero(info, img, "rest_init") as u64;
    if cfg.rest_init == 0 {
        cfg.cgroup_init = try_get_symbol_offset_zero(info, img, "cgroup_init") as u64;
    }
    if cfg.rest_init == 0 && cfg.cgroup_init == 0 {
        return Err(Error::kallsym("no symbol rest_init"));
    }

    cfg.kernel_init = try_get_symbol_offset_zero(info, img, "kernel_init") as u64;
    if cfg.kernel_init == 0 {
        logw!("no symbol kernel_init (KPM event timing degraded)");
    }

    cfg.report_cfi_failure = get_symbol_offset_zero(info, img, "report_cfi_failure") as u64;
    cfg.__cfi_slowpath_diag = get_symbol_offset_zero(info, img, "__cfi_slowpath_diag") as u64;
    cfg.__cfi_slowpath = get_symbol_offset_zero(info, img, "__cfi_slowpath") as u64;
    if cfg.report_cfi_failure == 0 && cfg.__cfi_slowpath_diag == 0 && cfg.__cfi_slowpath == 0 {
        logw!("no CFI failure handler symbol (report_cfi_failure / __cfi_slowpath_diag / __cfi_slowpath)");
        logw!("if the kernel has CONFIG_CFI_CLANG (Android 13+ GKI common), every kCFI mismatch on KP memory will panic -> random reboots; the KP core will retry resolution via kallsyms at boot");
    }

    cfg.copy_process = try_get_symbol_offset_zero(info, img, "copy_process") as u64;
    if cfg.copy_process == 0 {
        cfg.cgroup_post_fork = get_symbol_offset_zero(info, img, "cgroup_post_fork") as u64;
    }
    if cfg.copy_process == 0 && cfg.cgroup_post_fork == 0 {
        return Err(Error::kallsym("no symbol copy_process"));
    }

    cfg.avc_denied = try_get_symbol_offset_zero(info, img, "avc_denied") as u64;
    if cfg.avc_denied == 0 && is_android {
        return Err(Error::kallsym("no symbol avc_denied"));
    }
    cfg.slow_avc_audit = try_get_symbol_offset_zero(info, img, "slow_avc_audit") as u64;
    cfg.input_handle_event = try_get_symbol_offset_zero(info, img, "input_handle_event") as u64;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usable_offset_bounds() {
        assert!(!is_usable_symbol_offset(0, 0x2000));
        assert!(!is_usable_symbol_offset(0x100, 0x800));
        assert!(is_usable_symbol_offset(0x1000, 0x3000));
        assert!(!is_usable_symbol_offset(0x2800, 0x3000));
        assert!(is_usable_symbol_offset(0x2000, 0x3000));
    }

    const IMGLEN: usize = 0x4000;
    const ANCHOR: i32 = 0x1000;
    const HOLE_END: i32 = ANCHOR + MAP_MAX_SIZE as i32;
    const AUTIASP: u32 = 0xD503_23BF;

    /// Image with a one-token-per-symbol kallsyms table at 0x3000 holding
    /// the map anchor plus `extra` (type, name, offset) symbols.
    fn map_kernel(extra: &[(u8, &str, i32)]) -> (Vec<u8>, Kallsym) {
        const BASE: u64 = 0xffff_ffc0_0800_0000;
        let mut syms = vec![(b'T', "tcp_init_sock", ANCHOR)];
        syms.extend_from_slice(extra);
        let mut img = vec![0u8; IMGLEN];
        let mut info = Kallsym {
            asm_ptr_size: 8,
            asm_long_size: 4,
            kallsyms_num_syms: syms.len() as i32,
            kernel_base: BASE,
            ..Default::default()
        };
        let mut tokens = 0x3000;
        let names = 0x3800;
        let addrs = 0x3c00;
        info.kallsyms_names_offset = names as i32;
        info.kallsyms_addresses_offset = addrs as i32;
        for (i, (ty, name, off)) in syms.iter().enumerate() {
            info.kallsyms_token_table[i] = tokens as i32;
            img[tokens] = *ty;
            img[tokens + 1..tokens + 1 + name.len()].copy_from_slice(name.as_bytes());
            tokens += name.len() + 2;
            img[names + i * 2] = 1;
            img[names + i * 2 + 1] = i as u8;
            let addr = BASE + *off as u64;
            img[addrs + i * 8..addrs + i * 8 + 8].copy_from_slice(&addr.to_le_bytes());
        }
        (img, info)
    }

    fn put(img: &mut [u8], off: i32, insn: u32) {
        img[off as usize..off as usize + 4].copy_from_slice(&insn.to_le_bytes());
    }

    fn get(img: &[u8], off: i32) -> u32 {
        u32::from_le_bytes(img[off as usize..off as usize + 4].try_into().unwrap())
    }

    #[test]
    fn map_pac_rewrite_stops_at_text_boundary() {
        let boundary = HOLE_END + 0x40;
        let (mut img, info) = map_kernel(&[
            (b'd', "some_data", HOLE_END + 0x10),
            (b'T', "next_func", boundary),
            (b't', "earlier_func", HOLE_END - 0x100),
        ]);
        put(&mut img, ANCHOR, PACIASP);
        put(&mut img, ANCHOR + 0x100, PACIBSP);
        put(&mut img, ANCHOR + 0x200, AUTIASP);
        put(&mut img, HOLE_END + 0x3c, AUTIASP);
        put(&mut img, boundary, PACIASP);
        let r = select_map_area(&info, &mut img, IMGLEN as i32, true).unwrap();
        assert_eq!(r, (ANCHOR, MAP_MAX_SIZE as i32, boundary));
        assert_eq!(get(&img, ANCHOR), BTI_C);
        assert_eq!(get(&img, ANCHOR + 0x100), BTI_C);
        assert_eq!(get(&img, ANCHOR + 0x200), NOP_INSN);
        assert_eq!(get(&img, HOLE_END + 0x3c), NOP_INSN);
        // the next function starts at the boundary and stays untouched
        assert_eq!(get(&img, boundary), PACIASP);
    }

    #[test]
    fn map_pac_rewrite_honours_weak_and_exact_boundary() {
        let (mut img, info) = map_kernel(&[
            (b'T', "far_func", HOLE_END + 0x80),
            (b'W', "weak_func", HOLE_END + 0x20),
        ]);
        put(&mut img, HOLE_END + 0x20, PACIASP);
        let r = select_map_area(&info, &mut img, IMGLEN as i32, true).unwrap();
        assert_eq!(r.2, HOLE_END + 0x20);
        assert_eq!(get(&img, HOLE_END + 0x20), PACIASP);

        let (mut img, info) = map_kernel(&[(b't', "next_func", HOLE_END)]);
        put(&mut img, HOLE_END - 4, AUTIASP);
        put(&mut img, HOLE_END, PACIASP);
        let r = select_map_area(&info, &mut img, IMGLEN as i32, true).unwrap();
        assert_eq!(r.2, HOLE_END);
        assert_eq!(get(&img, HOLE_END - 4), NOP_INSN);
        assert_eq!(get(&img, HOLE_END), PACIASP);
    }

    #[test]
    fn map_pac_rewrite_needs_bounded_aligned_end() {
        // only data after the hole: no text boundary
        let (mut img, info) = map_kernel(&[(b'D', "data", HOLE_END + 0x10)]);
        put(&mut img, ANCHOR, PACIASP);
        assert!(select_map_area(&info, &mut img, IMGLEN as i32, true).is_err());
        assert_eq!(get(&img, ANCHOR), PACIASP);

        let (mut img, info) = map_kernel(&[(b'T', "odd", HOLE_END + 2)]);
        assert!(select_map_area(&info, &mut img, IMGLEN as i32, true).is_err());

        // non-GKI kernels map from the anchor without rewriting
        let (mut img, info) = map_kernel(&[]);
        put(&mut img, ANCHOR, PACIASP);
        let r = select_map_area(&info, &mut img, IMGLEN as i32, false).unwrap();
        assert_eq!(r, (ANCHOR, MAP_MAX_SIZE as i32, ANCHOR));
        assert_eq!(get(&img, ANCHOR), PACIASP);
    }

    #[test]
    fn map_memblock_free_prefers_phys_variant() {
        let (img, info) = map_kernel(&[
            (b'T', "memblock_reserve", 0x1200),
            (b'T', "memblock_free", 0x1300),
            (b'T', "memblock_phys_free", 0x1400),
            (b'T', "memblock_alloc_try_nid", 0x1500),
        ]);
        let relo = fillin_map_symbol(&info, &img).unwrap().memblock_free_relo;
        assert_eq!(relo, 0x1400);
        let (img, info) = map_kernel(&[
            (b'T', "memblock_reserve", 0x1200),
            (b'T', "memblock_free", 0x1300),
            (b'T', "memblock_alloc_try_nid", 0x1500),
        ]);
        let relo = fillin_map_symbol(&info, &img).unwrap().memblock_free_relo;
        assert_eq!(relo, 0x1300);
    }

    #[test]
    fn align_helpers() {
        assert_eq!(align_floor(0x1234, 16), 0x1230);
        assert_eq!(align_ceil(0x1231, 16), 0x1240);
        assert_eq!(align_ceil(0x1230, 16), 0x1230);
    }
}
