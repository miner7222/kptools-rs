//! CLI dispatcher compatible with upstream KernelPatch kptools.

use std::path::PathBuf;

use kptools_base::{Error, Result};

use crate::patch::{self, ExtraConfig, PatchArgs};
use crate::preset::ExtraType;

pub fn version_u32() -> u32 {
    crate::preset::KP_VERSION_U32
}

pub fn main(argv: Vec<String>) -> Result<i32> {
    if argv.len() >= 2 && argv[1] == "dump-ota" {
        return Ok(dump_ota(&argv[0], &argv[1..]));
    }
    if argv.len() < 2 {
        print_usage(&argv);
        return Ok(1);
    }

    if argv.len() > 3 {
        match argv[1].as_str() {
            "unpack-bzimage" => {
                kptools_base::log::set_log_enable(true);
                let image = crate::x86_64::load_x86_bzimage(std::path::Path::new(&argv[2]))?;
                kptools_base::io::write_file(std::path::Path::new(&argv[3]), &image.flat)?;
                kptools_base::logi!(
                    "x86 flat kernel written: {}, size: 0x{:x}",
                    argv[3],
                    image.flat.len()
                );
                return Ok(0);
            }
            "repack-bzimage" => {
                kptools_base::log::set_log_enable(true);
                let mut image = crate::x86_64::load_x86_bzimage(std::path::Path::new(&argv[2]))?;
                crate::x86_64::write_x86_bzimage(&mut image, std::path::Path::new(&argv[3]))?;
                return Ok(0);
            }
            _ => {}
        }
    }

    if argv.len() > 2 {
        match argv[1].as_str() {
            "unpack" => {
                kptools_base::log::set_log_enable(true);
                crate::bootimg::extract_kernel(
                    std::path::Path::new(&argv[2]),
                    std::path::Path::new("kernel"),
                )?;
                return Ok(0);
            }
            "unpacknolog" => {
                crate::bootimg::extract_kernel(
                    std::path::Path::new(&argv[2]),
                    std::path::Path::new("kernel"),
                )?;
                return Ok(0);
            }
            "repack" => {
                kptools_base::log::set_log_enable(true);
                let out = if argv.len() > 3 {
                    &argv[3]
                } else {
                    "new-boot.img"
                };
                crate::bootimg::repack_bootimg(
                    std::path::Path::new(&argv[2]),
                    std::path::Path::new("kernel"),
                    std::path::Path::new(out),
                )?;
                return Ok(0);
            }
            "sha1" => {
                let h = crate::bootimg::calculate_sha1(std::path::Path::new(&argv[2]))?;
                for b in h {
                    print!("{b:02x}");
                }
                println!();
                return Ok(0);
            }
            _ => {}
        }
    }

    let mut cmd: Option<char> = None;
    let mut kimg: Option<PathBuf> = None;
    let mut kpimg: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut superkey: Option<String> = None;
    let mut root_skey = false;
    let mut additional = Vec::new();
    let mut extras = Vec::new();

    let mut i = 1usize;
    while i < argv.len() {
        match argv[i].as_str() {
            "-h" | "--help" => {
                cmd = Some('h');
                i += 1;
            }
            "-v" | "--version" => {
                cmd = Some('v');
                i += 1;
            }
            "-p" | "--patch" => {
                cmd = Some('p');
                i += 1;
            }
            "-u" | "--unpatch" => {
                cmd = Some('u');
                i += 1;
            }
            "-r" | "--resetkey" => {
                cmd = Some('r');
                i += 1;
            }
            "-d" | "--dump" => {
                cmd = Some('d');
                i += 1;
            }
            "-f" | "--flag" => {
                cmd = Some('f');
                i += 1;
            }
            "-l" | "--list" => {
                cmd = Some('l');
                i += 1;
            }
            "-i" | "--image" => {
                kimg = Some(next_arg(&argv, i)?.into());
                i += 2;
            }
            "-k" | "--kpimg" => {
                kpimg = Some(next_arg(&argv, i)?.into());
                i += 2;
            }
            "-o" | "--out" => {
                out = Some(next_arg(&argv, i)?.into());
                i += 2;
            }
            "-s" | "--skey" => {
                superkey = Some(next_arg(&argv, i)?.to_string());
                i += 2;
            }
            "-S" | "--root-skey" => {
                superkey = Some(next_arg(&argv, i)?.to_string());
                root_skey = true;
                i += 2;
            }
            "-a" | "--addition" => {
                additional.push(next_arg(&argv, i)?.to_string());
                i += 2;
            }
            "-M" | "--embed-extra-path" => {
                let p = PathBuf::from(next_arg(&argv, i)?);
                extras.push(ExtraConfig::from_path(&p, ExtraType::Kpm)?);
                i += 2;
            }
            "-T" | "--extra-type" => {
                let value = next_arg(&argv, i)?;
                let ty = ExtraType::from_str_tag(value)
                    .ok_or_else(|| Error::invalid_arg(format!("invalid extra type: {value}")))?;
                if let Some(last) = extras.last_mut() {
                    last.extra_type = ty;
                    last.item.extra_type = ty.as_i32();
                }
                i += 2;
            }
            "-N" | "--extra-name" => {
                if let Some(last) = extras.last_mut() {
                    last.set_name = Some(next_arg(&argv, i)?.to_string());
                }
                i += 2;
            }
            "-V" | "--extra-event" => {
                if let Some(last) = extras.last_mut() {
                    last.set_event = Some(next_arg(&argv, i)?.to_string());
                }
                i += 2;
            }
            "-A" | "--extra-args" => {
                if let Some(last) = extras.last_mut() {
                    last.set_args = Some(next_arg(&argv, i)?.to_string());
                }
                i += 2;
            }
            other => {
                eprintln!("unknown flag: {other}");
                return Ok(1);
            }
        }
    }

    match cmd {
        Some('h') => {
            print_usage(&argv);
            Ok(0)
        }
        Some('v') => {
            println!("{:x}", version_u32());
            Ok(0)
        }
        Some('p') => {
            let kimg = kimg.ok_or_else(|| Error::invalid_arg("missing -i"))?;
            let kpimg = kpimg.ok_or_else(|| Error::invalid_arg("missing -k"))?;
            let out = out.ok_or_else(|| Error::invalid_arg("missing -o"))?;
            let (skey, root) = match superkey {
                Some(s) => (s, root_skey),
                None => (String::new(), true),
            };
            if crate::bootimg::is_bootimg(&kimg) {
                kptools_base::log::set_log_enable(true);
                kptools_base::logi!("detected Android boot image, patching kernel in place");
                crate::bootimg::patch_bootimg(
                    &kimg,
                    &kpimg,
                    &out,
                    &skey,
                    root,
                    &additional,
                    extras,
                )?;
            } else {
                patch::patch_update_img(PatchArgs {
                    kimg_path: &kimg,
                    kpimg_path: &kpimg,
                    out_path: &out,
                    superkey: &skey,
                    root_key: root,
                    additional,
                    extras,
                })?;
            }
            Ok(0)
        }
        Some('u') => {
            let kimg = kimg.ok_or_else(|| Error::invalid_arg("missing -i"))?;
            let out = out.ok_or_else(|| Error::invalid_arg("missing -o"))?;
            patch::unpatch_img(&kimg, &out)?;
            Ok(0)
        }
        Some('r') => {
            let kimg = kimg.ok_or_else(|| Error::invalid_arg("missing -i"))?;
            let out = out.ok_or_else(|| Error::invalid_arg("missing -o"))?;
            let skey = superkey.ok_or_else(|| Error::invalid_arg("missing -s"))?;
            patch::reset_key(&kimg, &out, &skey)?;
            Ok(0)
        }
        Some('d') => {
            let kimg = kimg.ok_or_else(|| Error::invalid_arg("missing -i"))?;
            patch::dump_kallsym_path(&kimg)?;
            Ok(0)
        }
        Some('f') => {
            let kimg = kimg.ok_or_else(|| Error::invalid_arg("missing -i"))?;
            patch::dump_ikconfig_path(&kimg)?;
            Ok(0)
        }
        Some('l') => {
            if let Some(kimg) = kimg {
                patch::print_image_patch_info_path(&kimg)?;
                return Ok(0);
            }
            if let Some(cfg) = extras.first() {
                if cfg.is_path && cfg.extra_type == ExtraType::Kpm {
                    let info = crate::kpm::get_kpm_info(&cfg.data)?;
                    println!("{}", crate::kpm::INFO_EXTRA_KPM_SESSION);
                    println!("name={}", info.name.as_deref().unwrap_or(""));
                    println!("version={}", info.version.as_deref().unwrap_or(""));
                    println!("license={}", info.license.as_deref().unwrap_or(""));
                    println!("author={}", info.author.as_deref().unwrap_or(""));
                    println!("description={}", info.description.as_deref().unwrap_or(""));
                    return Ok(0);
                }
            }
            if let Some(kpimg) = kpimg {
                patch::print_kp_image_info_path(&kpimg)?;
                return Ok(0);
            }
            Err(Error::invalid_arg("missing -i / -M / -k for -l"))
        }
        _ => {
            print_usage(&argv);
            Ok(1)
        }
    }
}

fn next_arg(argv: &[String], i: usize) -> Result<&str> {
    argv.get(i + 1)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_arg(format!("missing value after {}", argv[i])))
}

fn print_usage(argv: &[String]) {
    let prog = argv.first().map(|s| s.as_str()).unwrap_or("kptools");
    eprintln!(
        concat!(
            "Kernel Image Patch Tools. version: {:x}\n",
            "\n",
            "Usage: {} COMMAND [Options...]\n",
            "\n",
            "COMMAND:\n",
            "  -h, --help                       Print this message.\n",
            "  -v, --version                    Print version number.\n",
            "  -p, --patch                      Patch kernel image with a kpimg + superkey.\n",
            "                                   If -i is an Android boot image (ANDROID! magic), the kernel is extracted,\n",
            "                                   patched and the boot image is repacked automatically in one step.\n",
            "  -u, --unpatch                    Unpatch a previously-patched image.\n",
            "  -r, --resetkey                   Reset the superkey of a patched image.\n",
            "  -d, --dump                       Dump kallsyms table of arm64 or x86_64 kernel image.\n",
            "  -f, --flag                       Dump in-kernel CONFIG (IKCFG) if embedded.\n",
            "  -l, --list                       Print kpimg/KPM/kernel image info.\n",
            "  unpack-bzimage <bzImage> <kernel> Unpack an x86 bzImage to a flat kernel.\n",
            "  repack-bzimage <bzImage> <output> Repack an x86 bzImage payload.\n",
            "Extract OTA payload: dump-ota <url_or_file> [-p boot] [-o out] [-l] [-x proxy] [-I]\n",
            "\n",
            "Options:\n",
            "  -i, --image PATH                 Kernel image path.\n",
            "  -k, --kpimg PATH                 KernelPatch image path.\n",
            "  -s, --skey KEY                   Set the superkey directly.\n",
            "  -S, --root-skey KEY              Set the root-superkey via SHA-256.\n",
            "  -o, --out PATH                   Patched image path.\n",
            "  -a, --addition KEY=VALUE         Add a key=value line to the addition block.\n",
            "  -M, --embed-extra-path PATH      Embed a KPM (.kpm file).\n",
            "  -T, --extra-type TYPE            Type of the previous -M entry.\n",
            "  -N, --extra-name NAME            Name override.\n",
            "  -V, --extra-event EVENT          Trigger event.\n",
            "  -A, --extra-args ARGS            Arguments.\n",
        ),
        version_u32(),
        prog
    );
}

/// Upstream accepts at most this many `-H` values; extras are ignored.
const DUMP_OTA_MAX_HEADERS: usize = 32;

/// Result of parsing the `dump-ota` arguments.
#[derive(Debug)]
enum DumpOtaArgs {
    /// `-h`: print the usage, exit 0.
    Help,
    /// getopt error (message, if any) or missing source: usage, exit 1.
    Usage(Option<String>),
    /// A URL given to `-p`: fatal error message, exit 1.
    Fatal(String),
    Run(crate::payload::DumpOpts),
}

#[derive(Clone, Copy, PartialEq)]
enum OtaOpt {
    Help,
    List,
    Partitions,
    Out,
    Header,
    Proxy,
    Timeout,
    CaCert,
    Insecure,
    NoVerify,
}

impl OtaOpt {
    fn takes_arg(self) -> bool {
        matches!(
            self,
            Self::Partitions
                | Self::Out
                | Self::Header
                | Self::Proxy
                | Self::Timeout
                | Self::CaCert
        )
    }
}

const OTA_LONG_OPTS: [(&str, OtaOpt); 10] = [
    ("help", OtaOpt::Help),
    ("list", OtaOpt::List),
    ("partitions", OtaOpt::Partitions),
    ("out", OtaOpt::Out),
    ("header", OtaOpt::Header),
    ("proxy", OtaOpt::Proxy),
    ("timeout", OtaOpt::Timeout),
    ("ca-cert", OtaOpt::CaCert),
    ("insecure", OtaOpt::Insecure),
    ("no-verify", OtaOpt::NoVerify),
];

fn ota_short_opt(c: char) -> Option<OtaOpt> {
    Some(match c {
        'h' => OtaOpt::Help,
        'l' => OtaOpt::List,
        'p' => OtaOpt::Partitions,
        'o' => OtaOpt::Out,
        'H' => OtaOpt::Header,
        'x' => OtaOpt::Proxy,
        't' => OtaOpt::Timeout,
        'C' => OtaOpt::CaCert,
        'I' => OtaOpt::Insecure,
        _ => return None,
    })
}

/// C `atoi`: leading whitespace, optional sign, digits; saturates at the
/// `int` range instead of overflowing.
fn c_atoi(s: &str) -> i64 {
    let t = s.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut v: i64 = 0;
    for b in digits.bytes().take_while(u8::is_ascii_digit) {
        v = (v * 10 + (b - b'0') as i64).min(i32::MAX as i64 + 1);
    }
    let v = if neg { -v } else { v };
    v.clamp(i32::MIN as i64, i32::MAX as i64)
}

/// Applies one parsed option; returns the final result for `-h`.
fn apply_ota_opt(
    opts: &mut crate::payload::DumpOpts,
    opt: OtaOpt,
    value: String,
) -> Option<DumpOtaArgs> {
    match opt {
        OtaOpt::Help => return Some(DumpOtaArgs::Help),
        OtaOpt::List => opts.list_only = true,
        OtaOpt::Partitions => opts.partitions = Some(value),
        OtaOpt::Out => opts.out_path = Some(PathBuf::from(value)),
        OtaOpt::Header => {
            if opts.headers.len() < DUMP_OTA_MAX_HEADERS {
                opts.headers.push(value);
            }
        }
        OtaOpt::Proxy => opts.proxy_url = Some(value),
        OtaOpt::Timeout => {
            let t = c_atoi(&value);
            opts.timeout_sec = if t <= 0 { 10 } else { t as u32 };
        }
        OtaOpt::CaCert => opts.ca_cert_path = Some(PathBuf::from(value)),
        OtaOpt::Insecure => opts.insecure = true,
        OtaOpt::NoVerify => opts.verify_hash = false,
    }
    None
}

/// Parses `dump-ota` arguments like upstream's getopt_long loop
/// (`hlp:o:H:x:t:C:I` plus long options and unique long prefixes). The
/// source is the first non-option argument wherever it appears; later
/// non-option arguments are ignored. `args[0]` is `dump-ota`.
fn parse_dump_ota_args(args: &[String]) -> DumpOtaArgs {
    let name = args.first().map_or("dump-ota", String::as_str);
    let mut opts = crate::payload::DumpOpts {
        source: String::new(),
        partitions: Some("boot".to_string()),
        out_path: None,
        proxy_url: None,
        ca_cert_path: None,
        headers: Vec::new(),
        timeout_sec: 10,
        list_only: false,
        insecure: false,
        verify_hash: true,
    };
    let mut source: Option<String> = None;
    let mut only_operands = false;

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        if only_operands || arg == "-" || !arg.starts_with('-') {
            if source.is_none() {
                source = Some(arg.clone());
            }
            continue;
        }
        if arg == "--" {
            only_operands = true;
            continue;
        }

        if let Some(long) = arg.strip_prefix("--") {
            let (key, inline) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (long, None),
            };
            let exact = OTA_LONG_OPTS.iter().find(|(n, _)| *n == key);
            let matches: Vec<_> = match exact {
                Some(e) => vec![e],
                None => OTA_LONG_OPTS
                    .iter()
                    .filter(|(n, _)| n.starts_with(key))
                    .collect(),
            };
            let (full, opt) = match matches.as_slice() {
                [one] => **one,
                [] => {
                    return DumpOtaArgs::Usage(Some(format!(
                        "{name}: unrecognized option '--{key}'"
                    )))
                }
                many => {
                    let list: Vec<String> = many.iter().map(|(n, _)| format!("'--{n}'")).collect();
                    return DumpOtaArgs::Usage(Some(format!(
                        "{name}: option '--{key}' is ambiguous; possibilities: {}",
                        list.join(" ")
                    )));
                }
            };
            if !opt.takes_arg() && inline.is_some() {
                return DumpOtaArgs::Usage(Some(format!(
                    "{name}: option '--{full}' doesn't allow an argument"
                )));
            }
            let value = match inline {
                Some(v) => v,
                None if !opt.takes_arg() => String::new(),
                None => match args.get(i) {
                    Some(v) => {
                        i += 1;
                        v.clone()
                    }
                    None => {
                        return DumpOtaArgs::Usage(Some(format!(
                            "{name}: option '--{full}' requires an argument"
                        )))
                    }
                },
            };
            if let Some(done) = apply_ota_opt(&mut opts, opt, value) {
                return done;
            }
            continue;
        }

        let chars: Vec<char> = arg[1..].chars().collect();
        let mut k = 0;
        while k < chars.len() {
            let c = chars[k];
            k += 1;
            let Some(opt) = ota_short_opt(c) else {
                return DumpOtaArgs::Usage(Some(format!("{name}: invalid option -- '{c}'")));
            };
            let value = if !opt.takes_arg() {
                String::new()
            } else if k < chars.len() {
                let rest = chars[k..].iter().collect();
                k = chars.len();
                rest
            } else if let Some(v) = args.get(i) {
                i += 1;
                v.clone()
            } else {
                return DumpOtaArgs::Usage(Some(format!(
                    "{name}: option requires an argument -- '{c}'"
                )));
            };
            if let Some(done) = apply_ota_opt(&mut opts, opt, value) {
                return done;
            }
        }
    }

    let Some(source) = source else {
        return DumpOtaArgs::Usage(None);
    };
    opts.source = source;
    if let Some(p) = opts.partitions.as_deref() {
        if p.contains("://") {
            return DumpOtaArgs::Fatal(format!(
                "invalid -p/--partitions value '{p}' (use -x/--proxy for proxy URL)"
            ));
        }
    }
    DumpOtaArgs::Run(opts)
}

fn print_dump_ota_usage(prog: &str) {
    print!(
        concat!(
            "Usage: {} dump-ota <URL_OR_FILE> [Options...]\n\n",
            "Extract partitions (default: boot) directly from a remote HTTP/HTTPS OTA ZIP\n",
            "via HTTP Range requests or from a local OTA ZIP / payload.bin.\n\n",
            "Options:\n",
            "  -p, --partitions LIST   Comma-separated partitions or 'all' (default: boot)\n",
            "  -o, --out PATH          Output file (single partition) or directory\n",
            "  -l, --list              List partitions and hashes in payload manifest\n",
            "  -H, --header HDR        Extra HTTP header, e.g. 'Cookie: ...' (repeatable)\n",
            "  -x, --proxy URL         HTTP proxy URL (or set HTTPS_PROXY / HTTP_PROXY)\n",
            "  -t, --timeout SEC       Network connect/IO timeout in seconds (default: 10)\n",
            "  -C, --ca-cert PATH      CA certificate file or directory\n",
            "  -I, --insecure          Skip TLS certificate verification\n",
            "      --no-verify         Skip SHA-256 verification\n",
            "  -h, --help              Print this message\n",
        ),
        prog
    );
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
}

/// `kptools dump-ota ...`; returns the process exit code. Failures are
/// logged where they happen, as upstream does.
fn dump_ota(prog: &str, args: &[String]) -> i32 {
    match parse_dump_ota_args(args) {
        DumpOtaArgs::Help => {
            print_dump_ota_usage(prog);
            0
        }
        DumpOtaArgs::Usage(msg) => {
            if let Some(msg) = msg {
                eprintln!("{msg}");
            }
            print_dump_ota_usage(prog);
            1
        }
        DumpOtaArgs::Fatal(msg) => {
            eprintln!("[-] {msg}");
            1
        }
        DumpOtaArgs::Run(opts) => {
            kptools_base::log::set_log_enable(true);
            match crate::payload::dump(&opts) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> DumpOtaArgs {
        let v: Vec<String> = std::iter::once("dump-ota")
            .chain(args.iter().copied())
            .map(String::from)
            .collect();
        parse_dump_ota_args(&v)
    }

    fn run(args: &[&str]) -> crate::payload::DumpOpts {
        match parse(args) {
            DumpOtaArgs::Run(o) => o,
            other => panic!("{args:?}: {other:?}"),
        }
    }

    fn usage_msg(args: &[&str]) -> Option<String> {
        match parse(args) {
            DumpOtaArgs::Usage(m) => m,
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[test]
    fn dump_ota_defaults_and_source_position() {
        let o = run(&["ota.zip"]);
        assert_eq!(o.source, "ota.zip");
        assert_eq!(o.partitions.as_deref(), Some("boot"));
        assert_eq!(o.out_path, None);
        assert_eq!(o.timeout_sec, 10);
        assert!(o.verify_hash && !o.list_only && !o.insecure);
        assert!(o.headers.is_empty());

        // Source before, between and after options; extra operands ignored.
        for args in [
            &["ota.zip", "-p", "init_boot", "-o", "out"][..],
            &["-p", "init_boot", "ota.zip", "-o", "out", "second"],
            &["-p", "init_boot", "-o", "out", "ota.zip"],
            &["-pinit_boot", "--out=out", "--", "ota.zip"],
            &["--partitions", "init_boot", "--o", "out", "ota.zip"],
        ] {
            let o = run(args);
            assert_eq!(o.source, "ota.zip", "{args:?}");
            assert_eq!(o.partitions.as_deref(), Some("init_boot"), "{args:?}");
            assert_eq!(o.out_path, Some(PathBuf::from("out")), "{args:?}");
        }
        // `-` and anything after `--` are operands.
        assert_eq!(run(&["-", "x"]).source, "-");
        assert_eq!(run(&["--", "-l"]).source, "-l");
    }

    #[test]
    fn dump_ota_flags_and_values() {
        let o = run(&[
            "-lI",
            "--no-verify",
            "-x",
            "http://proxy:3128",
            "-C",
            "ca.pem",
            "-t",
            "25",
            "https://h/ota.zip",
        ]);
        assert!(o.list_only && o.insecure && !o.verify_hash);
        assert_eq!(o.proxy_url.as_deref(), Some("http://proxy:3128"));
        assert_eq!(o.ca_cert_path, Some(PathBuf::from("ca.pem")));
        assert_eq!(o.timeout_sec, 25);
        assert_eq!(o.source, "https://h/ota.zip");
        assert!(!run(&["s", "--no"]).verify_hash);
        assert!(run(&["s", "--insecure", "--list"]).list_only);

        // atoi semantics; non-positive falls back to 10.
        for (t, want) in [
            ("0", 10),
            ("-5", 10),
            ("abc", 10),
            (" 7x", 7),
            ("+3", 3),
            ("99999999999", i32::MAX as u32),
        ] {
            assert_eq!(run(&["s", "-t", t]).timeout_sec, want, "{t}");
        }
        // An empty -p is kept; selection treats it as the default.
        assert_eq!(run(&["s", "-p", ""]).partitions.as_deref(), Some(""));
    }

    #[test]
    fn dump_ota_headers_capped_at_32() {
        let mut args: Vec<String> = Vec::new();
        for n in 0..33 {
            args.push("-H".into());
            args.push(format!("X-H{n}: v"));
        }
        args.push("src".into());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = run(&refs);
        assert_eq!(o.headers.len(), 32);
        assert_eq!(o.headers[0], "X-H0: v");
        assert_eq!(o.headers[31], "X-H31: v");
        assert_eq!(
            run(&["src", "--header=Cookie: a=b"]).headers,
            ["Cookie: a=b"]
        );
    }

    #[test]
    fn dump_ota_rejects_url_partitions() {
        for p in ["http://x", "https://x/y", "ftp://x", "boot,a://b"] {
            match parse(&["ota.zip", "-p", p]) {
                DumpOtaArgs::Fatal(m) => assert_eq!(
                    m,
                    format!("invalid -p/--partitions value '{p}' (use -x/--proxy for proxy URL)")
                ),
                other => panic!("{p}: {other:?}"),
            }
        }
        // Without a source the usage wins, as upstream checks it first.
        assert_eq!(usage_msg(&["-p", "http://x"]), None);
    }

    #[test]
    fn dump_ota_help_and_usage_errors() {
        assert!(matches!(parse(&["-h"]), DumpOtaArgs::Help));
        assert!(matches!(
            parse(&["src", "--help", "--bogus"]),
            DumpOtaArgs::Help
        ));
        assert_eq!(usage_msg(&[]), None);
        assert_eq!(usage_msg(&["-l"]), None);
        assert_eq!(
            usage_msg(&["src", "-z"]).as_deref(),
            Some("dump-ota: invalid option -- 'z'")
        );
        assert_eq!(
            usage_msg(&["src", "-lz"]).as_deref(),
            Some("dump-ota: invalid option -- 'z'")
        );
        assert_eq!(
            usage_msg(&["src", "-p"]).as_deref(),
            Some("dump-ota: option requires an argument -- 'p'")
        );
        assert_eq!(
            usage_msg(&["src", "--out"]).as_deref(),
            Some("dump-ota: option '--out' requires an argument")
        );
        assert_eq!(
            usage_msg(&["src", "--bogus"]).as_deref(),
            Some("dump-ota: unrecognized option '--bogus'")
        );
        assert_eq!(
            usage_msg(&["src", "--list=1"]).as_deref(),
            Some("dump-ota: option '--list' doesn't allow an argument")
        );
        assert_eq!(
            usage_msg(&["src", "--p", "x"]).as_deref(),
            Some("dump-ota: option '--p' is ambiguous; possibilities: '--partitions' '--proxy'")
        );
        // A bad option stops parsing before a later -h.
        assert!(usage_msg(&["--bogus", "-h"]).is_some());
    }

    #[test]
    fn dump_ota_dispatch_exit_codes() {
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(main(argv(&["kptools", "dump-ota", "-h"])).unwrap(), 0);
        assert_eq!(main(argv(&["kptools", "dump-ota"])).unwrap(), 1);
        assert_eq!(
            main(argv(&["kptools", "dump-ota", "x", "-p", "http://x"])).unwrap(),
            1
        );
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.zip");
        assert_eq!(
            main(argv(&["kptools", "dump-ota", missing.to_str().unwrap()])).unwrap(),
            1
        );
    }
}
