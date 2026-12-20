# kptools-rs

A pure-Rust implementation of the KernelPatch userspace tools. It patches arm64
raw kernel images and x86_64 `bzImage` kernels with a `kpimg`, extracts
partitions from OTA packages, and runs no external programs: compression, TLS
and HTTP are handled in-process.

The userspace port tracks [KernelPatch 0.14.0](https://github.com/bmax121/KernelPatch/releases/tag/0.14.0)
(`48c21d793958d9f026c85ef815283718fc5cacdd`); kernel runtime changes are
outside this crate. For arm64 kernels and boot images, patch, unpatch, reset-key
and repack output is byte-identical to upstream's C `kptools`. Repacking an
image with an AVB footer keeps the metadata bytes but does not re-sign it.

## Build

```sh
cargo build --release
```

The binary is written to `target/release/kptools` (`kptools.exe` on Windows).

## CLI

```text
kptools unpack  <boot.img>                             # writes ./kernel
kptools repack  <boot.img> [out]                       # reads ./kernel
kptools sha1    <file>
kptools unpack-bzimage <bzImage> <kernel>              # writes flat x86_64 kernel
kptools repack-bzimage <bzImage> <output>              # recompresses x86_64 payload

kptools -p  -i <kimg>  -k <kpimg>  {-s <skey> | -S <skey>}  -o <out>
           [-a KEY=VALUE]...
           [-M <kpm> [-T <type>] [-N <name>] [-V <event>] [-A <args>]]...
kptools -u  -i <kimg>   -o <out>
kptools -r  -i <kimg>  -s <skey>  -o <out>
kptools -d  -i <kimg>                                   # arm64/x86_64 kallsyms
kptools -f  -i <kimg>                                   # arm64/x86_64 IKCONFIG
kptools -l  {-i <kimg> | -k <kpimg> | -M <kpm>}
kptools -v
kptools -h

kptools dump-ota <url_or_file> [-p <list>|all] [-o <out>] [-l]
           [-H <header>]... [-x <proxy>] [-t <sec>] [-C <ca>] [-I] [--no-verify]
```

## OTA payload extraction

`dump-ota` lists or extracts partitions (`boot` by default) from a full OTA
ZIP or a raw `payload.bin`. A local file is read in place; an `http://` or
`https://` URL is read with HTTP Range requests, so only the ZIP directory, the
manifest and the data of the selected partitions are downloaded. `-o` names the output file for one
partition or the directory for several. Each operation blob is checked against
its SHA-256 when the manifest has one, and each partition against its final
SHA-256 unless `--no-verify` is given. A partition that needs incremental (delta)
operations cannot be extracted, and a partition name containing a path separator
or `..` is refused.

Proxies come from `-x` or `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`, and
`NO_PROXY` is honoured. Trust anchors come from `-C` (a file, or on non-Windows
also a directory), else `SSL_CERT_FILE`/`SSL_CERT_DIR`, else the usual Linux and
Android bundle paths, else the Windows root store. Differences from upstream:
TLS is rustls, so TLS 1.0/1.1 and non-ECDHE cipher suites are not offered; the
certificate of an IP-literal URL is checked against that IP; the source may be
given before or after the options.

## Library usage

```rust
use kptools::bootimg;
use kptools::patch::{self, ExtraConfig, PatchArgs};
use kptools::preset::ExtraType;

bootimg::extract_kernel(
    std::path::Path::new("boot.img"),
    std::path::Path::new("kernel"),
)?;

let extras = vec![ExtraConfig::from_path(
    std::path::Path::new("nohello.kpm"),
    ExtraType::Kpm,
)?];
patch::patch_update_img(PatchArgs {
    kimg_path: std::path::Path::new("kernel"),
    kpimg_path: std::path::Path::new("kpimg"),
    out_path: std::path::Path::new("kernel.out"),
    superkey: "mysecret",
    root_key: false,
    additional: Vec::new(),
    extras,
})?;

bootimg::repack_bootimg(
    std::path::Path::new("boot.img"),
    std::path::Path::new("kernel.out"),
    std::path::Path::new("new-boot.img"),
)?;
```

`kptools::Error` and `kptools::Result` are re-exported from `kptools-base`.
Library entry points return `Result` instead of terminating the host process.

## x86_64 support

The x86_64 path is experimental and has not been validated end-to-end against a
bootable `bzImage`. x86_64 patching rejects KPM extras and `-a` additional
properties. Upstream recompresses the payload with external `gzip` and `7z`;
kptools-rs uses flate2 and, when that stream does not fit the original slot,
zopfli, so repacked `bzImage` files are not byte-identical to upstream's.

## License

Licensed under the GNU General Public License, version 2 or later
(`GPL-2.0-or-later`).
