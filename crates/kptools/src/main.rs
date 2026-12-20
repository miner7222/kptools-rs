//! kptools binary entry point.

fn main() {
    let code = match kptools::cli::main(std::env::args().collect()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("[-] {e}");
            1
        }
    };
    std::process::exit(code);
}
