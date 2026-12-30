#![allow(deprecated)]

use clap::Parser;

use trihelmctl::cli::{Cli, run};

fn main() {
    // reqwest/rustls can rely on the process-wide crypto provider for some TLS paths.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ошибка: не удалось запустить runtime: {e}");
            std::process::exit(1);
        }
    };
    let code = match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ошибка: {e}");
            e.code
        }
    };
    std::process::exit(code);
}
