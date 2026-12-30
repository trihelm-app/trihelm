//! Trihelm agent CLI: `serve`, `init`, `passwd`, `pair`, `fingerprint`, `totp`, `unblock`, `status`.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use trihelm_agent::config::AppConfig;
use trihelm_agent::server::{
    load_or_create_master_key, open_auth_offline, start_agent, status_json,
};
use trihelm_agent::tls::ensure_identity;
use trihelm_agent::{crypto, storage};

#[derive(Parser)]
#[command(name = "trihelm-agent", version, about = "Trihelm home-server agent")]
struct Cli {
    /// Path to trihelm.toml (default: /etc/trihelm/trihelm.toml, then legacy /etc/panel/panel.toml).
    #[arg(long, global = true, env = "TRIHELM_CONFIG")]
    config: Option<PathBuf>,
    /// Override data directory.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Override listen address.
    #[arg(long, global = true)]
    bind: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the agent in the foreground (default).
    Serve,
    /// Create the owner account: password, TOTP secret and recovery codes.
    Init {
        /// Password. If omitted, reads stdin (echo is disabled on an interactive TTY);
        /// `TRIHELM_PASSWORD` env is also honored via the long flag.
        #[arg(long, env = "TRIHELM_PASSWORD")]
        password: Option<String>,
    },
    /// Reset the owner password offline (revokes all devices).
    Passwd {
        /// Password. If omitted, reads stdin (echo is disabled on an interactive TTY);
        /// `TRIHELM_PASSWORD` env is also honored via the long flag.
        #[arg(long, env = "TRIHELM_PASSWORD")]
        password: Option<String>,
    },
    /// Create a one-time pairing code for a new device.
    Pair,
    /// Print the SHA-256 fingerprint of the LAN TLS certificate.
    Fingerprint,
    /// Print the current TOTP code (local emergency/test helper).
    Totp,
    /// Clear the account lockout counter.
    Unblock,
    /// Show configuration and initialization state.
    Status,
}

fn load_config(cli: &Cli) -> anyhow::Result<AppConfig> {
    let path = cli
        .config
        .clone()
        .or_else(|| std::env::var_os("PANEL_CONFIG").map(PathBuf::from))
        .or_else(|| {
            for candidate in ["/etc/trihelm/trihelm.toml", "/etc/panel/panel.toml"] {
                let p = PathBuf::from(candidate);
                if p.exists() {
                    return Some(p);
                }
            }
            None
        });
    let mut cfg = AppConfig::load_or_default(path.as_deref())?;
    if let Some(d) = &cli.data_dir {
        cfg.data_dir = d.clone();
    }
    if let Some(b) = &cli.bind {
        cfg.bind = b.clone();
    }
    Ok(cfg)
}

/// Read the password from `--password`/`TRIHELM_PASSWORD`, or from stdin. When stdin is
/// an interactive Unix TTY, terminal echo is disabled while reading; piped stdin works too.
fn read_password(arg: Option<String>) -> anyhow::Result<String> {
    if let Some(p) = arg {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("PANEL_PASSWORD")
        && !p.is_empty()
    {
        return Ok(p);
    }
    eprint!("Пароль: ");
    std::io::stderr().flush().ok();
    let line = read_password_line()?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        anyhow::bail!("пустой пароль");
    }
    Ok(pw)
}

fn read_password_line() -> anyhow::Result<String> {
    #[cfg(unix)]
    {
        if let Some(line) = read_line_no_echo()? {
            return Ok(line);
        }
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

#[cfg(unix)]
fn read_line_no_echo() -> anyhow::Result<Option<String>> {
    use std::os::fd::AsRawFd;
    let stdin = std::io::stdin();
    let fd = stdin.as_raw_fd();
    if unsafe { libc::isatty(fd) } != 1 {
        return Ok(None);
    }
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        return Ok(None);
    }
    struct Restore {
        fd: i32,
        term: libc::termios,
        active: bool,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    libc::tcsetattr(self.fd, libc::TCSANOW, &self.term);
                }
            }
        }
    }
    let mut hidden = original;
    hidden.c_lflag &= !libc::ECHO;
    let mut restore = Restore {
        fd,
        term: original,
        active: false,
    };
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } == 0 {
        restore.active = true;
    }
    let mut line = String::new();
    let res = stdin.lock().read_line(&mut line);
    drop(restore);
    eprintln!();
    res?;
    Ok(Some(line))
}

fn print_qr(uri: &str) {
    if let Ok(code) = qrcode::QrCode::new(uri.as_bytes()) {
        let rendered = code
            .render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build();
        println!("{rendered}");
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = match load_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Ошибка конфигурации: {e}");
            std::process::exit(2);
        }
    };
    let result: anyhow::Result<()> = match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => run_serve(cfg).await,
        Command::Init { password } => run_init(cfg, password).await,
        Command::Passwd { password } => run_passwd(cfg, password).await,
        Command::Pair => run_pair(cfg).await,
        Command::Fingerprint => run_fingerprint(cfg).await,
        Command::Totp => run_totp(cfg).await,
        Command::Unblock => run_unblock(cfg).await,
        Command::Status => run_status(cfg).await,
    };
    if let Err(e) = result {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}

async fn run_serve(cfg: AppConfig) -> anyhow::Result<()> {
    let handle = start_agent(cfg.clone()).await?;
    println!(
        "trihelm-agent {} слушает https://{}",
        trihelm_protocol::VERSION,
        handle.addr
    );
    if let Some(fp) = &handle.tls_fingerprint {
        println!("TLS fingerprint (SHA-256): {fp}");
    }
    println!("health: http://{}/health", handle.health_addr);
    if let Some(addr) = handle.loopback_addr {
        println!("loopback HTTP (OpenTunnel target): http://{addr}");
    }
    if !handle.state.auth.is_initialized().await.unwrap_or(false) {
        println!("Внимание: панель не инициализирована. Выполните: trihelm-agent init");
    }
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = sigterm.recv() => {},
    }
    handle.shutdown().await;
    Ok(())
}

async fn run_init(cfg: AppConfig, password: Option<String>) -> anyhow::Result<()> {
    let pw = read_password(password)?;
    let (auth, _master, _pool, _audit) = open_auth_offline(&cfg).await?;
    match auth.init_admin(&pw).await {
        Ok(res) => {
            println!("Учётная запись: {}", res.username);
            println!("TOTP secret: {}", res.totp_secret_base32);
            println!("otpauth URI: {}", res.otpauth_uri);
            print_qr(&res.otpauth_uri);
            println!("Резервные коды (показываются один раз):");
            for c in &res.recovery_codes {
                println!("  {c}");
            }
            Ok(())
        }
        Err(trihelm_agent::auth::AuthError::AlreadyInitialized) => {
            anyhow::bail!("панель уже инициализирована; сброс пароля: trihelm-agent passwd")
        }
        Err(e) => Err(anyhow::anyhow!(e.to_string())),
    }
}

async fn run_passwd(cfg: AppConfig, password: Option<String>) -> anyhow::Result<()> {
    let pw = read_password(password)?;
    let (auth, _m, _p, _a) = open_auth_offline(&cfg).await?;
    auth.reset_password_local(&pw)
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!("Пароль изменён, все устройства и сессии отозваны.");
    Ok(())
}

async fn run_pair(cfg: AppConfig) -> anyhow::Result<()> {
    let (auth, _m, _p, _a) = open_auth_offline(&cfg).await?;
    let res = auth
        .pair_start_local()
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!(
        "Код сопряжения (действует {} с): {}",
        res.expires_in, res.code
    );
    Ok(())
}

async fn run_fingerprint(cfg: AppConfig) -> anyhow::Result<()> {
    let id = ensure_identity(
        &cfg.tls_cert_path(),
        &cfg.tls_key_path(),
        &cfg.tls.san_ips,
        &cfg.tls.san_dns,
    )?;
    println!("{}", id.fingerprint);
    Ok(())
}

async fn run_totp(cfg: AppConfig) -> anyhow::Result<()> {
    let (auth, _m, _p, _a) = open_auth_offline(&cfg).await?;
    let code = auth
        .local_totp_code()
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!("{code}");
    Ok(())
}

async fn run_unblock(cfg: AppConfig) -> anyhow::Result<()> {
    let (auth, _m, _p, _a) = open_auth_offline(&cfg).await?;
    auth.unblock()
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!("Блокировка снята.");
    Ok(())
}

async fn run_status(cfg: AppConfig) -> anyhow::Result<()> {
    let _ = (
        load_or_create_master_key,
        crypto::sha256_hex,
        storage::open_db,
    );
    let v = status_json(&cfg).await?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
