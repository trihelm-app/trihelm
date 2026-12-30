//! `trihelm-helper`: typed privileged helper started by systemd socket activation.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use trihelm_helper::HelperServerConfig;
use trihelm_helper::serve;

#[derive(Parser)]
#[command(name = "trihelm-helper", version, about = "Trihelm privileged helper")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the helper server on the systemd-activated socket (fd 3) or --socket.
    Serve {
        /// Unix socket path when not started via systemd socket activation.
        #[arg(long, default_value = "/run/trihelm/helper.sock")]
        socket: PathBuf,
        /// Allow this numeric uid (overrides --allow-user / TRIHELM_AGENT_USER).
        #[arg(long)]
        allow_uid: Option<u32>,
        /// Allowed user name (default: admin, env TRIHELM_AGENT_USER).
        #[arg(long, env = "TRIHELM_AGENT_USER", default_value = "admin")]
        allow_user: String,
    },
    /// Internal: wait for the restarted agent and roll back on failure.
    #[command(hide = true)]
    PostUpdate {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        health_url: String,
        #[arg(long, default_value = "/usr/bin/systemctl")]
        systemctl: PathBuf,
        #[arg(long, default_value_t = 600)]
        delay_ms: u64,
        #[arg(long, default_value_t = 20)]
        timeout_s: u64,
    },
}

fn resolve_allowed_uid(allow_uid: Option<u32>, allow_user: &str) -> anyhow::Result<u32> {
    if let Some(uid) = allow_uid {
        return Ok(uid);
    }
    match nix::unistd::User::from_name(allow_user)
        .map_err(|e| anyhow::anyhow!("не удалось получить пользователя {allow_user}: {e}"))?
    {
        Some(user) => Ok(user.uid.as_raw()),
        None => anyhow::bail!("пользователь {allow_user} не найден"),
    }
}

async fn run_serve(
    socket: PathBuf,
    allow_uid: Option<u32>,
    allow_user: &str,
) -> anyhow::Result<()> {
    let uid = resolve_allowed_uid(allow_uid, allow_user)?;
    let config = HelperServerConfig::new(socket, uid);
    serve(config).await?;
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let command = cli.command.unwrap_or_else(|| Command::Serve {
        socket: PathBuf::from("/run/trihelm/helper.sock"),
        allow_uid: None,
        allow_user: std::env::var("TRIHELM_AGENT_USER").unwrap_or_else(|_| "admin".into()),
    });
    let result: anyhow::Result<()> = match command {
        Command::Serve {
            socket,
            allow_uid,
            allow_user,
        } => run_serve(socket, allow_uid, &allow_user).await,
        Command::PostUpdate {
            root,
            health_url,
            systemctl,
            delay_ms,
            timeout_s,
        } => {
            let args = trihelm_helper::PostUpdateArgs {
                root,
                health_url,
                systemctl,
                delay_ms,
                timeout: std::time::Duration::from_secs(timeout_s),
            };
            trihelm_helper::post_update_watch(&args).map_err(anyhow::Error::msg)
        }
    };
    if let Err(e) = result {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}
