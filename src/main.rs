use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use localorcacloud::{accounts, config::Config, db, settings};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "localorcacloud",
    version,
    about = "Self-hosted OrcaSlicer cloud sync"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default)
    Serve,
    /// Exit 0 if the server accepts TCP connections on LOC_PORT, else 1 (container HEALTHCHECK)
    Healthcheck,
    /// Account administration (run via `docker exec`)
    Admin {
        #[command(subcommand)]
        action: Admin,
    },
}

#[derive(Subcommand)]
enum Admin {
    /// List accounts
    ListUsers,
    /// Set a new random password and sign the user out everywhere
    ResetPassword { username: String },
    /// Delete an account and all its presets
    DeleteUser {
        username: String,
        /// Confirm the deletion
        #[arg(long)]
        yes: bool,
    },
    /// Sign the user out everywhere
    RevokeSessions { username: String },
    /// Stop new accounts from being created (existing accounts keep working)
    CloseSignup,
    /// Allow new accounts to be created again
    OpenSignup,
    /// Show whether sign-ups are open
    SignupStatus,
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn healthcheck(cfg: &Config) -> bool {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok()
}

fn admin(cfg: Config, action: Admin) -> anyhow::Result<()> {
    let db = db::open(&cfg.data_dir.join("localorcacloud.db")).context("opening database")?;
    match action {
        Admin::ListUsers => {
            for u in accounts::list_users(&db) {
                println!("{}\t{}\t{}", u.username, u.display_name, u.id);
            }
        }
        Admin::ResetPassword { username } => {
            let pw = accounts::reset_password(&db, &username).map_err(admin_err)?;
            println!("New password for {username}: {pw}");
        }
        Admin::DeleteUser { username, yes } => {
            if !yes {
                bail!(
                    "refusing to delete {username} without --yes (this removes all their presets)"
                );
            }
            accounts::delete_user(&db, &username).map_err(admin_err)?;
            println!("Deleted {username}");
        }
        Admin::RevokeSessions { username } => {
            let n = accounts::revoke_sessions(&db, &username).map_err(admin_err)?;
            println!("Revoked {n} session(s) for {username}");
        }
        Admin::CloseSignup => {
            settings::set_registration(&db, false)?;
            println!("Sign-ups are now closed. Existing accounts keep working.");
        }
        Admin::OpenSignup => {
            settings::set_registration(&db, true)?;
            println!("Sign-ups are now open.");
        }
        Admin::SignupStatus => {
            let open = settings::registration_open(&db, cfg.registration_open);
            println!("Sign-ups are {}.", if open { "open" } else { "closed" });
        }
    }
    Ok(())
}

fn admin_err(e: accounts::AccountError) -> anyhow::Error {
    match e {
        accounts::AccountError::NotFound => anyhow::anyhow!("no such user"),
        other => anyhow::anyhow!("{other}"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = Config::from_env()?;
    match cli.command.unwrap_or(Cmd::Serve) {
        Cmd::Serve => {
            init_logging();
            localorcacloud::serve(cfg, None).await
        }
        Cmd::Healthcheck => {
            if !healthcheck(&cfg) {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Admin { action } => admin(cfg, action),
    }
}
