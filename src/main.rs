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
    /// Make an account an admin or a normal user
    SetRole { username: String, role: String },
    /// Turn off two-step verification for an account (an admin becomes a normal user)
    DisableMfa { username: String },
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
            for row in accounts::list_accounts(&db)? {
                let u = row.user;
                println!(
                    "{}\t{}\t{}\t{}\ttwo-step {}",
                    u.username,
                    u.display_name,
                    u.id,
                    u.role.as_str(),
                    if row.two_step { "on" } else { "off" }
                );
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
        Admin::SetRole { username, role } => {
            let Some(role) = accounts::Role::parse(&role) else {
                bail!("role must be admin or user");
            };
            match accounts::set_role(&db, &username, role) {
                Ok(()) => println!("{username} is now {}.", role.as_str()),
                Err(accounts::AccountError::NeedsTwoStep) => bail!(
                    "{username} has no two-step verification yet: turn it on in the OrcaCloud tab under Settings, then run this again"
                ),
                Err(e) => return Err(admin_err(e)),
            }
        }
        Admin::DisableMfa { username } => {
            let removed = accounts::disable_two_step(&db, &username).map_err(admin_err)?;
            // A setup that was never confirmed is removed as well, but the
            // account never had two-step verification on.
            if removed.had_two_step {
                let demoted = if removed.demoted {
                    " They are now a normal user."
                } else {
                    ""
                };
                println!("Two-step verification is off for {username}.{demoted}");
            } else {
                println!("{username} had no two-step verification.");
            }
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
