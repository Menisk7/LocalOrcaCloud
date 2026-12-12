use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use localorcacloud::{accounts, config::Config, db, debug, settings};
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
    /// Switch debug mode of the running server on or off (run via `docker exec`)
    ///
    /// 1 = problems: what failed, on which PC, the likely cause and the fix.
    /// 2 = also each sign-in, sync and plugin step.
    /// 3 = also every request with its details.
    /// Without a level it shows the current one. A restart switches it off.
    Debug {
        /// off, 1, 2 or 3
        level: Option<String>,
    },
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
    // Debug mode lines show whatever RUST_LOG says: they only exist once an
    // admin switched debug mode on.
    let filter = match format!("{}=info", debug::TARGET).parse() {
        Ok(always) => filter.add_directive(always),
        Err(_) => filter,
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn healthcheck(cfg: &Config) -> bool {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok()
}

fn debug_mode(cfg: Config, level: Option<String>) -> anyhow::Result<()> {
    let level = match level.as_deref().map(debug::Level::parse) {
        Some(None) => bail!("the level must be off, 1, 2 or 3"),
        Some(Some(level)) => Some(level),
        None => None,
    };
    if !healthcheck(&cfg) {
        bail!(
            "the server does not answer on port {}. Debug mode is for a running server; \
             look at its log for why it did not start",
            cfg.port
        );
    }
    let db = db::open(&cfg.data_dir.join("localorcacloud.db")).context("opening database")?;
    if let Some(level) = level {
        settings::set_debug_level(&db, level)?;
    }
    match (level, settings::debug_level(&db)?) {
        (Some(_), debug::Level::Off) => println!("Debug mode is now off."),
        (None, debug::Level::Off) => {
            println!("Debug mode is off. Switch it on with: debug 1, debug 2 or debug 3")
        }
        (Some(_), on) => {
            println!(
                "The server is now running in debug mode ({}).",
                on.describe()
            );
            println!("Watch it with: docker logs -f --tail 20 localorcacloud");
            println!("It stays on until you run \"debug off\" or restart the server.");
        }
        (None, on) => println!("Debug mode is on ({}).", on.describe()),
    }
    Ok(())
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
        Cmd::Debug { level } => debug_mode(cfg, level),
        Cmd::Admin { action } => admin(cfg, action),
    }
}
