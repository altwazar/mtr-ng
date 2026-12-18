use anyhow::Context;
use clap::{CommandFactory, Parser};
use mtr_ng::{
    privileges, probe, record::Replay, report::run_report, ui::run_interactive, Args, MtrSession,
    Result,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Opens the raw sockets and gives up privileges while this is the only thread,
/// then starts the async runtime.
fn main() -> Result<()> {
    let mut args = Args::parse();
    args.report |= args.format.chosen().is_some();
    if let Err(message) = args.validate() {
        Args::command()
            .error(clap::error::ErrorKind::ValueValidation, message)
            .exit();
    }
    if !args.simulate && args.replay.is_none() {
        probe::open_raw_sockets(args.protocol);
    }
    privileges::give_up_setuid()?;
    init_logging(&args)?;
    privileges::drop_capabilities()?;
    tokio::runtime::Runtime::new()?.block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let mode = if args.report { "report" } else { "interactive" };
    info!(
        "Starting mtr-ng v{} ({mode} mode)",
        env!("CARGO_PKG_VERSION")
    );
    info!("Target: {}", args.target);

    let replay = match &args.replay {
        Some(path) => Some(Replay::open(path).await?),
        None => None,
    };
    let session = match &replay {
        Some(replay) => replay.session(args).await?,
        None => MtrSession::new(args).await?,
    };

    if session.args.report {
        run_report(session, replay).await
    } else {
        run_interactive(session, replay).await
    }
}

/// Report mode logs warnings to stderr. The TUI owns the terminal, so interactive
/// mode only logs with --log-file. RUST_LOG overrides the level in both.
fn init_logging(args: &Args) -> Result<()> {
    let filter = |default: &str| {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default))
    };

    if let Some(path) = &args.log_file {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("cannot open log file {}", path.display()))?;
        tracing_subscriber::fmt()
            .with_env_filter(filter("mtr_ng=debug"))
            .with_ansi(false)
            .with_writer(file)
            .init();
    } else if args.report {
        tracing_subscriber::fmt()
            .with_env_filter(filter(if args.quiet {
                "mtr_ng=error"
            } else {
                "mtr_ng=warn"
            }))
            .with_writer(std::io::stderr)
            .init();
    }
    Ok(())
}
