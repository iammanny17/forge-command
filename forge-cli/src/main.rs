use clap::{Parser, Subcommand};
use forge_command::{cmd, load_cli_config};
use std::path::PathBuf;
#[derive(Parser)]
#[command(
    name = "forge",
    version,
    about = "Local-first developer security assessments"
)]
struct Cli {
    /// Configuration file (defaults to .forgerc.yaml, then .forgec.yaml, if present)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: TopCommand,
}
#[derive(Subcommand)]
enum TopCommand {
    /// Scan source code and save the latest report for the preview
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check a local HTTP service with one HEAD request
    #[command(
        arg_required_else_help = true,
        after_help = "Example: forge ptest http://127.0.0.1:8000/health\nReplace the port and path with those of a service you have running locally."
    )]
    Ptest {
        /// Plain HTTP URL using a loopback IP address
        url: String,
        #[arg(long)]
        json: bool,
    },
    /// Sign in to hosted Forge in your browser
    Login {
        #[arg(long)]
        no_open: bool,
    },
    /// Open your hosted Forge dashboard
    Preview {
        /// Open detailed local results and sync pending scan summaries
        #[arg(long)]
        local: bool,
        #[arg(long)]
        no_open: bool,
    },
    Run {
        #[command(subcommand)]
        action: RunCommand,
    },
    Grade {
        #[command(subcommand)]
        action: GradeCommand,
    },
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}
#[derive(Subcommand)]
enum RunCommand {
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Ptest {
        url: String,
        #[arg(long)]
        json: bool,
    },
}
#[derive(Subcommand)]
enum GradeCommand {
    Risk {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
}
#[derive(Subcommand)]
enum PolicyCommand {
    Check {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        command: Option<String>,
    },
}
fn main() {
    let cli = Cli::parse();
    let result = (|| -> Result<(), String> {
        match &cli.command {
            TopCommand::Login { no_open } => return cmd::login::run(*no_open),
            TopCommand::Preview { local, no_open } => {
                return cmd::workflow::preview(*local, *no_open)
            }
            TopCommand::Ptest { url, json }
            | TopCommand::Run {
                action: RunCommand::Ptest { url, json },
            } => return cmd::workflow::ptest(url, *json),
            _ => {}
        }
        let cfg = load_cli_config(cli.config.as_deref())?;
        match cli.command {
            TopCommand::Scan { path, json } => cmd::scan::run(&path, &cfg.scan, json),
            TopCommand::Login { .. } | TopCommand::Preview { .. } | TopCommand::Ptest { .. } => {
                unreachable!()
            }
            TopCommand::Run {
                action: RunCommand::Scan { path, json },
            } => cmd::scan::run(&path, &cfg.scan, json),
            TopCommand::Run {
                action: RunCommand::Ptest { .. },
            } => unreachable!(),
            TopCommand::Grade {
                action: GradeCommand::Risk { path, json },
            } => cmd::grade::run(&path, &cfg.scan, json),
            TopCommand::Policy {
                action: PolicyCommand::Check { file, command },
            } => {
                if file.is_none() && command.is_none() {
                    return Err("specify --file and/or --command".into());
                }
                forge_command::governance::check(
                    file.as_deref(),
                    command.as_deref(),
                    &cfg.governance,
                )?;
                println!("ALLOW: policy checks passed");
                Ok(())
            }
        }
    })();
    if let Err(e) = result {
        eprintln!("forge: {e}");
        std::process::exit(1);
    }
}
