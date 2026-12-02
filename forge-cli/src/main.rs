use clap::{Args, Parser, Subcommand};
use forge_command::{cmd, load_cli_config, load_governance_config, DastOptions};
use std::io::Read;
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

#[derive(Args, Clone)]
struct PtestArgs {
    /// Plain HTTP URL on loopback or an allowlisted target
    url: String,
    #[arg(long)]
    json: bool,
    /// Target stress burst rate in requests per second (1..=500)
    #[arg(long)]
    rps: Option<usize>,
    /// Total requests for bounded stress check (1..=1000)
    #[arg(long)]
    requests: Option<usize>,
    /// Primary authorization header (e.g. "Authorization: Bearer ...") for IDOR checks
    #[arg(long)]
    auth_header: Option<String>,
    /// Alternate-role authorization header for IDOR comparison
    #[arg(long)]
    alt_auth_header: Option<String>,
    /// Enable LLM prompt-override canary probing
    #[arg(long)]
    llm_endpoint: bool,
    /// Skip bounded concurrency stress check
    #[arg(long)]
    skip_stress: bool,
}

impl From<&PtestArgs> for DastOptions {
    fn from(a: &PtestArgs) -> Self {
        Self {
            rps: a.rps,
            requests: a.requests,
            auth_header: a.auth_header.clone(),
            alt_auth_header: a.alt_auth_header.clone(),
            llm_endpoint: a.llm_endpoint,
            skip_stress: a.skip_stress,
        }
    }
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
    /// Probe a local or allowlisted HTTP service safely
    #[command(
        arg_required_else_help = true,
        after_help = "Example: forge ptest http://127.0.0.1:8000/health\nReplace the port and path with those of a service you have running locally."
    )]
    Ptest(PtestArgs),
    /// Sign in to hosted Forge in your browser
    Login {
        #[arg(long)]
        no_open: bool,
    },
    /// Disconnect this workspace from your Forge account
    Logout {
        #[arg(long)]
        json: bool,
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
    Ptest(PtestArgs),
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
        /// Proposed file content to inspect before write/commit
        #[arg(long)]
        content: Option<String>,
        /// Read proposed file content from standard input
        #[arg(long)]
        stdin: bool,
    },
}

enum CliError {
    General(String),
    PolicyDenied(String),
}

fn run() -> Result<(), CliError> {
    let cli = Cli::parse();
    match &cli.command {
        TopCommand::Login { no_open } => {
            return cmd::login::run(*no_open).map_err(CliError::General)
        }
        TopCommand::Logout { json } => return cmd::logout::run(*json).map_err(CliError::General),
        TopCommand::Preview { local, no_open } => {
            return cmd::workflow::preview(*local, *no_open).map_err(CliError::General)
        }
        _ => {}
    }

    let cfg = load_cli_config(cli.config.as_deref()).map_err(CliError::General)?;
    match cli.command {
        TopCommand::Scan { path, json } => {
            cmd::scan::run(&path, &cfg.scan, json).map_err(CliError::General)
        }
        TopCommand::Run {
            action: RunCommand::Scan { path, json },
        } => cmd::scan::run(&path, &cfg.scan, json).map_err(CliError::General),
        TopCommand::Ptest(args)
        | TopCommand::Run {
            action: RunCommand::Ptest(args),
        } => {
            let opts = DastOptions::from(&args);
            cmd::ptest::run(&args.url, &cfg.dast, &opts, args.json).map_err(CliError::General)
        }
        TopCommand::Grade {
            action: GradeCommand::Risk { path, json },
        } => cmd::grade::run(&path, &cfg.scan, json).map_err(CliError::General),
        TopCommand::Policy {
            action:
                PolicyCommand::Check {
                    file,
                    command,
                    content,
                    stdin,
                },
        } => {
            let gov_cfg = load_governance_config(cli.config.as_deref(), &cfg.governance)
                .map_err(CliError::General)?;
            let proposed = if stdin {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliError::General(e.to_string()))?;
                Some(buf)
            } else {
                content
            };
            if file.is_none() && command.is_none() && proposed.is_none() {
                return Err(CliError::General(
                    "specify --file, --command, and/or --content/--stdin".into(),
                ));
            }
            forge_command::governance::check_with_content(
                file.as_deref(),
                proposed.as_deref(),
                command.as_deref(),
                &gov_cfg,
            )
            .map_err(CliError::PolicyDenied)?;
            println!("ALLOW: policy checks passed");
            Ok(())
        }
        TopCommand::Login { .. } | TopCommand::Logout { .. } | TopCommand::Preview { .. } => {
            unreachable!()
        }
    }
}

fn main() {
    match run() {
        Ok(()) => {}
        Err(CliError::PolicyDenied(e)) => {
            eprintln!("forge: {e}");
            std::process::exit(2);
        }
        Err(CliError::General(e)) => {
            eprintln!("forge: {e}");
            std::process::exit(1);
        }
    }
}
