//! Command-line interface definitions.
//!
//! `clap`'s derive API describes the CLI declaratively. These structs mirror
//! *raw user input*: strings, optional values, flags. They are deliberately
//! separate from `ScanConfig`, which is the validated form. `TryFrom`
//! connects the two.

use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::{default_user_agent, parse_target, OutputFormat, ScanConfig};
use crate::error::{Result, WebSleuthError};

#[derive(Debug, Parser)]
#[command(
    name = "websleuth",
    version,
    about = "Educational web application security assessment tool",
    long_about = None,
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a target URL and report security findings.
    Scan(ScanArgs),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Target URL. Must be localhost unless --allow-external is given.
    pub target: String,

    /// Output format: `terminal` (default) or `json`.
    #[arg(long, value_enum, default_value_t = OutputFormatArg::Terminal)]
    pub output: OutputFormatArg,

    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,

    /// Allow scanning non-localhost targets.
    ///
    /// Only use this with explicit authorization from the target's owner.
    #[arg(long)]
    pub allow_external: bool,

    /// Do not follow HTTP redirects.
    #[arg(long)]
    pub no_redirects: bool,

    /// Print additional diagnostic information.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormatArg {
    Terminal,
    Json,
}

impl From<OutputFormatArg> for OutputFormat {
    fn from(v: OutputFormatArg) -> Self {
        match v {
            OutputFormatArg::Terminal => OutputFormat::Terminal,
            OutputFormatArg::Json => OutputFormat::Json,
        }
    }
}

impl TryFrom<ScanArgs> for ScanConfig {
    type Error = WebSleuthError;

    fn try_from(args: ScanArgs) -> Result<Self> {
        if args.timeout == 0 {
            return Err(WebSleuthError::Config(
                "timeout must be greater than 0 seconds".into(),
            ));
        }

        let target = parse_target(&args.target, args.allow_external)?;

        Ok(ScanConfig {
            target,
            timeout: Duration::from_secs(args.timeout),
            output: args.output.into(),
            follow_redirects: !args.no_redirects,
            allow_external: args.allow_external,
            user_agent: default_user_agent(),
            verbose: args.verbose,
        })
    }
}
