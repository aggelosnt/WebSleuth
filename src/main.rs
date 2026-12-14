//! WebSleuth — entry point.
//!
//! Deliberately thin: parse CLI, convert to validated config, fetch, run
//! checks, finalize the report, and emit it in the requested format.

use std::time::Instant;

use anyhow::Context;
use clap::Parser;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use websleuth::checks::{Check, CookiesCheck, HeadersCheck};
use websleuth::cli::{Cli, Command};
use websleuth::config::ScanConfig;
use websleuth::models::Report;
use websleuth::output;
use websleuth::scanner;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan(args) => {
            let config =
                ScanConfig::try_from(args).context("failed to build scan configuration")?;
            run_scan(config).await?;
        }
    }

    Ok(())
}

async fn run_scan(config: ScanConfig) -> anyhow::Result<()> {
    let started = Instant::now();

    let response = scanner::fetch(&config)
        .await
        .context("failed to fetch target")?;

    let timestamp = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let mut report = Report::new(config.target.as_str(), timestamp);
    report.http_status = Some(response.status);

    let checks: Vec<Box<dyn Check>> = vec![Box::new(HeadersCheck), Box::new(CookiesCheck)];

    for check in &checks {
        report.checks_performed.push(check.name().to_string());
        report.findings.extend(check.run(&response));
    }

    report.finalize(started.elapsed().as_millis() as u64);

    output::emit(&report, config.output).context("failed to render report")?;

    Ok(())
}
