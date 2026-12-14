//! Report output formats.

pub mod terminal;

use std::io::{self, Write};

use anyhow::Context;

use crate::{config::OutputFormat, models::Report};

/// Render and write a report using the selected output format.
pub fn emit(report: &Report, format: OutputFormat) -> anyhow::Result<()> {
    let rendered = match format {
        OutputFormat::Terminal => terminal::render(report),
        OutputFormat::Json => {
            serde_json::to_string_pretty(report).context("failed to serialize report")?
        }
    };

    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "{rendered}").context("failed to write report")?;

    Ok(())
}
