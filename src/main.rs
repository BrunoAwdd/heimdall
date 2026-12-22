use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    ExitCode::from(heimdall::cli::run(heimdall::cli::Cli::parse()))
}
