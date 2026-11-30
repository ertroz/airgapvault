mod cli;
mod crypto;
mod dotenv;
mod runner;
mod vault;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let parsed = cli::Cli::parse();
    let code = cli::execute(parsed);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
