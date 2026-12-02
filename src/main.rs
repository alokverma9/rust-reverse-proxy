//! Ferrogate binary entry point.

#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "ferrogate",
    version,
    about = "Ferrogate reverse proxy and API gateway"
)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
