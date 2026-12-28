use clap::Parser;

/// Security-first dependency updater.
#[derive(Parser)]
#[command(version)]
struct Cli {}

fn main() {
    Cli::parse();
}
