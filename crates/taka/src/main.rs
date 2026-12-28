//! The command line: reads the environment, runs the engine, prints the report.

mod logging;
mod render;

use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use taka_core::actions::GithubActions;
use taka_core::config::{self, Config};
use taka_core::docker::Docker;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::{CachedFetch, Fetch, FixtureFetch, HttpFetch};
use taka_core::policy::Action;
use taka_core::report::{DependencyReport, Report};

use crate::render::clean;

/// Security-first dependency updater.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Format of the report.
    #[arg(long, global = true, value_enum, default_value_t = Format::Terminal)]
    format: Format,
    /// Configuration file to read instead of `.taka.yaml`.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Answer from the cache only.
    #[arg(long, global = true)]
    offline: bool,
    /// Exit with 3 on a block or review finding, 2 on a proposed or held-back update.
    #[arg(long, global = true)]
    exit_code: bool,
    /// Also write the log, at debug level, to this file.
    #[arg(long, global = true, value_name = "FILE")]
    log_file: Option<PathBuf>,
    /// Log more: -v for info, -vv for debug.
    #[arg(short, global = true, action = ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Terminal,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// List the dependencies and judge the versions in use.
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// `scan`, and propose updates. No file is changed.
    Plan {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Say whether to download one dependency, from registry metadata only.
    Check {
        ecosystem: Kind,
        /// As written in a file, such as `nginx:1.27` or `actions/checkout@v4.2.2`.
        reference: String,
    },
    /// Work with the configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Docker,
    GithubActions,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print the merged configuration, with where each rule comes from.
    Show {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Check the configuration.
    Validate {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Print the JSON Schema of a configuration file.
    Schema,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            // Not clap's 2, which here means "updates available".
            return ExitCode::from(u8::from(error.use_stderr()));
        }
    };
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {}", clean(&error.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<u8, Box<dyn Error>> {
    logging::init(cli.verbose, cli.log_file.as_deref()).map_err(|e| format!("log file: {e}"))?;
    let out = match &cli.command {
        Command::Scan { path } => return repository(cli, path, Mode::Scan),
        Command::Plan { path } => return repository(cli, path, Mode::Plan),
        Command::Check {
            ecosystem,
            reference,
        } => return check(cli, *ecosystem, reference),
        Command::Config { command } => match command {
            ConfigCommand::Show { path } => show(&load(cli, path)?)?,
            ConfigCommand::Validate { path } => match load(cli, path) {
                Ok(_) => "ok\n".into(),
                // Bare, so that the line starts with `<file>:<line>:`.
                Err(error) => {
                    eprintln!("{}", clean(&error.to_string()));
                    return Ok(1);
                }
            },
            ConfigCommand::Schema => {
                format!("{}\n", serde_json::to_string_pretty(&config::schema())?)
            }
        },
    };
    print(&out)?;
    Ok(0)
}

fn load(cli: &Cli, path: &Path) -> Result<Config, Box<dyn Error>> {
    // An unreadable directory must not pass for an empty one.
    std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config = config::load(path, cli.config.as_deref())?;
    log::info!("configuration from {}", config.sources.join(", "));
    Ok(config)
}

/// The variables the engine may see, and no other.
fn environment() -> Env {
    std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(name, _)| {
            name == "GITHUB_TOKEN"
                || name == "TAKA_GITHUB_API_URL"
                || name.starts_with("TAKA_REGISTRY_AUTH_")
        })
        .collect()
}

fn repository(cli: &Cli, path: &Path, mode: Mode) -> Result<u8, Box<dyn Error>> {
    let config = load(cli, path)?;
    let docker = Docker::default();
    let report = report(cli, &config, |net| {
        engine::run(path, &config, &[&docker, &GithubActions], net, mode)
    })?;
    Ok(exit_code(&report, cli.exit_code))
}

fn check(cli: &Cli, kind: Kind, reference: &str) -> Result<u8, Box<dyn Error>> {
    // The project's own policy applies.
    let config = load(cli, Path::new("."))?;
    let docker = Docker::default();
    let (ecosystem, form): (&dyn Ecosystem, _) = match kind {
        Kind::Docker => (&docker, "an image such as `nginx:1.27`"),
        Kind::GithubActions => (&GithubActions, "`owner/repo@ref`"),
    };
    // `docker://` in an action reference names an image, which is not this ecosystem's.
    let dep = ecosystem
        .parse_arg(reference)
        .filter(|dep| dep.ecosystem == ecosystem.id())
        .ok_or_else(|| format!("`{reference}`: expected {form}"))?;
    let report = report(cli, &config, |net| {
        engine::check(dep, &config, ecosystem, net)
    })?;
    // Without `--exit-code`: the answer is the point of the command.
    let refused = |d: &DependencyReport| d.verdict().action > Action::Allow;
    // Stricter than `engine::failed`: an answer missing offline is no go-ahead either.
    Ok(if !report.errors.is_empty() {
        1
    } else if report.dependencies.iter().any(refused) {
        3
    } else {
        0
    })
}

/// Builds a report over the network and the cache, and prints it.
fn report(
    cli: &Cli,
    config: &Config,
    build: impl FnOnce(&Net) -> Report,
) -> Result<Report, Box<dyn Error>> {
    // Test hooks, not for users: `TAKA_TEST_FIXTURES` is a directory of recorded answers
    // that replaces the network, `TAKA_TEST_NOW` an RFC 3339 time that replaces the clock.
    // A release build ignores both: they could fake every answer.
    let hook = |name| std::env::var(name).ok().filter(|_| cfg!(debug_assertions));
    let now = match hook("TAKA_TEST_NOW") {
        Some(now) => now.parse().map_err(|e| format!("TAKA_TEST_NOW: {e}"))?,
        None => jiff::Timestamp::now(),
    };
    let cache = dirs::cache_dir()
        .ok_or("no cache directory: HOME is not set")?
        .join("taka");
    let fetch: Box<dyn Fetch> = match hook("TAKA_TEST_FIXTURES") {
        Some(dir) => {
            let fixtures = FixtureFetch::new(Path::new(&dir));
            Box::new(CachedFetch::new(fixtures, cache, cli.offline))
        }
        None => Box::new(CachedFetch::new(HttpFetch::new(), cache, cli.offline)),
    };
    let env = environment();
    let net = Net {
        fetch: fetch.as_ref(),
        github_api_url: &config.github_api_url,
        now,
        env: &env,
    };
    let report = build(&net);
    match cli.format {
        Format::Json => print(&format!("{}\n", serde_json::to_string_pretty(&report)?))?,
        // Drops the colours when stdout is not a terminal or `NO_COLOR` is set.
        Format::Terminal => ignore_closed(write!(
            anstream::stdout().lock(),
            "{}",
            render::terminal(&report)
        ))?,
    }
    Ok(report)
}

fn print(text: &str) -> io::Result<()> {
    ignore_closed(io::stdout().lock().write_all(text.as_bytes()))
}

/// A reader that stopped early, as `head` does, is not an error.
fn ignore_closed(written: io::Result<()>) -> io::Result<()> {
    match written {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

fn exit_code(report: &Report, detailed: bool) -> u8 {
    if engine::failed(report) {
        return 1;
    }
    if !detailed {
        return 0;
    }
    let mut all = report.dependencies.iter();
    if all.clone().any(|d| d.finding.action >= Action::Review) {
        // `wait` is never a verdict on the current reference.
        3
    } else if all.any(|d| d.proposal.is_some() || d.held_back.is_some()) {
        2
    } else {
        0
    }
}

/// The merged configuration as YAML that loads as it is: JSON values are YAML too.
fn show(config: &Config) -> Result<String, serde_json::Error> {
    let json = |value: serde_json::Value| value.to_string();
    let enabled: serde_json::Map<_, _> = config
        .enabled
        .iter()
        .map(|(id, on)| (id.name().to_string(), serde_json::json!({ "enabled": on })))
        .collect();
    let mut lines = vec![
        "extends: []".to_string(),
        format!("ecosystems: {}", json(enabled.into())),
        format!("pin: {}", serde_json::to_string(&config.pin)?),
        format!(
            "ignore: {}",
            json(serde_json::json!({ "paths": config.ignore_paths }))
        ),
        format!(
            "github: {}",
            json(serde_json::json!({ "api_url": config.github_api_url }))
        ),
        "rules:".to_string(),
    ];
    if config.rules.is_empty() {
        lines.pop();
        lines.push("rules: []".into());
    }
    for sourced in &config.rules {
        lines.push(format!("# from: {}", sourced.origin));
        lines.push(format!("  - {}", serde_json::to_string(&sourced.rule)?));
    }
    // An origin or a name from the repository must not drive the terminal.
    Ok(lines.iter().map(|line| clean(line) + "\n").collect())
}
