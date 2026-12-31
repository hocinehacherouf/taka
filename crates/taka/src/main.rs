//! The command line: reads the environment, runs the engine, prints the report.

mod logging;
mod render;

use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use taka_core::actions::GithubActions;
use taka_core::cargo::Cargo;
use taka_core::config::{self, Config};
use taka_core::docker::Docker;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::{CachedFetch, Fetch, FixtureFetch, HttpFetch};
use taka_core::npm::Npm;
use taka_core::plan::{self, Applied};
use taka_core::policy::Action;
use taka_core::pypi::Pypi;
use taka_core::report::{DependencyReport, Report, ReportError, SCHEMA_VERSION};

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
    /// `scan`, and propose updates. No dependency file is changed.
    Plan {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Also write the JSON report, the plan of `apply`, to this file.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Also plan the `review` update held back for this dependency. Repeatable.
        #[arg(long, value_name = "NAME")]
        accept: Vec<String>,
    },
    /// Write the edits of a plan, all of them or none. No network.
    Apply {
        /// A file written by `plan --out`.
        plan: PathBuf,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Say whether to download one dependency, from registry metadata only.
    Check {
        ecosystem: Kind,
        /// Such as `nginx:1.27`, `actions/checkout@v4.2.2` or `serde@1.0.200`.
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
    Cargo,
    Npm,
    Pypi,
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
        Command::Scan { path } => return repository(cli, path, Mode::Scan, None, &[]),
        Command::Plan { path, out, accept } => {
            return repository(cli, path, Mode::Plan, out.as_deref(), accept);
        }
        Command::Apply { plan, path } => return apply(cli, plan, path),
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

fn repository(
    cli: &Cli,
    path: &Path,
    mode: Mode,
    out: Option<&Path>,
    accept: &[String],
) -> Result<u8, Box<dyn Error>> {
    let config = load(cli, path)?;
    let (docker, npm) = (Docker::default(), Npm::default());
    let ecosystems: [&dyn Ecosystem; 5] = [&docker, &GithubActions, &Cargo, &npm, &Pypi];
    let report = report(cli, &config, |net| {
        let mut report = engine::run(path, &config, &ecosystems, net, mode);
        if matches!(mode, Mode::Plan) {
            report.plan = Some(plan::build(
                path,
                &report,
                &config,
                &ecosystems,
                accept,
                net,
            )?);
        }
        Ok(report)
    })?;
    if let Some(file) = out {
        // The scanned repository may hold a link to a file of the user under that name.
        if file.symlink_metadata().is_ok_and(|meta| meta.is_symlink()) {
            let file = file.display();
            return Err(format!("{file}: the plan is not written through a symbolic link").into());
        }
        std::fs::write(file, json(serde_json::to_string_pretty(&report))?)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        if matches!(cli.format, Format::Terminal) {
            let file = file.display();
            let mut command = format!("taka apply {file}");
            if path != Path::new(".") {
                command += &format!(" {}", path.display());
            }
            let text = format!("Written to {file}. Apply with: {command}");
            print(&format!("{}\n", clean(&text)))?;
        }
    }
    Ok(exit_code(&report, cli.exit_code))
}

/// Writes the edits of a plan file under `path`. A refusal is a report too.
fn apply(cli: &Cli, file: &Path, path: &Path) -> Result<u8, Box<dyn Error>> {
    let config = load(cli, path)?;
    let (docker, npm) = (Docker::default(), Npm::default());
    let ecosystems: [&dyn Ecosystem; 5] = [&docker, &GithubActions, &Cargo, &npm, &Pypi];
    let now = now()?;
    let mut report = Applied {
        schema_version: SCHEMA_VERSION,
        command: "apply".into(),
        generated_at: now,
        applied: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
    };
    let refused = |message| ReportError {
        scope: "plan".into(),
        message,
    };
    match plan::read(file) {
        Ok(planned) => {
            match plan::apply(path, &planned, &config, &ecosystems, now) {
                Ok(edits) => report.applied = edits,
                Err(refusal) => {
                    // A written file holds all of its edits.
                    let written = &refusal.written;
                    let edits = planned.edits.into_iter();
                    report.applied = edits.filter(|edit| written.contains(&edit.path)).collect();
                    report.errors.push(refused(refusal.message));
                }
            }
            report.skipped = planned.skipped;
        }
        Err(message) => report.errors.push(refused(message)),
    }
    match cli.format {
        Format::Json => print(&json(serde_json::to_string_pretty(&report))?)?,
        Format::Terminal => show_terminal(&render::applied(&report))?,
    }
    Ok(u8::from(!report.errors.is_empty()))
}

fn check(cli: &Cli, kind: Kind, reference: &str) -> Result<u8, Box<dyn Error>> {
    // The project's own policy applies.
    let config = load(cli, Path::new("."))?;
    let (docker, npm) = (Docker::default(), Npm::default());
    let (ecosystem, form): (&dyn Ecosystem, _) = match kind {
        Kind::Docker => (&docker, "an image such as `nginx:1.27`"),
        Kind::GithubActions => (&GithubActions, "`owner/repo@ref`"),
        Kind::Cargo => (&Cargo, "a crate such as `serde@1.0.200`"),
        Kind::Npm => (&npm, "a package such as `@scope/name@1.2.3`"),
        Kind::Pypi => (&Pypi, "a package such as `requests==2.32.0`"),
    };
    // `docker://` in an action reference names an image, which is not this ecosystem's.
    let mut dep = ecosystem
        .parse_arg(reference)
        .filter(|dep| dep.ecosystem == ecosystem.id())
        .ok_or_else(|| format!("`{reference}`: expected {form}"))?;
    dep.foreign = engine::foreign_by_settings(&dep, ecosystem, Path::new("."));
    let report = report(cli, &config, |net| {
        Ok(engine::check(dep, &config, ecosystem, net))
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
    build: impl FnOnce(&Net) -> Result<Report, String>,
) -> Result<Report, Box<dyn Error>> {
    let now = now()?;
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
    let report = build(&net)?;
    match cli.format {
        Format::Json => print(&json(serde_json::to_string_pretty(&report))?)?,
        Format::Terminal => show_terminal(&render::terminal(&report))?,
    }
    Ok(report)
}

/// Test hooks, not for users: `TAKA_TEST_FIXTURES` is a directory of recorded answers
/// that replaces the network, `TAKA_TEST_NOW` an RFC 3339 time that replaces the clock.
/// A release build ignores both: they could fake every answer.
fn hook(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|_| cfg!(debug_assertions))
}

fn now() -> Result<jiff::Timestamp, String> {
    match hook("TAKA_TEST_NOW") {
        Some(now) => now.parse().map_err(|e| format!("TAKA_TEST_NOW: {e}")),
        None => Ok(jiff::Timestamp::now()),
    }
}

/// What `--format json` prints and `--out` writes.
fn json(pretty: serde_json::Result<String>) -> serde_json::Result<String> {
    Ok(pretty? + "\n")
}

/// Drops the colours when stdout is not a terminal or `NO_COLOR` is set.
fn show_terminal(text: &str) -> io::Result<()> {
    ignore_closed(write!(anstream::stdout().lock(), "{text}"))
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
