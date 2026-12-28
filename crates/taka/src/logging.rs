//! Log lines go to stderr and, at debug level, to the file of `--log-file`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::render::clean;

struct Logger {
    stderr: LevelFilter,
    file: Option<Mutex<File>>,
}

pub fn init(verbose: u8, file: Option<&Path>) -> io::Result<()> {
    let stderr = match verbose {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        _ => LevelFilter::Debug,
    };
    let file = match file {
        Some(path) => {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            Some(Mutex::new(file))
        }
        None => None,
    };
    log::set_max_level(match file {
        Some(_) => LevelFilter::Debug,
        None => stderr,
    });
    log::set_boxed_logger(Box::new(Logger { stderr, file })).map_err(io::Error::other)
}

impl Log for Logger {
    /// Only taka's own lines: what a library logs may hold header values.
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata
            .target()
            .split("::")
            .next()
            .is_some_and(|name| name.starts_with("taka"))
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let level = match record.level() {
            Level::Error => "error",
            Level::Warn => "warning",
            Level::Info => "info",
            Level::Debug | Level::Trace => "debug",
        };
        // A message can quote the scanned repository or a server.
        let line = format!("{level}: {}", clean(&record.args().to_string()));
        if record.level() <= self.stderr {
            // A closed stderr is nothing to fail for.
            let _ = writeln!(io::stderr(), "{line}");
        }
        if let Some(file) = &self.file
            && let Ok(mut file) = file.lock()
        {
            let _ = writeln!(file, "{} {line}", jiff::Timestamp::now());
        }
    }

    fn flush(&self) {}
}
