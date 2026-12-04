// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Process output for the bundler's command-line surfaces.
//!
//! The bundler is a library that also ships binaries, so writing to the
//! process's streams is a deliberate part of a few entry points, never a side
//! effect of the learning pipeline. Both streams are owned here, behind one
//! writer, for two reasons:
//!
//! - A closed reader is not an error. `println!`/`eprintln!` panic when the
//!   other end of a pipe goes away (`frensense-bundler build | head`), which
//!   would abort a build after it already wrote its bundle. These helpers drop
//!   the report instead.
//! - `clippy::print_stdout`/`print_stderr` are workspace lints. Routing every
//!   report through [`out`]/[`err`] keeps the lint's answer honest: the only
//!   code allowed to reach a stream is the code whose job is to.

use std::io::{self, Write};

/// Write one line to stdout, dropping it when the reader is gone.
pub fn out(args: std::fmt::Arguments<'_>) {
    write_line(&mut io::stdout().lock(), args);
}

/// Write one line to stderr, dropping it when the reader is gone.
pub fn err(args: std::fmt::Arguments<'_>) {
    write_line(&mut io::stderr().lock(), args);
}

fn write_line(sink: &mut impl Write, args: std::fmt::Arguments<'_>) {
    let _ = sink.write_fmt(args).and_then(|()| sink.write_all(b"\n"));
}

/// `println!` for code that reports to the process's stdout.
#[macro_export]
macro_rules! outln {
    ($($arg:tt)*) => { $crate::output::out(format_args!($($arg)*)) };
}

/// `eprintln!` for code that reports to the process's stderr.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => { $crate::output::err(format_args!($($arg)*)) };
}

pub use crate::{errln, outln};
