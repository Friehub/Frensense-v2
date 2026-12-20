// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! One file, lowered on its own thread.

use crate::analysis::taint::facts::FactTable;
use crate::ir::function::FunctionIR;
use crate::telemetry::CapHit;
use rustc_hash::FxHashMap;

/// Stack size for the per-file lowering thread (the default 4 MiB overflows
/// on deeply nested real-world functions; one such overflow used to abort the
/// process and lose every file's findings).
const LOWER_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Lower one file on its own thread with a larger stack.
///
/// Returns the extracted functions, whether the file only partially parsed,
/// and the safety valves that fired. A panic is contained here and reported
/// as that file's error.
pub(super) type IsolatedLowering = (FxHashMap<String, FunctionIR>, bool, Vec<CapHit>);

#[allow(
    clippy::disallowed_methods,
    reason = "lowering runs on a dedicated 32 MiB thread because real-world deeply nested functions overflow the default 4 MiB stack; stacker cannot recover a stack overflow that happens inside the tree-sitter lowering call frames"
)]
pub(super) fn lower_isolated(
    path: &str,
    source: &str,
    ext: &str,
    facts: Option<&FactTable>,
    companion: Option<(&str, &[frensense_lang::spec::TemplateBinding])>,
) -> Result<IsolatedLowering, String> {
    type Lowered = Result<(FxHashMap<String, FunctionIR>, bool), String>;
    type JoinOutcome = Result<(Lowered, Vec<CapHit>), Box<dyn std::any::Any + Send + 'static>>;
    let outcome: Result<JoinOutcome, std::io::Error> = std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .stack_size(LOWER_STACK_BYTES)
            .spawn_scoped(scope, || {
                let lowered =
                    crate::harness::lower_source_detailed(path, source, ext, facts, companion);
                let caps = crate::telemetry::drain_caps();
                (lowered, caps)
            })?;
        Ok(handle.join())
    });
    match outcome {
        Ok(Ok((Ok((functions, partial)), caps))) => Ok((functions, partial, caps)),
        Ok(Ok((Err(error), _))) => Err(error),
        Ok(Err(_)) => Err("lowering worker panicked; see the file path in scan accounting".into()),
        Err(_) => Err("failed to spawn lowering worker".into()),
    }
}
