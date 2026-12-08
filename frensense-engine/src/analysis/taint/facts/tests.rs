// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

use crate::analysis::taint::config::TaintConfig;

fn cfg() -> TaintConfig {
    TaintConfig {
        sources: ["req.body".to_string()].into_iter().collect(),
        sinks: ["query".to_string(), "exec".to_string()]
            .into_iter()
            .collect(),
        sanitizers: ["escapeHtml".to_string()].into_iter().collect(),
    }
}

mod conclusion_tests;
mod identity_provenance_tests;
mod origin_model_tests;
mod origin_tests;
mod receiver_tests;
mod table_tests;
mod vocabulary_tests;
