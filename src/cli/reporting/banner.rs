// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The scan banner: the banner line plus the options that shaped the run.

/// Format the banner printed at the start of every scan.
pub(crate) fn scan_banner(
    input_path: &std::path::Path,
    bundle_path: Option<&std::path::Path>,
    language_filter: Option<&str>,
    output_path: Option<&std::path::Path>,
) -> String {
    let mut banner = format!(
        "Frensense Security Scanner v{}\nTarget:        {}\n",
        crate::FRENSENSE_VERSION,
        input_path.display()
    );
    if let Some(bundle) = bundle_path {
        banner.push_str(&format!("Rule Bundle:   {}\n", bundle.display()));
    }
    if let Some(lang) = language_filter {
        banner.push_str(&format!("Language:      {lang}\n"));
    }
    if let Some(out) = output_path {
        banner.push_str(&format!("Report Output: {}\n", out.display()));
    }
    banner.push('\n');
    banner
}
