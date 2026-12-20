// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The sanctioned constructor for [`SinkFinding`], which is
//! `#[non_exhaustive]`.

use super::{
    BackwardVerdict, CutSite, FindingClass, SanitizerSuppression, SinkAlert, SinkFinding, TaintPath,
};
use crate::graph::svfg::ArgSlot;

/// Builder for [`SinkFinding`] (which is `#[non_exhaustive]`).
///
/// All fields start at neutral defaults; set only what you care about, then
/// call [`SinkFindingBuilder::build`].
#[derive(Debug, Clone)]
#[must_use]
pub struct SinkFindingBuilder {
    function: String,
    sink: String,
    arg_slot: ArgSlot,
    alert: Option<SinkAlert>,
    verdict: BackwardVerdict,
    finding_class: FindingClass,
    role: crate::analysis::taint::role::SinkRole,
    label: Option<String>,
    source_desc: Option<String>,
    sink_span: Option<(usize, usize)>,
    path: TaintPath,
    cut_reasons: Vec<&'static str>,
    cut_sites: Vec<CutSite>,
    suppressions: Vec<SanitizerSuppression>,
}

impl SinkFindingBuilder {
    /// Set the enclosing function name.
    pub fn function(mut self, v: impl Into<String>) -> Self {
        self.function = v.into();
        self
    }
    /// Set the sink call name.
    pub fn sink(mut self, v: impl Into<String>) -> Self {
        self.sink = v.into();
        self
    }
    /// Set the tainted call operand: an argument position or the receiver.
    pub fn arg_slot(mut self, v: ArgSlot) -> Self {
        self.arg_slot = v;
        self
    }
    /// Set the structured sink alert.
    pub fn alert(mut self, v: Option<SinkAlert>) -> Self {
        self.alert = v;
        self
    }
    /// Set the backward-walk verdict.
    pub fn verdict(mut self, v: BackwardVerdict) -> Self {
        self.verdict = v;
        self
    }
    /// Set the shape classification.
    pub fn finding_class(mut self, v: FindingClass) -> Self {
        self.finding_class = v;
        self
    }
    /// Set what the sink does with its input.
    pub fn role(mut self, v: crate::analysis::taint::role::SinkRole) -> Self {
        self.role = v;
        self
    }
    /// Set the identity-reporting label slug.
    pub fn label(mut self, v: Option<String>) -> Self {
        self.label = v;
        self
    }
    /// Set the human description of the taint origin.
    pub fn source_desc(mut self, v: Option<String>) -> Self {
        self.source_desc = v;
        self
    }
    /// Set the reconstructed source-to-sink chain.
    pub fn path(mut self, v: TaintPath) -> Self {
        self.path = v;
        self
    }
    /// Set the distinct reasons the backward walk was cut short.
    pub fn cut_reasons(mut self, v: Vec<&'static str>) -> Self {
        self.cut_reasons = v;
        self
    }
    /// Finish, returning the [`SinkFinding`].
    pub fn build(self) -> SinkFinding {
        SinkFinding {
            function: self.function,
            sink: self.sink,
            arg_slot: self.arg_slot,
            alert: self.alert,
            verdict: self.verdict,
            finding_class: self.finding_class,
            role: self.role,
            label: self.label,
            source_desc: self.source_desc,
            sink_span: self.sink_span,
            path: self.path,
            cut_reasons: self.cut_reasons,
            cut_sites: self.cut_sites,
            suppressions: self.suppressions,
        }
    }
}

impl SinkFindingBuilder {
    /// A builder with neutral defaults.
    pub(crate) fn neutral() -> Self {
        Self {
            function: String::new(),
            sink: String::new(),
            arg_slot: ArgSlot::Arg(0),
            alert: None,
            verdict: BackwardVerdict::Clean,
            finding_class: FindingClass::default(),
            role: crate::analysis::taint::role::SinkRole::Execution,
            label: None,
            source_desc: None,
            sink_span: None,
            path: TaintPath::default(),
            cut_reasons: Vec::new(),
            cut_sites: Vec::new(),
            suppressions: Vec::new(),
        }
    }
}
