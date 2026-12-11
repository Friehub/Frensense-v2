// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Per-function relational summaries, computed bottom-up over the call graph's
//! strongly connected components.
//!
//! A summary is an *under*-approximation of what one function does with a
//! tainted argument, and its only consumer is the deletion of the conservative
//! `arg → result` pass-through edge at a call site. Deleting that edge is sound
//! only when the summary accounts for everything the callee can do, so the two
//! rules below follow from that:
//!
//! * **Cycles are iterated to a fixpoint.** A component's members read each
//!   other's summaries, so summing each one once, in whatever order the DFS
//!   happened to emit, can leave a member holding a `false` its sibling would
//!   have disproved one round later. Every component is iterated until no
//!   summary changes, bounded by the component size.
//!
//! * **A partial summary never licenses deletion.** Members of a cycle get
//!   [`TaintSummary::partial`] set once the fixpoint settles. Their summaries
//!   are still applied (they only ever add taint), but the pass-through edges at
//!   their call sites stay: a fixpoint over an under-approximating domain is
//!   not a replacement for a sound over-approximation.
//!
//! Suppression also runs *before* a component's summaries exist, so a cycle can
//! never delete the pass-through edges that carry its own recursion.

use super::*;
use std::collections::VecDeque;

// ---------------------------------------------------------------------------
// Relational taint summary
// ---------------------------------------------------------------------------

/// CFTaint-style relational summary: *not* "is this function tainted?" but
/// "if argument slot `s` is tainted, which outputs become tainted?".
///
/// Applied differently at each call site, this gives context sensitivity for
/// free at the summary-application step.
#[derive(Debug, Clone, Default)]
pub struct TaintSummary {
    /// Program name of the function the summary describes.
    pub function_name: String,
    /// Indexed by formal parameter slot. `true` if taint introduced at that
    /// parameter can reach any of the function's return values.
    pub param_taints_return: Vec<bool>,
    /// `true` when the function sits in a call-graph cycle, where the summary
    /// is a fixpoint of summaries that depend on each other. It
    /// under-approximates the function's flow, so it may be applied but may
    /// never suppress a conservative edge (see the module docs).
    pub partial: bool,
}

impl TaintSummary {
    /// True if taint at parameter slot `slot` flows to the return value.
    pub(crate) fn taints_return(&self, slot: usize) -> bool {
        self.param_taints_return.get(slot).copied().unwrap_or(false)
    }

    /// True if `other` carries exactly the same flow facts as this summary.
    fn same_as(&self, other: &TaintSummary) -> bool {
        self.partial == other.partial && self.param_taints_return == other.param_taints_return
    }
}

impl<'a> ProgramSvfg<'a> {
    // -----------------------------------------------------------------------
    // Step 2: bottom-up order over the call graph's SCCs (leaves first)
    // -----------------------------------------------------------------------

    /// Condense the call graph into strongly connected components and record
    /// the component order the summaries are computed in.
    ///
    /// [`ProgramSvfg::topological_order`] is the same order flattened: every
    /// component's members appear after every component they call.
    pub(super) fn compute_topological_order(&mut self) {
        let components = self.call_graph_sccs();
        let mut order = Vec::with_capacity(self.functions.len());
        for component in &components {
            order.extend(component.iter().copied());
        }
        self.topological_order = order;
        self.scc_members = components;
    }

    /// Resolved callees of one function, sorted and deduped.
    fn call_targets(&self, fi: usize) -> Vec<usize> {
        let Some(entry) = self.functions.get(fi) else {
            return Vec::new();
        };
        let mut callees: Vec<usize> = entry
            .bindings
            .iter()
            .flat_map(|b| b.callees.iter().copied())
            .collect();
        callees.sort_unstable();
        callees.dedup();
        callees
    }

    /// True when `fi` is the only member of its component and does not call
    /// itself: the case where one analysis is the answer, not a fixpoint.
    fn is_acyclic_singleton(&self, component: &[usize]) -> bool {
        let [only] = component else {
            return false;
        };
        !self.call_targets(*only).contains(only)
    }

    /// Strongly connected components of the call graph, emitted callees-first.
    ///
    /// Iterative Tarjan: recursion depth here would follow the call chain, and
    /// a real program nests deeper than a worker thread's stack likes. Tarjan
    /// completes a component only after every component it can reach, so the
    /// emission order is a reverse topological order of the condensation -
    /// exactly the leaves-first order the summaries need.
    fn call_graph_sccs(&self) -> Vec<Vec<usize>> {
        let n = self.functions.len();
        let succ: Vec<Vec<usize>> = (0..n).map(|fi| self.call_targets(fi)).collect();
        // Tarjan's per-node state, keyed by function index rather than held in
        // `vec![_; n]`: the algorithm looks nodes up by id, and the crate's
        // `indexing_slicing` budget is for code that has no alternative.
        let mut seen: FxHashSet<usize> = FxHashSet::default();
        let mut index: FxHashMap<usize, usize> = FxHashMap::default();
        let mut low: FxHashMap<usize, usize> = FxHashMap::default();
        let mut on_stack: FxHashSet<usize> = FxHashSet::default();
        let mut stack: Vec<usize> = Vec::new();
        let mut components: Vec<Vec<usize>> = Vec::new();
        let mut next_index = 0usize;
        // (node, cursor into its successor list)
        let mut work: Vec<(usize, usize)> = Vec::new();

        for root in 0..n {
            if !seen.insert(root) {
                continue;
            }
            index.insert(root, next_index);
            low.insert(root, next_index);
            next_index += 1;
            stack.push(root);
            on_stack.insert(root);
            work.push((root, 0));

            while let Some(&(v, cursor)) = work.last() {
                let target = succ.get(v).and_then(|s| s.get(cursor)).copied();
                let Some(w) = target else {
                    work.pop();
                    if let Some(&(parent, _)) = work.last() {
                        let parent_low = low.get(&parent).copied().unwrap_or(0);
                        let node_low = low.get(&v).copied().unwrap_or(0);
                        low.insert(parent, parent_low.min(node_low));
                    }
                    if low.get(&v).copied() == index.get(&v).copied() {
                        let mut component = Vec::new();
                        while let Some(member) = stack.pop() {
                            on_stack.remove(&member);
                            component.push(member);
                            if member == v {
                                break;
                            }
                        }
                        component.sort_unstable();
                        components.push(component);
                    }
                    continue;
                };
                if let Some(top) = work.last_mut() {
                    top.1 += 1;
                }
                if seen.insert(w) {
                    index.insert(w, next_index);
                    low.insert(w, next_index);
                    next_index += 1;
                    stack.push(w);
                    on_stack.insert(w);
                    work.push((w, 0));
                } else if on_stack.contains(&w) {
                    let reachable = index.get(&w).copied().unwrap_or(0);
                    let node_low = low.get(&v).copied().unwrap_or(0);
                    low.insert(v, node_low.min(reachable));
                }
            }
        }
        components
    }

    // -----------------------------------------------------------------------
    // Step 3: summaries, one component at a time
    // -----------------------------------------------------------------------

    pub(super) fn compute_summaries(&mut self, config: &TaintConfig, facts: &FactTable) {
        let components = self.scc_members.clone();
        for component in &components {
            // Suppress first: no member of this component has a summary yet,
            // so a cycle keeps the pass-through edges its recursion needs.
            for &fi in component {
                self.suppress_pass_through(fi, facts);
            }
            if self.is_acyclic_singleton(component) {
                if let [only] = component.as_slice() {
                    let summary = self.compute_one_summary(*only, config, facts);
                    if let Some(entry) = self.functions.get_mut(*only) {
                        entry.summary = Some(summary);
                    }
                }
                continue;
            }
            self.summarise_component(component, config, facts);
        }
    }

    /// Iterate a cyclic component to a fixpoint, then mark it partial.
    ///
    /// Each round reads the previous round's summaries, so a flow that only
    /// becomes visible once a sibling's base case is known still arrives. The
    /// bound is the component size plus one: information travels at least one
    /// call edge per round, and the longest path around a cycle of `k` members
    /// is `k` hops.
    fn summarise_component(
        &mut self,
        component: &[usize],
        config: &TaintConfig,
        facts: &FactTable,
    ) {
        for _ in 0..=component.len() {
            let mut changed = false;
            for &fi in component {
                let candidate = self.compute_one_summary(fi, config, facts);
                let differs = match self.functions.get(fi).and_then(|f| f.summary.as_ref()) {
                    Some(previous) => !previous.same_as(&candidate),
                    None => true,
                };
                if differs {
                    if let Some(entry) = self.functions.get_mut(fi) {
                        entry.summary = Some(candidate);
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for &fi in component {
            if let Some(summary) = self.functions.get_mut(fi).and_then(|f| f.summary.as_mut()) {
                summary.partial = true;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pass-through suppression
    // -----------------------------------------------------------------------

    /// True when applying the callees' summaries accounts for the whole call,
    /// so the conservative `arg → result` edges may be deleted. Every resolved
    /// callee must have a summary, and none of them may be partial: one
    /// unsummarised or cyclic target is enough to keep the sound edge.
    fn summary_replaces_pass_through(&self, binding: &CallBinding) -> bool {
        !binding.callees.is_empty()
            && binding.callees.iter().all(|&gi| {
                self.functions
                    .get(gi)
                    .and_then(|f| f.summary.as_ref())
                    .is_some_and(|s| !s.partial)
            })
    }

    /// Delete the local `arg → result` pass-through edges whose call site is
    /// fully covered by complete callee summaries.
    fn suppress_pass_through(&mut self, fi: usize, facts: &FactTable) {
        let Some(entry) = self.functions.get(fi) else {
            return;
        };
        let mut suppressible: Vec<(NodeKey, NodeKey)> = entry
            .bindings
            .iter()
            .filter(|b| self.summary_replaces_pass_through(b))
            .filter_map(|b| b.ret_node.map(|r| (b, r)))
            .flat_map(|(b, r)| {
                b.args
                    .iter()
                    .map(move |(a, _)| (*a, r))
                    .chain(b.receiver.map(|recv| (recv, r)))
            })
            .collect();

        // External calls with registered propagator rules: suppress pass-through
        // edges for argument slots that do NOT propagate taint.
        for b in &entry.bindings {
            if b.callees.is_empty()
                && let Some(r) = b.ret_node
            {
                if let Some(propagating_slots) = facts.propagator_input_args(&b.callee_name)
                    && !propagating_slots.is_empty()
                {
                    for (a, slot) in &b.args {
                        if !propagating_slots.contains(slot) {
                            suppressible.push((*a, r));
                        }
                    }
                }
                // Spec rules with `tainted_receiver: false`: the
                // receiver -> return edge is suppressed as well.
                // Receiver edges exist by default for external
                // method-shaped calls; without this the flag would be
                // read at declaration time and silently dropped.
                if facts.propagator_blocks_receiver(&b.callee_name)
                    && let Some(recv) = b.receiver
                {
                    suppressible.push((recv, r));
                }
                // A literal-keyed library read (`conf.get('s', 'k')`) is
                // resolved by the graph's keyed store edge, so the
                // default receiver -> return pass-through is suppressed
                // for that call alone: it would otherwise return every
                // value the object stored under any key.
                if let Some(recv) = b.receiver
                    && crate::graph::svfg::is_keyed_library_read(entry.ir, &recv)
                {
                    suppressible.push((recv, r));
                }
            }
        }

        for (from, to) in suppressible {
            self.suppressed.insert((fi, from, to));
        }
    }

    /// Compositional summary for one function: BFS restricted to the
    /// function's *own* graph; at call sites with summarised callees, apply
    /// the callee summary instead of crossing into it.
    pub(super) fn compute_one_summary(
        &self,
        fi: usize,
        config: &TaintConfig,
        facts: &FactTable,
    ) -> TaintSummary {
        let fe = &self.functions[fi];
        let nparams = fe.ir.parameters.len();
        let mut param_taints_return = vec![false; nparams];

        for (p, &param) in fe.ir.parameters.iter().enumerate() {
            let Some(&seed) = fe.def_site.get(&param) else {
                continue;
            };
            let mut visited: FxHashSet<NodeKey> = FxHashSet::default();
            visited.insert(seed);
            let mut queue: VecDeque<NodeKey> = VecDeque::new();
            queue.push_back(seed);

            while let Some(cur) = queue.pop_front() {
                let node = match fe.svfg.node(&cur) {
                    Some(n) => n,
                    None => continue,
                };

                if node.kind == NodeKind::FormalRet {
                    param_taints_return[p] = true;
                }

                // Apply a summarised callee at an ActualArg node instead of
                // crossing into the callee graph (compositional step).
                if let Some(&(bi, slot)) = fe.arg_slots.get(&cur) {
                    let binding = &fe.bindings[bi];
                    for &gi in &binding.callees {
                        let callee_has_recv =
                            self.functions[gi].ir.parameters.first().is_some_and(|&p| {
                                self.functions[gi]
                                    .ir
                                    .var_metadata
                                    .get(&p)
                                    .and_then(|m| m.source_name.as_deref())
                                    .is_some_and(|name| facts.is_receiver_param(name))
                            });
                        let callee_slot = match slot {
                            crate::graph::svfg::ArgSlot::Receiver => {
                                callee_has_recv.then_some(0)
                            }
                            crate::graph::svfg::ArgSlot::Arg(index) => {
                                Some(index + u32::from(callee_has_recv))
                            }
                        };
                        if let Some(cs) = callee_slot
                            && let Some(sum) = &self.functions[gi].summary
                            && sum.taints_return(cs as usize)
                            && let Some(ret) = binding.ret_node
                            && visited.insert(ret)
                        {
                            queue.push_back(ret);
                            break; // ret already queued
                        }
                    }
                }

                for succ in node.successors() {
                    if self.suppressed.contains(&(fi, cur, succ)) {
                        continue;
                    }
                    if is_sanitizer_use_with_facts(fe.ir, config, facts, &succ) {
                        continue;
                    }
                    if visited.insert(succ) {
                        queue.push_back(succ);
                    }
                }
            }
        }

        TaintSummary {
            function_name: fe.name.clone(),
            param_taints_return,
            partial: false,
        }
    }
}
