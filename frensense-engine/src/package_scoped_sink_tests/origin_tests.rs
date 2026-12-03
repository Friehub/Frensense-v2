// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

// ---- the #241 flip, on a name the pack declares BOTH bare and scoped ----
//
// `revalidatePath` is a bare sink in the pack (`JS_SINK_NAMES`) and a
// package-scoped row for `next/cache`. The four bodies below differ only in
// what the call site's origin resolves to, so the fact layer is the only
// thing that can tell them apart.
//
// Before the origin model, a resolved origin that merely missed the fact
// fell back to the bare name: every one of them fired, so scoping a pack
// row changed nothing and `fast-cache` (a different package with the same
// method name) was a false positive. Now only the two recall-safe rows fire.

/// Own origin: the fact's package. Must fire (the recall this pair keeps).
const REVALIDATE_OWN_ORIGIN: &str = r#"
const { revalidatePath } = require('next/cache');

function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

/// A *different* package with the same method name. The origin is known
/// and it is not `next/cache`: must stay silent. This is the row that
/// flips from firing to silent with the origin model.
const REVALIDATE_OTHER_ORIGIN: &str = r#"
const { revalidatePath } = require('fast-cache');

function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

/// The program's own module, reached through a relative specifier. It is
/// not a package, so the origin stays unknown and the bare twin still
/// arms: a local wrapper around the framework call must not be silenced.
const REVALIDATE_LOCAL_ORIGIN: &str = r#"
const cache = require('./cache');

function handler(req, res) {
  return cache.revalidatePath(req.query.path);
}
"#;

/// No import at all: origin unknown, universal fact applies (recall).
const REVALIDATE_NO_ORIGIN: &str = r#"
function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

#[test]
fn scoped_name_fires_under_its_own_package_origin() {
    let findings = run_js(REVALIDATE_OWN_ORIGIN);
    assert!(
        has_revalidate_finding(&findings),
        "next/cache's revalidatePath must fire; got {findings:?}"
    );
}

#[test]
fn scoped_name_is_silent_under_a_different_package_origin() {
    let findings = run_js(REVALIDATE_OTHER_ORIGIN);
    assert!(
        !has_revalidate_finding(&findings),
        "a resolved origin that is not next/cache must not arm the bare twin; got {findings:?}"
    );
}

#[test]
fn scoped_name_fires_when_the_origin_is_the_programs_own_module() {
    let findings = run_js(REVALIDATE_LOCAL_ORIGIN);
    assert!(
        has_revalidate_finding(&findings),
        "a relative import is not a package: unknown origin keeps the bare twin; got {findings:?}"
    );
}

/// The real driver package, not the framework adapter the fact names: the
/// language classifies both as NoSQL, so the fact generalises to the
/// driver it wraps. Without the category the origin is a *resolved
/// different* package and the call would go silent.
///
/// `find` is also an IDOR finder, so the payload is an identity payload
/// (a scalar filter is gated out by the identity-shape rule, unchanged by
/// the #242 conversion).
const FIND_SIBLING_PACKAGE: &str = r#"
const mongoose = require('mongoose');

function handler(req, res) {
  return mongoose.find({ _id: req.query.q });
}
"#;

/// A receiver merely *named* like a declared package (`nuxt` is a scoped
/// package key; here the binding is a local factory result): the origin is
/// the receiver's spelling, not resolution, so it may arm a fact by name
/// but must never suppress one - the bare twin still applies. The same
/// body with a *resolved* different package is the silent row above.
const INFERRED_ORIGIN: &str = r#"
function makeClient() {
  return {};
}

function handler(req, res) {
  const nuxt = makeClient();
  return nuxt.revalidatePath(req.query.path);
}
"#;

fn has_find_finding(findings: &[crate::analysis::taint::engine::SinkFinding]) -> bool {
    findings
        .iter()
        .any(|f| f.sink.contains("find") && f.alert.is_some())
}

/// The native driver chain, no model layer: the receiver resolves through
/// the `mongodb` import, so the scoped fact arms.
const FIND_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').findOne({ _id: req.query.q });
}
"#;

/// A plain array's `find` is the false positive this conversion exists to
/// close: no import, no package origin, no sink.
const FIND_ARRAY_RECEIVER: &str = r#"
function handler(req, res) {
  const items = [{ id: 'a' }];
  return items.find((item) => item.id === req.query.q);
}
"#;

/// A resolved origin that is another package: lodash's `find` is a
/// collection helper, not a query.
const FIND_LODASH: &str = r#"
import _ from 'lodash';

function handler(req, res) {
  return _.find([], { id: req.query.q });
}
"#;

#[test]
fn scoped_name_fires_for_a_sibling_package_of_the_same_category() {
    let findings = run_js(FIND_SIBLING_PACKAGE);
    assert!(
        has_find_finding(&findings),
        "mongoose is the driver @nestjs/mongoose wraps; the fact must generalise; got {findings:?}"
    );
}

#[test]
fn scoped_finder_fires_with_native_mongodb_origin() {
    let findings = run(FIND_NATIVE_MONGODB);
    assert!(
        has_find_finding(&findings),
        "the native mongodb driver must arm the scoped finder; got {findings:?}"
    );
}

#[test]
fn scoped_finder_is_silent_on_an_array_receiver() {
    let findings = run_js(FIND_ARRAY_RECEIVER);
    assert!(
        !has_find_finding(&findings),
        "Array.prototype.find must not be a sink; got {findings:?}"
    );
}

#[test]
fn scoped_finder_is_silent_on_a_resolved_other_package() {
    let findings = run(FIND_LODASH);
    assert!(
        !has_find_finding(&findings),
        "lodash's find resolves to another package and must stay silent; got {findings:?}"
    );
}

// ---- the rest of the Mongo finder family (#242) ----
//
// `findOneAndUpdate`/`findOneAndDelete`/`findOneAndReplace` and the two
// generic names `count`/`update` were the last bare Mongo verbs. Each body
// below is the driver shape with an identity payload, so the only thing
// separating armed from silent is whether the call's origin resolves to
// the driver that defines the query.

fn fires(findings: &[crate::analysis::taint::engine::SinkFinding], call: &str) -> bool {
    findings.iter().any(|f| {
        let last = f.sink.rsplit('.').next().unwrap_or(f.sink.as_str());
        last == call && f.alert.is_some()
    })
}

const FIND_ONE_AND_UPDATE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndUpdate({ _id: req.query.id }, { name: 'x' });
}
"#;

const FIND_ONE_AND_DELETE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndDelete({ _id: req.query.id });
}
"#;

const FIND_ONE_AND_REPLACE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndReplace({ _id: req.query.id }, { name: 'x' });
}
"#;

/// `count` on the native driver chain: the receiver resolves through the
/// `mongodb` import, so the scoped fact arms.
const COUNT_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').count({ _id: req.query.id });
}
"#;

/// `update` (deprecated but still shipped) on the same chain.
const UPDATE_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').update({ _id: req.query.id }, { name: 'x' });
}
"#;

/// A local helper object carrying every converted method name. No import,
/// no package origin: the everyday `count`/`update` false positive this
/// conversion exists to close.
const LOCAL_HELPER_RECEIVER: &str = r#"
function makeStore() {
  return { count() {}, update() {}, findOneAndUpdate() {} };
}

function handler(req, res) {
  const store = makeStore();
  store.count({ _id: req.query.id });
  store.update({ _id: req.query.id }, {});
  store.findOneAndUpdate({ _id: req.query.id }, {});
  return null;
}
"#;

/// lodash ships `update` as a collection helper: a resolved origin from
/// another package must not inherit the driver's fact.
const LODASH_UPDATE: &str = r#"
import _ from 'lodash';

function handler(req, res) {
  return _.update({}, 'a.b', () => req.query.id);
}
"#;

#[test]
fn converted_single_record_verbs_fire_under_their_driver() {
    for (src, call) in [
        (FIND_ONE_AND_UPDATE_MONGOOSE, "findOneAndUpdate"),
        (FIND_ONE_AND_DELETE_MONGOOSE, "findOneAndDelete"),
        (FIND_ONE_AND_REPLACE_MONGOOSE, "findOneAndReplace"),
        (COUNT_NATIVE_MONGODB, "count"),
        (UPDATE_NATIVE_MONGODB, "update"),
    ] {
        let findings = run(src);
        assert!(
            fires(&findings, call),
            "{call} under its driver must fire; got {findings:?}"
        );
    }
}

#[test]
fn converted_verbs_are_silent_on_a_local_helper_receiver() {
    let findings = run_js(LOCAL_HELPER_RECEIVER);
    for call in ["count", "update", "findOneAndUpdate"] {
        assert!(
            !fires(&findings, call),
            "a local helper's {call} must not be a sink; got {findings:?}"
        );
    }
}

#[test]
fn converted_update_is_silent_on_a_resolved_other_package() {
    let findings = run_js(LODASH_UPDATE);
    assert!(
        !fires(&findings, "update"),
        "lodash's update resolves to another package and must stay silent; got {findings:?}"
    );
}

#[test]
fn inferred_origin_does_not_suppress_a_bare_twin() {
    let findings = run_js(INFERRED_ORIGIN);
    assert!(
        has_revalidate_finding(&findings),
        "a receiver named like a package is a guess, not an origin: it must not suppress; got {findings:?}"
    );
}

#[test]
fn scoped_name_fires_when_no_origin_resolves() {
    let findings = run_js(REVALIDATE_NO_ORIGIN);
    assert!(
        has_revalidate_finding(&findings),
        "unknown origin keeps the recall-safe fallback; got {findings:?}"
    );
}
