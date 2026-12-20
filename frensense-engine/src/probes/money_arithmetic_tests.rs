// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Cross-language monetary arithmetic probes: currency mixing, integer
//! division, rounded allocation drift, and fractional truncation.

use super::*;

fn rule<'a>(res: &'a ScanResult, id: &str) -> Vec<&'a crate::checks::CheckerFinding> {
    res.checker.iter().filter(|f| f.rule == id).collect()
}

fn currency_mixing(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    rule(res, crate::checks::money::CURRENCY_MIXING_RULE)
}

fn integer_division(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    rule(res, crate::checks::money::INTEGER_DIVISION_RULE)
}

fn rounding_drift(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    rule(res, crate::checks::money::ROUNDING_DRIFT_RULE)
}

fn truncation(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    rule(res, crate::checks::money::TRUNCATION_RULE)
}

#[test]
fn probe_money_17_ts_currency_mixing_fires() {
    let src = r#"
        function add(usdAmount: number, eurAmount: number) {
            return usdAmount + eurAmount;
        }
    "#;
    assert!(
        !currency_mixing(&scan_ts(src)).is_empty(),
        "adding USD and EUR amounts must fire"
    );
}

#[test]
fn probe_money_18_py_same_currency_clean() {
    let src = r#"
def add(usd_amount, usd_fee):
    return usd_amount + usd_fee
"#;
    assert!(
        currency_mixing(&scan_py(src)).is_empty(),
        "adding values in the same currency must stay clean"
    );
}

#[test]
fn probe_money_19_go_currency_comparison_fires() {
    let src = r#"
package main

func same(usdAmount float64, eurAmount float64) bool {
    return usdAmount == eurAmount
}
"#;
    assert!(
        !currency_mixing(&scan_go(src)).is_empty(),
        "comparing USD and EUR amounts must fire"
    );
}

#[test]
fn probe_money_20_rust_currency_mixing_fires() {
    let src = r#"
fn add(usd_amount: f64, eur_amount: f64) -> f64 {
    usd_amount + eur_amount
}
"#;
    assert!(
        !currency_mixing(&scan_rust(src)).is_empty(),
        "adding USD and EUR in Rust must fire"
    );
}

#[test]
fn probe_money_21_py_floor_division_fires() {
    let src = r#"
def share(total_cents, parts):
    return total_cents // parts
"#;
    assert!(
        !integer_division(&scan_py(src)).is_empty(),
        "floor-dividing money must fire"
    );
}

#[test]
fn probe_money_22_py_unit_scale_floor_division_clean() {
    let src = r#"
def to_dollars(total_cents):
    return total_cents // 100
"#;
    assert!(
        integer_division(&scan_py(src)).is_empty(),
        "dividing minor units by 100 is a unit conversion, not a split"
    );
}

#[test]
fn probe_money_23_py_non_money_floor_division_clean() {
    let src = r#"
def share(items, parts):
    return items // parts
"#;
    assert!(
        integer_division(&scan_py(src)).is_empty(),
        "integer division of non-money values must stay clean"
    );
}

#[test]
fn probe_money_24_go_integer_division_fires() {
    let src = r#"
package main

func share(totalCents int64, parts int64) int64 {
    return totalCents / parts
}
"#;
    assert!(
        !integer_division(&scan_go(src)).is_empty(),
        "Go integer division of cents must fire"
    );
}

#[test]
fn probe_money_25_go_unit_scale_division_clean() {
    let src = r#"
package main

func toDollars(totalCents int64) int64 {
    return totalCents / 100
}
"#;
    assert!(
        integer_division(&scan_go(src)).is_empty(),
        "Go cents / 100 is a unit conversion"
    );
}

#[test]
fn probe_money_26_rust_integer_division_fires() {
    let src = r#"
fn share(total_cents: i64, parts: i64) -> i64 {
    total_cents / parts
}
"#;
    assert!(
        !integer_division(&scan_rust(src)).is_empty(),
        "Rust integer division of cents must fire"
    );
}

#[test]
fn probe_money_27_rust_float_division_clean() {
    let src = r#"
fn share(total: f64, parts: i64) -> f64 {
    total / parts as f64
}
"#;
    assert!(
        integer_division(&scan_rust(src)).is_empty(),
        "floating-point division is not integer division"
    );
}

#[test]
fn probe_money_28_c_integer_division_fires() {
    let src = r#"
long share(long total_cents, long parts) {
    return total_cents / parts;
}
"#;
    assert!(
        !integer_division(&scan_c(src)).is_empty(),
        "C integer division of cents must fire"
    );
}

#[test]
fn probe_money_29_ts_rounding_drift_fires() {
    let src = r#"
        function share(total: number, parts: number) {
            return Math.round(total / parts * 100) / 100;
        }
    "#;
    assert!(
        !rounding_drift(&scan_ts(src)).is_empty(),
        "Math.round on a monetary split must fire"
    );
}

#[test]
fn probe_money_30_py_rounding_drift_fires() {
    let src = r#"
def share(total, parts):
    return round(total / parts, 2)
"#;
    assert!(
        !rounding_drift(&scan_py(src)).is_empty(),
        "round() on a monetary split must fire"
    );
}

#[test]
fn probe_money_31_go_rounding_drift_fires() {
    let src = r#"
package main

import "math"

func share(total float64, parts float64) float64 {
    return math.Round(total / parts * 100) / 100
}
"#;
    assert!(
        !rounding_drift(&scan_go(src)).is_empty(),
        "math.Round on a monetary split must fire"
    );
}

#[test]
fn probe_money_32_rust_rounding_drift_fires() {
    let src = r#"
fn share(total: f64, parts: f64) -> f64 {
    (total / parts * 100.0).round() / 100.0
}
"#;
    assert!(
        !rounding_drift(&scan_rust(src)).is_empty(),
        "Rust round() on a monetary split must fire"
    );
}

#[test]
fn probe_money_33_ts_rounding_unit_conversion_clean() {
    let src = r#"
        function toCents(total: number) {
            return Math.round(total * 100);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        rounding_drift(&res).is_empty() && truncation(&res).is_empty(),
        "rounding a scaled total is not a rounded split: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_34_ts_floor_of_division_reported_once() {
    let src = r#"
        function share(total: number, parts: number) {
            return Math.floor(total / parts);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        !rounding_drift(&res).is_empty(),
        "Math.floor on a monetary split must fire as rounded division"
    );
    assert!(
        truncation(&res).is_empty(),
        "the same call must not also fire as generic truncation"
    );
}

#[test]
fn probe_money_35_py_int_truncation_fires() {
    let src = r#"
def to_int(amount):
    return int(amount)
"#;
    assert!(
        !truncation(&scan_py(src)).is_empty(),
        "int() on a monetary amount must fire"
    );
}

#[test]
fn probe_money_36_ts_floor_truncation_fires() {
    let src = r#"
        function toCents(total: number) {
            return Math.floor(total * 100);
        }
    "#;
    assert!(
        !truncation(&scan_ts(src)).is_empty(),
        "Math.floor on a scaled monetary value must fire"
    );
}

#[test]
fn probe_money_37_rust_truncation_fires() {
    let src = r#"
fn drop_fraction(total: f64) -> f64 {
    total.trunc()
}
"#;
    assert!(
        !truncation(&scan_rust(src)).is_empty(),
        "Rust trunc() on money must fire"
    );
}

#[test]
fn probe_money_38_c_floor_truncation_fires() {
    let src = r#"
#include <math.h>

double drop_fraction(double total) {
    return floor(total * 100);
}
"#;
    assert!(
        !truncation(&scan_c(src)).is_empty(),
        "C floor() on money must fire"
    );
}

#[test]
fn probe_money_39_py_minor_unit_int_clean() {
    let src = r#"
def whole(amount_cents):
    return int(amount_cents)
"#;
    assert!(
        truncation(&scan_py(src)).is_empty(),
        "int() of already-integer minor units must stay clean"
    );
}

#[test]
fn probe_money_40_ts_non_money_floor_clean() {
    let src = r#"
        function bucket(ratio: number) {
            return Math.floor(ratio);
        }
    "#;
    assert!(
        truncation(&scan_ts(src)).is_empty(),
        "flooring a non-monetary ratio must stay clean"
    );
}
