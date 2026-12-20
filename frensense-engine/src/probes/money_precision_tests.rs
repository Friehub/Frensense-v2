// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Cross-language monetary precision probes: float storage and float equality.

use super::*;

fn storage_rules(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    res.checker
        .iter()
        .filter(|f| f.rule == crate::checks::money::STORAGE_RULE)
        .collect()
}

fn equality_rules(res: &ScanResult) -> Vec<&crate::checks::CheckerFinding> {
    res.checker
        .iter()
        .filter(|f| f.rule == crate::checks::money::EQUALITY_RULE)
        .collect()
}

#[test]
fn probe_money_01_ts_parse_float_money_fires() {
    let src = r#"
        function load(x: string) {
            const amount = parseFloat(x);
            return amount;
        }
    "#;
    assert!(
        !storage_rules(&scan_ts(src)).is_empty(),
        "parseFloat assigned to a money variable must fire"
    );
}

#[test]
fn probe_money_02_ts_money_equality_fires() {
    let src = r#"
        function same(amount: number, total: number): boolean {
            if (amount == total) return true;
            return false;
        }
    "#;
    assert!(
        !equality_rules(&scan_ts(src)).is_empty(),
        "float equality between money values must fire"
    );
}

#[test]
fn probe_money_03_ts_integer_cents_clean() {
    let src = r#"
        function same(priceCents: number, totalCents: number): boolean {
            const sum = Math.round(priceCents * 1) + totalCents;
            return sum == totalCents;
        }
    "#;
    let res = scan_ts(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "integer minor-unit money must stay clean: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_04_ts_non_money_float_compare_clean() {
    let src = r#"
        function same(ratio: number, limit: number): boolean {
            return ratio == limit;
        }
    "#;
    let res = scan_ts(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "non-monetary float comparison must stay clean: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_05_py_float_conversion_fires() {
    let src = r#"
def load(x):
    amount = float(x)
    return amount
"#;
    assert!(
        !storage_rules(&scan_py(src)).is_empty(),
        "float() assigned to money must fire"
    );
}

#[test]
fn probe_money_06_py_money_literal_equality_fires() {
    let src = r#"
def is_ten(amount):
    return amount == 9.99
"#;
    assert!(
        !equality_rules(&scan_py(src)).is_empty(),
        "money compared against a float literal must fire"
    );
}

#[test]
fn probe_money_07_py_integer_cents_clean() {
    let src = r#"
def same(amount_cents, total_cents):
    return amount_cents == total_cents
"#;
    let res = scan_py(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "integer cents comparison must stay clean: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_08_go_float_param_fires() {
    let src = r#"
package main

func settle(total float64) float64 {
    return total
}
"#;
    assert!(
        !storage_rules(&scan_go(src)).is_empty(),
        "float64 money parameter must fire"
    );
}

#[test]
fn probe_money_09_go_parse_float_fires() {
    let src = r#"
package main

import "strconv"

func load(x string) float64 {
    amount, _ := strconv.ParseFloat(x, 64)
    return amount
}
"#;
    assert!(
        !storage_rules(&scan_go(src)).is_empty(),
        "strconv.ParseFloat into money must fire"
    );
}

#[test]
fn probe_money_10_go_money_equality_fires() {
    let src = r#"
package main

func same(amount float64, total float64) bool {
    return amount == total
}
"#;
    assert!(
        !equality_rules(&scan_go(src)).is_empty(),
        "Go float64 money equality must fire"
    );
}

#[test]
fn probe_money_11_go_integer_cents_clean() {
    let src = r#"
package main

func same(amountCents int64, totalCents int64) bool {
    return amountCents == totalCents
}
"#;
    let res = scan_go(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "Go integer cents must stay clean: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_12_rust_float_money_fires() {
    let src = r#"
fn settle(price: f64, total: f64) -> bool {
    price == total
}
"#;
    let res = scan_rust(src);
    assert!(
        !storage_rules(&res).is_empty(),
        "f64 money parameter must fire storage"
    );
    assert!(
        !equality_rules(&res).is_empty(),
        "f64 money equality must fire"
    );
}

#[test]
fn probe_money_13_rust_integer_cents_clean() {
    let src = r#"
fn same(amount_cents: i64, total_cents: i64) -> bool {
    amount_cents == total_cents
}
"#;
    let res = scan_rust(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "Rust integer cents must stay clean: {:?}",
        res.checker
    );
}

#[test]
fn probe_money_14_c_float_money_fires() {
    let src = r#"
double settle(double total, double amount) {
    if (amount == total) { return amount; }
    return 0.0;
}
"#;
    let res = scan_c(src);
    assert!(
        !storage_rules(&res).is_empty(),
        "C double money parameters must fire storage"
    );
    assert!(
        !equality_rules(&res).is_empty(),
        "C double money equality must fire"
    );
}

#[test]
fn probe_money_15_c_parse_atof_fires() {
    let src = r#"
#include <stdlib.h>

double load(const char *s) {
    double amount = atof(s);
    return amount;
}
"#;
    assert!(
        !storage_rules(&scan_c(src)).is_empty(),
        "atof into money must fire"
    );
}

#[test]
fn probe_money_16_c_integer_cents_clean() {
    let src = r#"
int same(int amount_cents, int total_cents) {
    return amount_cents == total_cents;
}
"#;
    let res = scan_c(src);
    assert!(
        storage_rules(&res).is_empty() && equality_rules(&res).is_empty(),
        "C integer cents must stay clean: {:?}",
        res.checker
    );
}
