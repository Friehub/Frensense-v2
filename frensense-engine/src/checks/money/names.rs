// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Monetary-name, float-type and numeric-literal helpers for the money check.

use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Operand, VarId, strip_quotes};
use rustc_hash::FxHashSet;

/// Strong monetary nouns: word tokens (split on case and punctuation) that
/// mark a value as an amount of money. Kept deliberately narrow - generic
/// numerics (`count`, `index`, `sum`) are not money, and a token matches only
/// as a whole word so `fee` does not hit `coffee`, nor `tax` `taxonomy`.
pub(super) static MONEY_WORDS: &[&str] = &[
    "amount",
    "amounts",
    "price",
    "prices",
    "balance",
    "balances",
    "subtotal",
    "fee",
    "fees",
    "tax",
    "taxes",
    "tip",
    "tips",
    "salary",
    "salaries",
    "wage",
    "wages",
    "invoice",
    "invoices",
    "payment",
    "payments",
    "refund",
    "refunds",
    "cost",
    "costs",
    "revenue",
    "expense",
    "expenses",
    "debit",
    "debits",
    "credit",
    "credits",
    "cent",
    "cents",
    "currency",
    "currencies",
    "money",
    "monetary",
    "cash",
    "payout",
    "payouts",
    "premium",
    "premiums",
    "installment",
    "installments",
    "principal",
    "discount",
    "discounts",
    "billing",
    "ledger",
    "charge",
    "charges",
    "fare",
    "fares",
    "total",
    "totals",
    "usd",
    "eur",
    "gbp",
    "jpy",
    "inr",
    "cny",
    "aud",
    "cad",
    "chf",
    "hkd",
    "sgd",
    "nzd",
];

/// Noun tokens that mark integer minor-unit storage (`amountCents`,
/// `price_minor`): these are the recommended representation, not float money.
pub(super) static MINOR_UNIT_WORDS: &[&str] = &[
    "cent", "cents", "penny", "pennies", "minor", "mills", "basis",
];

/// Coarse function names that convert text/numbers into binary floating
/// point. Matched on the last call-path segment, lowercased.
pub(super) static FLOAT_CONVERSIONS: &[&str] = &[
    "parsefloat",
    "parse_float",
    "parsedouble",
    "parse_double",
    "atof",
    "strtof",
    "strtod",
    "float",
    "float32",
    "float64",
    "number",
    "tofloat",
    "todouble",
];

/// Methods that may be declared as floating point in type records.
pub(super) static FLOAT_TYPES: &[&str] = &[
    "float", "double", "f32", "f64", "float32", "float64", "number", "real",
];

/// Is `text` a monetary name? Splits camelCase and snake_case into words,
/// matches each word against [`MONEY_WORDS`], and rejects explicit
/// minor-unit names (`amountCents`, `price_minor`) which are the safe
/// integer representation.
pub(crate) fn is_money_name(text: &str) -> bool {
    let mut word = String::new();
    let mut words = Vec::new();
    let mut prev_lower = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            word.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            prev_lower = false;
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    if words.iter().any(|w| MINOR_UNIT_WORDS.contains(&w.as_str())) {
        return false;
    }
    words.iter().any(|w| MONEY_WORDS.contains(&w.as_str()))
}

/// Is `type_name` a binary floating-point type (not a decimal/money type)?
pub(crate) fn is_float_type(type_name: &str) -> bool {
    let normalized = type_name
        .trim()
        .trim_start_matches([':', '&', '*', ' '])
        .to_ascii_lowercase();
    if normalized.contains("decimal") {
        return false;
    }
    FLOAT_TYPES.contains(&normalized.as_str())
}

/// A TypeScript/JavaScript `number` annotation: a float for value-flow
/// evidence, but not an explicit float choice worth reporting as storage.
pub(super) fn is_number_annotation(type_name: &str) -> bool {
    type_name
        .trim()
        .trim_start_matches(':')
        .eq_ignore_ascii_case("number")
}

pub(super) fn is_float_conversion(path: &str) -> bool {
    let last = last_segment(path).to_ascii_lowercase();
    FLOAT_CONVERSIONS.contains(&last.as_str())
}

/// Value of a numeric literal operand written in source text. Integer
/// literals are `Operand::IntLiteral`; non-integer numeric literals remain
/// `StringLiteral` with their unquoted source text (including forms like
/// `9.99_f64` or `1.5f`). Returns `Some` only for literals with a fractional
/// part or exponent, so `100` stays an integer.
pub(crate) fn float_literal(operand: &Operand) -> Option<f64> {
    let Operand::StringLiteral(raw) = operand else {
        return None;
    };
    let trimmed = raw.trim();
    if trimmed.starts_with(['"', '\'', '`']) {
        return None;
    }
    // Strip a Rust/Go/C numeric type suffix (`_f64`, `f`, `L`, `f32`).
    let mut text = trimmed;
    for suffix in ["_f64", "_f32", "_f", "f64", "f32", "f", "d", "L", "l"] {
        if let Some(stripped) = text.strip_suffix(suffix) {
            text = stripped;
            break;
        }
    }
    if text.is_empty() || (!text.contains('.') && !text.contains('e') && !text.contains('E')) {
        return None;
    }
    text.replace('_', "").parse::<f64>().ok()
}

pub(super) fn operand_name(ir: &FunctionIR, operand: &Operand) -> Option<String> {
    match operand {
        Operand::Var(v) => ir
            .var_metadata
            .get(v)
            .and_then(|m| m.source_name.clone())
            .or_else(|| Some(ir.var_name(*v))),
        Operand::StringLiteral(raw) => Some(strip_quotes(raw).to_string()),
        Operand::IntLiteral(i) => Some(i.to_string()),
        Operand::FloatLiteral(f) => Some(f.to_string()),
        _ => None,
    }
}

pub(super) fn operand_money(
    ir: &FunctionIR,
    money: &FxHashSet<VarId>,
    operand: &Operand,
) -> Option<String> {
    match operand {
        Operand::Var(v) => {
            if !money.contains(v) {
                return None;
            }
            ir.var_metadata
                .get(v)
                .and_then(|m| m.source_name.clone())
                .or_else(|| Some("money".to_string()))
        }
        _ => None,
    }
}

pub(super) fn operand_float(
    operand: &Operand,
    floats: &FxHashSet<VarId>,
    float_from: &rustc_hash::FxHashMap<VarId, String>,
) -> bool {
    match operand {
        Operand::Var(v) => floats.contains(v) || float_from.contains_key(v),
        _ => float_literal(operand).is_some(),
    }
}
