// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Monetary-name, float/currency helpers and numeric-literal parsing for the
//! money check.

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

/// ISO currency codes that can disambiguate a monetary variable's currency.
/// `try` (Turkish lira) is deliberately omitted because it collides with the
/// English verb in names like `tryAgain`.
pub(super) static CURRENCY_CODES: &[&str] = &[
    "usd", "eur", "gbp", "jpy", "inr", "cny", "aud", "cad", "chf", "hkd", "sgd", "nzd", "krw",
    "sek", "nok", "dkk", "pln", "mxn", "brl", "zar", "rub", "aed", "sar",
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

/// Calls that round a value to an integer or decimal place. Rounded division
/// of money loses the remainder when the parts are recombined.
pub(super) static ROUNDING_CALLS: &[&str] = &[
    "round", "floor", "ceil", "ceiling", "trunc", "truncate", "tofixed",
];

/// Calls that discard the fractional part of a monetary value. Includes
/// integer casts written as calls (`int(x)`, `int64(x)`).
pub(super) static TRUNCATING_CALLS: &[&str] = &[
    "floor", "trunc", "truncate", "int", "int8", "int16", "int32", "int64", "long", "short",
    "toint", "to_int", "to_i32", "to_i64",
];

/// Signed and unsigned integer type names used to distinguish integer
/// division from floating-point division in typed languages.
pub(super) static INTEGER_TYPES: &[&str] = &[
    "int", "integer", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32",
    "uint64", "i8", "i16", "i32", "i64", "i128", "u8", "u16", "u32", "u64", "u128", "isize",
    "usize", "long", "short", "byte", "bigint",
];

/// Split a source name into lowercase words at case and punctuation changes.
fn name_words(text: &str) -> Vec<String> {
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
    words
}

/// Is `text` a monetary name in floating-point contexts? Matches
/// [`MONEY_WORDS`] and rejects explicit minor-unit names (`amountCents`,
/// `price_minor`) which are the safe integer representation.
pub(crate) fn is_money_name(text: &str) -> bool {
    let words = name_words(text);
    if words.iter().any(|w| MINOR_UNIT_WORDS.contains(&w.as_str())) {
        return false;
    }
    words.iter().any(|w| MONEY_WORDS.contains(&w.as_str()))
}

/// Is `text` an explicit minor-unit name (`amountCents`, `price_minor`)?
pub(super) fn is_minor_unit_name(text: &str) -> bool {
    name_words(text)
        .iter()
        .any(|w| MINOR_UNIT_WORDS.contains(&w.as_str()))
}

/// Is `text` monetary in any representation? Includes minor-unit names
/// (`amount_cents`, `totalCents`) for integer-division and currency checks
/// where integer minor units are normal money.
pub(super) fn is_monetary_name(text: &str) -> bool {
    let words = name_words(text);
    words
        .iter()
        .any(|w| MONEY_WORDS.contains(&w.as_str()) || MINOR_UNIT_WORDS.contains(&w.as_str()))
}

/// Currency code carried by a monetary name (`usdAmount` -> `usd`), if any.
pub(super) fn currency_code(text: &str) -> Option<String> {
    if !is_monetary_name(text) {
        return None;
    }
    name_words(text)
        .into_iter()
        .find(|w| CURRENCY_CODES.contains(&w.as_str()))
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

pub(super) fn is_integer_type(type_name: &str) -> bool {
    let normalized = type_name
        .trim()
        .trim_start_matches([':', '&', '*', ' '])
        .to_ascii_lowercase();
    INTEGER_TYPES.contains(&normalized.as_str())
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

pub(super) fn is_rounding_call(path: &str) -> bool {
    let last = last_segment(path).to_ascii_lowercase();
    ROUNDING_CALLS.contains(&last.as_str())
}

pub(super) fn is_truncating_call(path: &str) -> bool {
    let last = last_segment(path).to_ascii_lowercase();
    TRUNCATING_CALLS.contains(&last.as_str())
}

fn numeric_literal_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(['"', '\'', '`']) {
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
    Some(text.replace('_', ""))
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
    let text = numeric_literal_text(raw)?;
    if !text.contains('.') && !text.contains('e') && !text.contains('E') {
        return None;
    }
    text.parse::<f64>().ok()
}

fn numeric_literal_value(operand: &Operand) -> Option<f64> {
    match operand {
        Operand::IntLiteral(i) => Some(*i as f64),
        Operand::StringLiteral(raw) => numeric_literal_text(raw)?.parse::<f64>().ok(),
        _ => None,
    }
}

/// Is this operand a unit-conversion scale literal (`1`, `10`, `100`,
/// `1000`)? Dividing or multiplying money by these converts minor units and
/// is not a rounded split.
pub(super) fn is_unit_scale_literal(operand: &Operand) -> bool {
    let Some(value) = numeric_literal_value(operand) else {
        return false;
    };
    if !value.is_finite() {
        return false;
    }
    let rounded = value.trunc();
    if value.fract().abs() > 1e-9 {
        return false;
    }
    matches!(rounded as i64, 1 | 10 | 100 | 1000)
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
