// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Fixed-width wire encoding for IR identifiers (#283).
//!
//! The IR keeps `usize` identifiers in memory, because they index vectors and
//! maps. On the wire that width is wrong: serde writes `usize` as `u64`, so an
//! identifier costs 8 bytes instead of the 4 the `svfg/v1` schema declares, and
//! a value that needs 64 bits (a receiver sentinel) cannot be decoded on a
//! 32-bit host at all.
//!
//! These modules narrow every serialized identifier to `u32` and refuse a
//! value that does not fit, instead of truncating it. Use them as
//! `#[serde(with = "...")]` on the identifier field; the in-memory
//! representation stays `usize`.

/// One required identifier: `usize` in memory, `u32` on the wire.
pub(crate) mod id {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Write `value` as a `u32`, or fail when it does not fit.
    ///
    /// # Errors
    ///
    /// Returns a serializer error naming the value when it exceeds [`u32::MAX`].
    pub(crate) fn serialize<S: Serializer>(
        value: &usize,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let narrow = u32::try_from(*value).map_err(|_| {
            <S::Error as serde::ser::Error>::custom(format_args!(
                "IR identifier {value} does not fit its u32 wire field"
            ))
        })?;
        serializer.serialize_u32(narrow)
    }

    /// Read a `u32` and widen it to `usize`.
    ///
    /// # Errors
    ///
    /// Returns a deserializer error on a host whose `usize` is narrower than
    /// `u32`.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<usize, D::Error> {
        let wide = u32::deserialize(deserializer)?;
        usize::try_from(wide).map_err(serde::de::Error::custom)
    }
}

/// One optional identifier: `Option<usize>` in memory, `Option<u32>` on the
/// wire, with the same refusal.
pub(crate) mod opt_id {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Write `Some(value)` as `Some(u32)`, or fail when it does not fit.
    ///
    /// # Errors
    ///
    /// Returns a serializer error naming the value when it exceeds [`u32::MAX`].
    pub(crate) fn serialize<S: Serializer>(
        value: &Option<usize>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(raw) => {
                let narrow = u32::try_from(*raw).map_err(|_| {
                    <S::Error as serde::ser::Error>::custom(format_args!(
                        "IR identifier {raw} does not fit its u32 wire field"
                    ))
                })?;
                serializer.serialize_some(&narrow)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Read `Option<u32>` and widen it to `Option<usize>`.
    ///
    /// # Errors
    ///
    /// Returns a deserializer error on a host whose `usize` is narrower than
    /// `u32`.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<usize>, D::Error> {
        match Option::<u32>::deserialize(deserializer)? {
            Some(wide) => usize::try_from(wide)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// One source span: `(usize, usize)` in memory, `(u32, u32)` on the wire.
///
/// A byte offset in a source file fits `u32` (the same width the `svfg/v1`
/// artifact uses for a node span), so the artifact family keeps one rule.
pub(crate) mod opt_span {
    use serde::{Deserialize, Deserializer, Serializer};

    /// A byte range in the source: `(start, end)` widened after the wire read.
    type Span = (usize, usize);

    /// Write `Some((start, end))` as `Some((u32, u32))`, or fail.
    ///
    /// # Errors
    ///
    /// Returns a serializer error naming the offset when it exceeds [`u32::MAX`].
    pub(crate) fn serialize<S: Serializer>(
        value: &Option<Span>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some((start, end)) => {
                let start = u32::try_from(*start).map_err(|_| offset_error::<S>(*start))?;
                let end = u32::try_from(*end).map_err(|_| offset_error::<S>(*end))?;
                serializer.serialize_some(&(start, end))
            }
            None => serializer.serialize_none(),
        }
    }

    fn offset_error<S: Serializer>(offset: usize) -> S::Error {
        <S::Error as serde::ser::Error>::custom(format_args!(
            "source offset {offset} does not fit its u32 wire field"
        ))
    }

    /// Read `Option<(u32, u32)>` and widen it to `Option<(usize, usize)>`.
    ///
    /// # Errors
    ///
    /// Returns a deserializer error on a host whose `usize` is narrower than
    /// `u32`.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Span>, D::Error> {
        match Option::<(u32, u32)>::deserialize(deserializer)? {
            Some((start, end)) => Ok(Some((
                usize::try_from(start).map_err(serde::de::Error::custom)?,
                usize::try_from(end).map_err(serde::de::Error::custom)?,
            ))),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::graph::svfg::NodeKey;
    use crate::ir::function::{BlockId, VarId};

    /// bincode is the artifact codec (fixed-int, positional), so a `u32`
    /// identifier occupies exactly four bytes.
    #[test]
    fn identifiers_encode_four_bytes_wide() {
        let var = bincode::serialize(&VarId(0x0102_0304)).expect("serialize");
        assert_eq!(var, vec![4, 3, 2, 1]);
        let block = bincode::serialize(&BlockId(7)).expect("serialize");
        assert_eq!(block, vec![7, 0, 0, 0]);
    }

    #[test]
    fn optional_identifier_encodes_a_tag_and_four_bytes() {
        let some = NodeKey {
            block: BlockId(0),
            instr_idx: Some(9),
            var: VarId(1),
        };
        assert_eq!(
            bincode::serialize(&some).expect("serialize"),
            vec![0, 0, 0, 0, 1, 9, 0, 0, 0, 1, 0, 0, 0]
        );
        let none = NodeKey {
            block: BlockId(0),
            instr_idx: None,
            var: VarId(1),
        };
        assert_eq!(
            bincode::serialize(&none).expect("serialize"),
            vec![0, 0, 0, 0, 0, 1, 0, 0, 0]
        );
    }

    /// A source span is a tag plus two four-byte offsets, not two `u64`s.
    #[test]
    fn source_span_encodes_two_four_byte_offsets() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct WithSpan {
            #[serde(with = "super::opt_span")]
            span: Option<(usize, usize)>,
        }
        let some = bincode::serialize(&WithSpan {
            span: Some((10, 20)),
        })
        .expect("serialize");
        assert_eq!(some, vec![1, 10, 0, 0, 0, 20, 0, 0, 0]);
        let none = bincode::serialize(&WithSpan { span: None }).expect("serialize");
        assert_eq!(none, vec![0]);
    }

    #[test]
    fn identifiers_round_trip() {
        let key = NodeKey {
            block: BlockId(3),
            instr_idx: Some(42),
            var: VarId(usize::from(u16::MAX) + 1),
        };
        let bytes = bincode::serialize(&key).expect("serialize");
        let back: NodeKey = bincode::deserialize(&bytes).expect("deserialize");
        assert_eq!(back, key);
    }

    /// The receiver sentinel is `usize::MAX`. It must not be written as a
    /// silently truncated identifier.
    #[test]
    fn a_value_above_the_wire_width_is_refused() {
        let too_wide = VarId(u32::MAX as usize + 1);
        let error = bincode::serialize(&too_wide).expect_err("must refuse");
        assert!(
            error.to_string().contains("u32 wire field"),
            "unexpected error: {error}"
        );
    }

    /// The whole IR goes through these helpers, so it must round-trip and stay
    /// free of an 8-byte identifier.
    #[test]
    fn lowered_ir_round_trips_through_the_wire_ids() {
        let src = r#"
import { exec } from "child_process";
export function handle(req: any) {
  const q = req.query.id;
  const out = helper(q);
  exec(out);
  return out;
}
function helper(y: any) { return "x" + y; }
"#;
        let fns = crate::harness::lower_source("t.ts", src, "ts").expect("lower");
        for (name, ir) in &fns {
            let bytes = bincode::serialize(ir).unwrap_or_else(|e| panic!("{name}: {e}"));
            let back: crate::ir::function::FunctionIR =
                bincode::deserialize(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            let again = bincode::serialize(&back).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(again, bytes, "{name} lost data on the wire");
        }
    }
}
