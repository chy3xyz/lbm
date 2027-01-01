//! Canonical tagged value encoding, fail-closed decoding, structural typing and depth checks.

use sha2::{Digest, Sha256};

use crate::contract::{OUTPUTS_HASH_DOMAIN, VALUE_HASH_DOMAIN, sha256_domain};
use crate::reader::{Reader, Writer};
use crate::types::{
    MAX_ARRAY_LEN, MAX_DEPTH, MAX_FIELDS, MAX_SECTION_BYTES, MAX_VALUE_BYTES, ScError, ScHash,
    ScType, ScValue, TypeDescriptor,
};

const TAG_UNIT: u8 = 0x00;
const TAG_BOOL: u8 = 0x01;
const TAG_U64: u8 = 0x02;
const TAG_BYTES: u8 = 0x03;
const TAG_HASH256: u8 = 0x04;
const TAG_STRUCT: u8 = 0x05;
const TAG_ENUM: u8 = 0x06;
const TAG_TUPLE: u8 = 0x07;
const TAG_ARRAY: u8 = 0x08;

const TYPE_UNIT: u8 = 0x00;
const TYPE_BOOL: u8 = 0x01;
const TYPE_U64: u8 = 0x02;
const TYPE_BYTES: u8 = 0x03;
const TYPE_HASH256: u8 = 0x04;
const TYPE_STRUCT: u8 = 0x05;
const TYPE_ENUM: u8 = 0x06;
const TYPE_TUPLE: u8 = 0x07;
const TYPE_ARRAY: u8 = 0x08;

const DESC_STRUCT: u8 = 0x01;
const DESC_ENUM: u8 = 0x02;
const DESC_ALIAS: u8 = 0x03;

/// Return the `ScType` denoted by a `type_table` entry.
pub(crate) fn type_of_descriptor(
    index: u32,
    type_table: &[TypeDescriptor],
) -> Result<ScType, ScError> {
    let idx = usize::try_from(index).map_err(|_| ScError::InvalidTypeIndex)?;
    let desc = type_table.get(idx).ok_or(ScError::InvalidTypeIndex)?;
    Ok(match desc {
        TypeDescriptor::Struct { .. } => ScType::Struct(index),
        TypeDescriptor::Enum { .. } => ScType::Enum(index),
        TypeDescriptor::Alias { ty, .. } => ty.clone(),
    })
}

/// Compute the recursive type depth of `ty`, rejecting cycles and `MAX_DEPTH` violations.
pub fn type_depth(ty: &ScType, type_table: &[TypeDescriptor]) -> Result<usize, ScError> {
    let mut stack = Vec::new();
    type_depth_inner(ty, type_table, 1, &mut stack)
}

fn type_depth_inner(
    ty: &ScType,
    type_table: &[TypeDescriptor],
    depth: usize,
    stack: &mut Vec<u32>,
) -> Result<usize, ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match ty {
        ScType::Unit | ScType::Bool | ScType::U64 | ScType::Bytes | ScType::Hash256 => Ok(depth),
        ScType::Tuple(elems) => {
            if elems.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            let mut max_child = depth;
            for elem in elems {
                let child = type_depth_inner(elem, type_table, depth + 1, stack)?;
                max_child = max_child.max(child);
            }
            Ok(max_child)
        }
        ScType::Array(elem, len) => {
            if *len > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            type_depth_inner(elem, type_table, depth + 1, stack)
        }
        ScType::Struct(index) | ScType::Enum(index) => {
            let idx = usize::try_from(*index).map_err(|_| ScError::InvalidTypeIndex)?;
            let desc = type_table.get(idx).ok_or(ScError::InvalidTypeIndex)?;
            let expected_struct = matches!(ty, ScType::Struct(_));
            match desc {
                TypeDescriptor::Struct { .. } if expected_struct => {}
                TypeDescriptor::Enum { .. } if !expected_struct => {}
                _ => return Err(ScError::InvalidTypeIndex),
            }
            if stack.contains(index) {
                return Err(ScError::InvalidContract);
            }
            stack.push(*index);
            let result = descriptor_depth_inner(desc, type_table, depth + 1, stack);
            stack.pop();
            result
        }
    }
}

/// Compute the recursive depth of a `TYPE_TABLE` descriptor, rejecting cycles.
pub fn descriptor_depth(
    desc: &TypeDescriptor,
    type_table: &[TypeDescriptor],
) -> Result<usize, ScError> {
    let mut stack = Vec::new();
    descriptor_depth_inner(desc, type_table, 1, &mut stack)
}

fn descriptor_depth_inner(
    desc: &TypeDescriptor,
    type_table: &[TypeDescriptor],
    depth: usize,
    stack: &mut Vec<u32>,
) -> Result<usize, ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match desc {
        TypeDescriptor::Struct { fields, .. } => {
            if fields.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            let mut max_child = depth;
            for (_, ty) in fields {
                let child = type_depth_inner(ty, type_table, depth + 1, stack)?;
                max_child = max_child.max(child);
            }
            Ok(max_child)
        }
        TypeDescriptor::Enum { variants, .. } => {
            if variants.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            let mut max_child = depth;
            for (_, payload) in variants {
                if let Some(ty) = payload {
                    let child = type_depth_inner(ty, type_table, depth + 1, stack)?;
                    max_child = max_child.max(child);
                }
            }
            Ok(max_child)
        }
        TypeDescriptor::Alias { ty, .. } => {
            let child = type_depth_inner(ty, type_table, depth + 1, stack)?;
            Ok(child.max(depth))
        }
    }
}

/// Check whether `value` is structurally well typed for `ty` under `type_table`.
pub fn value_matches_type(
    value: &ScValue,
    ty: &ScType,
    type_table: &[TypeDescriptor],
) -> Result<bool, ScError> {
    value_matches_type_inner(value, ty, type_table, 1)
}

fn value_matches_type_inner(
    value: &ScValue,
    ty: &ScType,
    type_table: &[TypeDescriptor],
    depth: usize,
) -> Result<bool, ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    let ok = match (value, ty) {
        (ScValue::Unit, ScType::Unit)
        | (ScValue::Bool(_), ScType::Bool)
        | (ScValue::U64(_), ScType::U64)
        | (ScValue::Bytes(_), ScType::Bytes)
        | (ScValue::Hash256(_), ScType::Hash256) => true,
        (ScValue::Struct(vidx, vals), ScType::Struct(tidx)) => {
            if vidx != tidx {
                return Ok(false);
            }
            let idx = usize::try_from(*tidx).map_err(|_| ScError::InvalidTypeIndex)?;
            let Some(TypeDescriptor::Struct { fields, .. }) = type_table.get(idx) else {
                return Err(ScError::InvalidTypeIndex);
            };
            if vals.len() != fields.len() {
                return Ok(false);
            }
            let mut all = true;
            for (val, (_, decl)) in vals.iter().zip(fields.iter()) {
                if !value_matches_type_inner(val, decl, type_table, depth + 1)? {
                    all = false;
                }
            }
            all
        }
        (ScValue::Enum(vidx, variant, payload), ScType::Enum(tidx)) => {
            if vidx != tidx {
                return Ok(false);
            }
            let idx = usize::try_from(*tidx).map_err(|_| ScError::InvalidTypeIndex)?;
            let Some(TypeDescriptor::Enum { variants, .. }) = type_table.get(idx) else {
                return Err(ScError::InvalidTypeIndex);
            };
            let v = usize::try_from(*variant).map_err(|_| ScError::TypeMismatch)?;
            let Some((_, declared_payload)) = variants.get(v) else {
                return Ok(false);
            };
            match (declared_payload, payload) {
                (None, None) => true,
                (Some(decl), Some(actual)) => {
                    value_matches_type_inner(actual, decl, type_table, depth + 1)?
                }
                _ => false,
            }
        }
        (ScValue::Tuple(vals), ScType::Tuple(tys)) => {
            if vals.len() != tys.len() {
                return Ok(false);
            }
            let mut all = true;
            for (val, decl) in vals.iter().zip(tys.iter()) {
                if !value_matches_type_inner(val, decl, type_table, depth + 1)? {
                    all = false;
                }
            }
            all
        }
        (ScValue::Array(elem_idx, vals), ScType::Array(elem_ty, declared_len)) => {
            if *declared_len > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            let idx = usize::try_from(*elem_idx).map_err(|_| ScError::InvalidTypeIndex)?;
            if type_table.get(idx).is_none() {
                return Err(ScError::InvalidTypeIndex);
            }
            if vals.len() as u64 != *declared_len {
                return Ok(false);
            }
            let mut all = true;
            for val in vals {
                if !value_matches_type_inner(val, elem_ty, type_table, depth + 1)? {
                    all = false;
                }
            }
            all
        }
        _ => false,
    };
    Ok(ok)
}

/// Sink shared by canonical value encoding and zero-allocation length metering.
/// Both paths execute the exact same validation and length-limit checks.
trait ValueSink {
    fn write(&mut self, raw: &[u8], max_total: usize) -> Result<(), ScError>;
    fn byte(&mut self, byte: u8, max_total: usize) -> Result<(), ScError> {
        self.write(&[byte], max_total)
    }
    fn u32_le(&mut self, val: u32, max_total: usize) -> Result<(), ScError> {
        self.write(&val.to_le_bytes(), max_total)
    }
    fn u64_le(&mut self, val: u64, max_total: usize) -> Result<(), ScError> {
        self.write(&val.to_le_bytes(), max_total)
    }
    fn hash(&mut self, hash: &ScHash, max_total: usize) -> Result<(), ScError> {
        self.write(hash, max_total)
    }
}

impl ValueSink for Writer {
    fn write(&mut self, raw: &[u8], max_total: usize) -> Result<(), ScError> {
        Writer::bytes(self, raw, max_total)
    }
}

impl ValueSink for Sha256 {
    fn write(&mut self, raw: &[u8], _max_total: usize) -> Result<(), ScError> {
        Sha256::update(self, raw);
        Ok(())
    }
}

#[derive(Default)]
struct LenSink {
    total: usize,
}

impl ValueSink for LenSink {
    fn write(&mut self, raw: &[u8], max_total: usize) -> Result<(), ScError> {
        let next = self
            .total
            .checked_add(raw.len())
            .ok_or(ScError::LengthOverflow)?;
        if next > max_total {
            return Err(ScError::LimitExceeded);
        }
        self.total = next;
        Ok(())
    }
}

/// Canonical alignment-free tagged-tree encoding of a [`ScValue`].
pub fn encode_value(value: &ScValue, type_table: &[TypeDescriptor]) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::new();
    encode_value_inner(value, type_table, 1, &mut w)?;
    Ok(w.into_bytes())
}

/// Exact canonical encoded byte length of `value` without allocating a buffer.
/// Performs the same fail-closed validation and `MAX_VALUE_BYTES` checks as
/// [`encode_value`], so it is safe for runtime memory metering.
pub fn value_encoded_len(value: &ScValue, type_table: &[TypeDescriptor]) -> Result<usize, ScError> {
    let mut sink = LenSink::default();
    encode_value_inner(value, type_table, 1, &mut sink)?;
    Ok(sink.total)
}

/// Compare two valid [`ScValue`]s for canonical encoding equality without
/// allocating intermediate byte buffers. Each operand must first pass
/// [`value_encoded_len`] (or [`encode_value`]) validation.
pub fn canonical_eq_values(a: &ScValue, b: &ScValue) -> bool {
    match (a, b) {
        (ScValue::Unit, ScValue::Unit) => true,
        (ScValue::Bool(x), ScValue::Bool(y)) => x == y,
        (ScValue::U64(x), ScValue::U64(y)) => x == y,
        (ScValue::Bytes(x), ScValue::Bytes(y)) => x == y,
        (ScValue::Hash256(x), ScValue::Hash256(y)) => x == y,
        (ScValue::Struct(xi, xf), ScValue::Struct(yi, yf)) => {
            xi == yi
                && xf.len() == yf.len()
                && xf
                    .iter()
                    .zip(yf.iter())
                    .all(|(x, y)| canonical_eq_values(x, y))
        }
        (ScValue::Enum(xi, xv, xp), ScValue::Enum(yi, yv, yp)) => {
            xi == yi
                && xv == yv
                && match (xp, yp) {
                    (None, None) => true,
                    (Some(x), Some(y)) => canonical_eq_values(x, y),
                    _ => false,
                }
        }
        (ScValue::Tuple(x), ScValue::Tuple(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(a, b)| canonical_eq_values(a, b))
        }
        (ScValue::Array(xi, x), ScValue::Array(yi, y)) => {
            xi == yi
                && x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(a, b)| canonical_eq_values(a, b))
        }
        _ => false,
    }
}

fn encode_value_inner<S: ValueSink>(
    value: &ScValue,
    type_table: &[TypeDescriptor],
    depth: usize,
    w: &mut S,
) -> Result<(), ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match value {
        ScValue::Unit => w.byte(TAG_UNIT, MAX_VALUE_BYTES),
        ScValue::Bool(b) => {
            w.byte(TAG_BOOL, MAX_VALUE_BYTES)?;
            w.byte(u8::from(*b), MAX_VALUE_BYTES)
        }
        ScValue::U64(v) => {
            w.byte(TAG_U64, MAX_VALUE_BYTES)?;
            w.u64_le(*v, MAX_VALUE_BYTES)
        }
        ScValue::Bytes(raw) => {
            let len = u64::try_from(raw.len()).map_err(|_| ScError::LengthOverflow)?;
            w.byte(TAG_BYTES, MAX_VALUE_BYTES)?;
            w.u64_le(len, MAX_VALUE_BYTES)?;
            w.write(raw, MAX_VALUE_BYTES)
        }
        ScValue::Hash256(hash) => {
            w.byte(TAG_HASH256, MAX_VALUE_BYTES)?;
            w.hash(hash, MAX_VALUE_BYTES)
        }
        ScValue::Struct(type_index, fields) => {
            let Some(TypeDescriptor::Struct {
                fields: declarations,
                ..
            }) = type_table
                .get(usize::try_from(*type_index).map_err(|_| ScError::InvalidTypeIndex)?)
            else {
                return Err(ScError::InvalidTypeIndex);
            };
            if fields.len() != declarations.len() {
                return Err(ScError::TypeMismatch);
            }
            for (val, (_, decl)) in fields.iter().zip(declarations.iter()) {
                if !value_matches_type(val, decl, type_table)? {
                    return Err(ScError::TypeMismatch);
                }
            }
            w.byte(TAG_STRUCT, MAX_VALUE_BYTES)?;
            w.u32_le(*type_index, MAX_VALUE_BYTES)?;
            for val in fields {
                encode_value_inner(val, type_table, depth + 1, w)?;
            }
            Ok(())
        }
        ScValue::Enum(type_index, variant_index, payload) => {
            let Some(TypeDescriptor::Enum { variants, .. }) = type_table
                .get(usize::try_from(*type_index).map_err(|_| ScError::InvalidTypeIndex)?)
            else {
                return Err(ScError::InvalidTypeIndex);
            };
            let variant = usize::try_from(*variant_index).map_err(|_| ScError::TypeMismatch)?;
            let Some((_, declared_payload)) = variants.get(variant) else {
                return Err(ScError::TypeMismatch);
            };
            match (declared_payload, payload) {
                (None, None) => {}
                (Some(decl), Some(actual)) if value_matches_type(actual, decl, type_table)? => {}
                _ => return Err(ScError::TypeMismatch),
            }
            w.byte(TAG_ENUM, MAX_VALUE_BYTES)?;
            w.u32_le(*type_index, MAX_VALUE_BYTES)?;
            w.u32_le(*variant_index, MAX_VALUE_BYTES)?;
            if let Some(actual) = payload {
                encode_value_inner(actual, type_table, depth + 1, w)?;
            }
            Ok(())
        }
        ScValue::Tuple(elems) => {
            if elems.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            w.byte(TAG_TUPLE, MAX_VALUE_BYTES)?;
            w.u32_le(
                u32::try_from(elems.len()).map_err(|_| ScError::LimitExceeded)?,
                MAX_VALUE_BYTES,
            )?;
            for elem in elems {
                encode_value_inner(elem, type_table, depth + 1, w)?;
            }
            Ok(())
        }
        ScValue::Array(elem_type_index, elems) => {
            if elems.len() as u64 > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            let elem_ty = type_of_descriptor(*elem_type_index, type_table)?;
            for elem in elems {
                if !value_matches_type(elem, &elem_ty, type_table)? {
                    return Err(ScError::TypeMismatch);
                }
            }
            w.byte(TAG_ARRAY, MAX_VALUE_BYTES)?;
            w.u32_le(*elem_type_index, MAX_VALUE_BYTES)?;
            w.u64_le(elems.len() as u64, MAX_VALUE_BYTES)?;
            for elem in elems {
                encode_value_inner(elem, type_table, depth + 1, w)?;
            }
            Ok(())
        }
    }
}

/// Fail-closed exact decoder for canonical [`ScValue`] bytes.
pub fn decode_value_exact(bytes: &[u8], type_table: &[TypeDescriptor]) -> Result<ScValue, ScError> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(ScError::LimitExceeded);
    }
    let mut r = Reader::new(bytes);
    let value = decode_value_inner(&mut r, type_table, 1)?;
    r.finish()?;
    Ok(value)
}

fn decode_value_inner(
    r: &mut Reader<'_>,
    type_table: &[TypeDescriptor],
    depth: usize,
) -> Result<ScValue, ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match r.byte()? {
        TAG_UNIT => Ok(ScValue::Unit),
        TAG_BOOL => match r.byte()? {
            0 => Ok(ScValue::Bool(false)),
            1 => Ok(ScValue::Bool(true)),
            _ => Err(ScError::InvalidBool),
        },
        TAG_U64 => Ok(ScValue::U64(r.u64_le()?)),
        TAG_BYTES => {
            let len = r.u64_le()?;
            if len > MAX_VALUE_BYTES as u64 {
                return Err(ScError::LimitExceeded);
            }
            let len = usize::try_from(len).map_err(|_| ScError::LengthOverflow)?;
            Ok(ScValue::Bytes(r.take(len)?.to_vec()))
        }
        TAG_HASH256 => Ok(ScValue::Hash256(r.hash()?)),
        TAG_STRUCT => {
            let type_index = r.u32_le()?;
            let Some(TypeDescriptor::Struct { fields, .. }) =
                type_table.get(usize::try_from(type_index).map_err(|_| ScError::InvalidTypeIndex)?)
            else {
                return Err(ScError::InvalidTypeIndex);
            };
            let mut vals = Vec::with_capacity(fields.len());
            for (_, decl) in fields.iter() {
                let val = decode_value_inner(r, type_table, depth + 1)?;
                if !value_matches_type(&val, decl, type_table)? {
                    return Err(ScError::TypeMismatch);
                }
                vals.push(val);
            }
            Ok(ScValue::Struct(type_index, vals))
        }
        TAG_ENUM => {
            let type_index = r.u32_le()?;
            let variant_index = r.u32_le()?;
            let Some(TypeDescriptor::Enum { variants, .. }) =
                type_table.get(usize::try_from(type_index).map_err(|_| ScError::InvalidTypeIndex)?)
            else {
                return Err(ScError::InvalidTypeIndex);
            };
            let variant = usize::try_from(variant_index).map_err(|_| ScError::InvalidContract)?;
            let Some((_, declared_payload)) = variants.get(variant) else {
                return Err(ScError::TypeMismatch);
            };
            let payload = match declared_payload {
                None => None,
                Some(decl) => {
                    let val = decode_value_inner(r, type_table, depth + 1)?;
                    if !value_matches_type(&val, decl, type_table)? {
                        return Err(ScError::TypeMismatch);
                    }
                    Some(Box::new(val))
                }
            };
            Ok(ScValue::Enum(type_index, variant_index, payload))
        }
        TAG_TUPLE => {
            let count = r.bounded_count(MAX_FIELDS)?;
            let mut elems = Vec::with_capacity(count);
            for _ in 0..count {
                elems.push(decode_value_inner(r, type_table, depth + 1)?);
            }
            Ok(ScValue::Tuple(elems))
        }
        TAG_ARRAY => {
            let elem_type_index = r.u32_le()?;
            let elem_ty = type_of_descriptor(elem_type_index, type_table)?;
            let len = r.u64_le()?;
            if len > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            let count = usize::try_from(len).map_err(|_| ScError::LengthOverflow)?;
            let mut elems = Vec::with_capacity(count.min(r.remaining() / 2 + 1));
            for _ in 0..count {
                let val = decode_value_inner(r, type_table, depth + 1)?;
                if !value_matches_type(&val, &elem_ty, type_table)? {
                    return Err(ScError::TypeMismatch);
                }
                elems.push(val);
            }
            Ok(ScValue::Array(elem_type_index, elems))
        }
        _ => Err(ScError::InvalidTag),
    }
}

/// Domain-separated canonical hash of a single [`ScValue`].
pub fn value_hash(value: &ScValue, type_table: &[TypeDescriptor]) -> Result<ScHash, ScError> {
    Ok(sha256_domain(
        VALUE_HASH_DOMAIN,
        &encode_value(value, type_table)?,
    ))
}

/// Domain-separated digest over an ordered list of execution output values.
pub fn digest_outputs(
    outputs: &[ScValue],
    type_table: &[TypeDescriptor],
) -> Result<ScHash, ScError> {
    // Stream the canonical payload into SHA-256: domain || count || (len || encoded)*.
    // Both length metering and encoding stream into the same hasher, so no
    // intermediate payload or per-output value buffer is allocated.
    let mut hasher = Sha256::new();
    hasher.update(OUTPUTS_HASH_DOMAIN.as_bytes());
    let count = u32::try_from(outputs.len()).map_err(|_| ScError::LimitExceeded)?;
    hasher.update(count.to_le_bytes());
    for output in outputs {
        let len = value_encoded_len(output, type_table)?;
        let len = u32::try_from(len).map_err(|_| ScError::LimitExceeded)?;
        hasher.update(len.to_le_bytes());
        encode_value_inner(output, type_table, 1, &mut hasher)?;
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Canonical encoding of a structural [`ScType`] (used by section codecs).
pub(crate) fn encode_sc_type(
    ty: &ScType,
    w: &mut Writer,
    max_total: usize,
    depth: usize,
) -> Result<(), ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match ty {
        ScType::Unit => w.byte(TYPE_UNIT, max_total),
        ScType::Bool => w.byte(TYPE_BOOL, max_total),
        ScType::U64 => w.byte(TYPE_U64, max_total),
        ScType::Bytes => w.byte(TYPE_BYTES, max_total),
        ScType::Hash256 => w.byte(TYPE_HASH256, max_total),
        ScType::Struct(index) => {
            w.byte(TYPE_STRUCT, max_total)?;
            w.u32_le(*index, max_total)
        }
        ScType::Enum(index) => {
            w.byte(TYPE_ENUM, max_total)?;
            w.u32_le(*index, max_total)
        }
        ScType::Tuple(elems) => {
            if elems.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            w.byte(TYPE_TUPLE, max_total)?;
            w.u32_le(
                u32::try_from(elems.len()).map_err(|_| ScError::LimitExceeded)?,
                max_total,
            )?;
            for elem in elems {
                encode_sc_type(elem, w, max_total, depth + 1)?;
            }
            Ok(())
        }
        ScType::Array(elem, len) => {
            if *len > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            w.byte(TYPE_ARRAY, max_total)?;
            encode_sc_type(elem, w, max_total, depth + 1)?;
            w.u64_le(*len, max_total)
        }
    }
}

/// Fail-closed decoder for a structural [`ScType`].
pub(crate) fn decode_sc_type(r: &mut Reader<'_>, depth: usize) -> Result<ScType, ScError> {
    if depth > MAX_DEPTH {
        return Err(ScError::DepthExceeded);
    }
    match r.byte()? {
        TYPE_UNIT => Ok(ScType::Unit),
        TYPE_BOOL => Ok(ScType::Bool),
        TYPE_U64 => Ok(ScType::U64),
        TYPE_BYTES => Ok(ScType::Bytes),
        TYPE_HASH256 => Ok(ScType::Hash256),
        TYPE_STRUCT => Ok(ScType::Struct(r.u32_le()?)),
        TYPE_ENUM => Ok(ScType::Enum(r.u32_le()?)),
        TYPE_TUPLE => {
            let count = r.bounded_count(MAX_FIELDS)?;
            let mut elems = Vec::with_capacity(count);
            for _ in 0..count {
                elems.push(decode_sc_type(r, depth + 1)?);
            }
            Ok(ScType::Tuple(elems))
        }
        TYPE_ARRAY => {
            let elem = Box::new(decode_sc_type(r, depth + 1)?);
            let len = r.u64_le()?;
            if len > MAX_ARRAY_LEN {
                return Err(ScError::LimitExceeded);
            }
            Ok(ScType::Array(elem, len))
        }
        _ => Err(ScError::InvalidTag),
    }
}

/// Canonical encoding of a [`TypeDescriptor`].
pub(crate) fn encode_descriptor(desc: &TypeDescriptor) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::new();
    match desc {
        TypeDescriptor::Struct { name, fields } => {
            if fields.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            w.byte(DESC_STRUCT, MAX_SECTION_BYTES)?;
            w.string(name, MAX_SECTION_BYTES)?;
            w.u32_le(
                u32::try_from(fields.len()).map_err(|_| ScError::LimitExceeded)?,
                MAX_SECTION_BYTES,
            )?;
            for (field_name, ty) in fields {
                w.string(field_name, MAX_SECTION_BYTES)?;
                encode_sc_type(ty, &mut w, MAX_SECTION_BYTES, 1)?;
            }
        }
        TypeDescriptor::Enum { name, variants } => {
            if variants.len() > MAX_FIELDS {
                return Err(ScError::LimitExceeded);
            }
            w.byte(DESC_ENUM, MAX_SECTION_BYTES)?;
            w.string(name, MAX_SECTION_BYTES)?;
            w.u32_le(
                u32::try_from(variants.len()).map_err(|_| ScError::LimitExceeded)?,
                MAX_SECTION_BYTES,
            )?;
            for (variant_name, payload) in variants {
                w.string(variant_name, MAX_SECTION_BYTES)?;
                match payload {
                    None => w.byte(0, MAX_SECTION_BYTES)?,
                    Some(ty) => {
                        w.byte(1, MAX_SECTION_BYTES)?;
                        encode_sc_type(ty, &mut w, MAX_SECTION_BYTES, 1)?;
                    }
                }
            }
        }
        TypeDescriptor::Alias { name, ty } => {
            w.byte(DESC_ALIAS, MAX_SECTION_BYTES)?;
            w.string(name, MAX_SECTION_BYTES)?;
            encode_sc_type(ty, &mut w, MAX_SECTION_BYTES, 1)?;
        }
    }
    Ok(w.into_bytes())
}

/// Fail-closed decoder for a [`TypeDescriptor`].
pub(crate) fn decode_descriptor(r: &mut Reader<'_>) -> Result<TypeDescriptor, ScError> {
    match r.byte()? {
        DESC_STRUCT => {
            let name = r.string()?;
            let count = r.bounded_count(MAX_FIELDS)?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let field_name = r.string()?;
                let ty = decode_sc_type(r, 1)?;
                fields.push((field_name, ty));
            }
            Ok(TypeDescriptor::Struct { name, fields })
        }
        DESC_ENUM => {
            let name = r.string()?;
            let count = r.bounded_count(MAX_FIELDS)?;
            let mut variants = Vec::with_capacity(count);
            for _ in 0..count {
                let variant_name = r.string()?;
                let payload = match r.byte()? {
                    0 => None,
                    1 => Some(decode_sc_type(r, 1)?),
                    _ => return Err(ScError::InvalidTag),
                };
                variants.push((variant_name, payload));
            }
            Ok(TypeDescriptor::Enum { name, variants })
        }
        DESC_ALIAS => {
            let name = r.string()?;
            let ty = decode_sc_type(r, 1)?;
            Ok(TypeDescriptor::Alias { name, ty })
        }
        _ => Err(ScError::InvalidTag),
    }
}
