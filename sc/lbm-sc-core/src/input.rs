//! Fail-closed typed decoding of external JSON entry inputs for Stage A.
//!
//! Stage A executable values include `struct`, `enum`, tuple, fixed array,
//! `bytes` and `hash256` in addition to scalars, so a CLI that accepts only
//! comma-separated `u64` values cannot invoke such entry functions. This
//! module decodes a JSON array against the entry signature of a canonical
//! [`ScModule`], enforcing the same bounds and canonical value rules as the
//! binary decoder. No implicit conversion, extra field, missing field,
//! unknown enum variant or wrong array length is ever accepted.

use serde_json::{Value, json};

use crate::types::{
    MAX_ARRAY_LEN, MAX_DEPTH, MAX_VALUE_BYTES, ScFunction, ScModule, ScType, ScValue,
    TypeDescriptor,
};
use crate::value::{type_of_descriptor, value_encoded_len, value_matches_type};

/// Maximum number of JSON value nodes accepted across all entry inputs.
const MAX_INPUT_NODES: usize = 65_536;

/// Decode a JSON array of external inputs against the entry function of `module`.
///
/// The entry is `module.functions[0]`; its declared `params` determine the
/// required arity and the type of every input. Canonical JSON shapes:
///
/// * `unit` → `null`; `bool` → `true`/`false`; `u64` → JSON integer `0..=u64::MAX`.
/// * `bytes` → `"0x"` followed by an even number of hex digits.
/// * `hash256` → `"0x"` followed by exactly 64 hex digits.
///
/// The `"0x"` prefix is mandatory for both forms: bare hex strings and `"0X"`
/// are rejected so canonical JSON shapes stay unambiguous.
/// * `struct` → JSON object with exactly the declared field names.
/// * `enum` → `{"case":"Variant"}` or `{"case":"Variant","payload":<value>}`.
/// * `tuple` / `array` → JSON array with exactly the declared arity / length.
///
/// Array element type indices are resolved from the module's `TYPE_TABLE`
/// aliases (preferring the smallest index actually used by array opcodes),
/// so decoded values satisfy the interpreter's exact element-index checks.
/// Canonical encoding is checked with allocation-free `value_encoded_len`.
pub fn parse_typed_inputs(json: &str, module: &ScModule) -> Result<Vec<ScValue>, String> {
    if json.len() > MAX_VALUE_BYTES {
        return Err(format!(
            "input JSON exceeds MAX_VALUE_BYTES ({MAX_VALUE_BYTES})"
        ));
    }
    let root: Value = serde_json::from_str(json.trim())
        .map_err(|error| format!("invalid input JSON: {error}"))?;
    let entry = entry_function(module)?;
    let Some(items) = root.as_array() else {
        return Err("input JSON must be an array of values".to_string());
    };
    if items.len() != entry.params.len() {
        return Err(format!(
            "expected {} input(s), got {}",
            entry.params.len(),
            items.len()
        ));
    }
    let mut budget = NodeBudget(0);
    let mut values = Vec::with_capacity(items.len());
    for (index, (item, param_ty)) in items.iter().zip(entry.params.iter()).enumerate() {
        let value = parse_value(item, param_ty, module, 0, &mut budget)
            .map_err(|error| format!("input[{index}]: {error}"))?;
        value_encoded_len(&value, &module.type_table)
            .map_err(|error| format!("input[{index}]: canonical encoding failed: {error}"))?;
        let matches = value_matches_type(&value, param_ty, &module.type_table)
            .map_err(|error| format!("input[{index}]: type check failed: {error}"))?;
        if !matches {
            return Err(format!(
                "input[{index}]: decoded value does not match declared type"
            ));
        }
        values.push(value);
    }
    Ok(values)
}

struct NodeBudget(usize);

impl NodeBudget {
    fn consume(&mut self) -> Result<(), String> {
        self.0 = self
            .0
            .checked_add(1)
            .ok_or_else(|| "input node count overflow".to_string())?;
        if self.0 > MAX_INPUT_NODES {
            return Err(format!("input exceeds MAX_INPUT_NODES ({MAX_INPUT_NODES})"));
        }
        Ok(())
    }
}

fn parse_value(
    json: &Value,
    ty: &ScType,
    module: &ScModule,
    depth: usize,
    budget: &mut NodeBudget,
) -> Result<ScValue, String> {
    budget.consume()?;
    if depth > MAX_DEPTH {
        return Err(format!("input depth exceeds MAX_DEPTH ({MAX_DEPTH})"));
    }
    match ty {
        ScType::Unit => match json {
            Value::Null => Ok(ScValue::Unit),
            _ => Err("expected `null` for unit".to_string()),
        },
        ScType::Bool => match json {
            Value::Bool(value) => Ok(ScValue::Bool(*value)),
            _ => Err("expected a JSON boolean".to_string()),
        },
        ScType::U64 => match json {
            Value::Number(number) => number
                .as_u64()
                .map(ScValue::U64)
                .ok_or_else(|| "expected a u64 JSON integer".to_string()),
            _ => Err("expected a u64 JSON integer".to_string()),
        },
        ScType::Bytes => {
            let bytes = parse_hex(json, "bytes")?;
            if bytes.len() > MAX_VALUE_BYTES {
                return Err("bytes value exceeds MAX_VALUE_BYTES".to_string());
            }
            Ok(ScValue::Bytes(bytes))
        }
        ScType::Hash256 => {
            let bytes = parse_hex(json, "hash256")?;
            if bytes.len() != 32 {
                return Err("hash256 requires exactly 32 bytes (64 hex digits)".to_string());
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes);
            Ok(ScValue::Hash256(hash))
        }
        ScType::Struct(type_index) => {
            let idx = *type_index as usize;
            let Some(TypeDescriptor::Struct { fields, .. }) = module.type_table.get(idx) else {
                return Err(format!("invalid struct type index {type_index}"));
            };
            let Value::Object(object) = json else {
                return Err("expected a JSON object for struct".to_string());
            };
            if object.len() != fields.len() {
                return Err(format!(
                    "struct expects {} field(s), got {}",
                    fields.len(),
                    object.len()
                ));
            }
            let mut values = Vec::with_capacity(fields.len());
            for (name, field_ty) in fields {
                let Some(field_value) = object.get(name) else {
                    return Err(format!("missing struct field `{name}`"));
                };
                values.push(parse_value(
                    field_value,
                    field_ty,
                    module,
                    depth + 1,
                    budget,
                )?);
            }
            Ok(ScValue::Struct(*type_index, values))
        }
        ScType::Enum(type_index) => {
            let idx = *type_index as usize;
            let Some(TypeDescriptor::Enum { variants, .. }) = module.type_table.get(idx) else {
                return Err(format!("invalid enum type index {type_index}"));
            };
            let Value::Object(object) = json else {
                return Err("expected a JSON object for enum".to_string());
            };
            if object.len() > 2 || !object.contains_key("case") {
                return Err("enum requires a `case` field and at most one `payload` field".into());
            }
            let Some(Value::String(case)) = object.get("case") else {
                return Err("enum `case` must be a string".to_string());
            };
            let Some((variant_index, (_, payload_ty))) = variants
                .iter()
                .enumerate()
                .find(|(_, (name, _))| name == case)
            else {
                return Err(format!("unknown enum variant `{case}`"));
            };
            let payload = match (object.get("payload"), payload_ty) {
                (None, None) => None,
                (Some(value), Some(ty)) => {
                    Some(Box::new(parse_value(value, ty, module, depth + 1, budget)?))
                }
                (None, Some(_)) => {
                    return Err(format!("enum variant `{case}` requires a `payload`"));
                }
                (Some(_), None) => {
                    return Err(format!("enum variant `{case}` must not carry a `payload`"));
                }
            };
            if object.len() == 2 && !object.contains_key("payload") {
                return Err("enum object has an unknown key".to_string());
            }
            Ok(ScValue::Enum(
                *type_index,
                u32::try_from(variant_index)
                    .map_err(|_| "enum variant index overflow".to_string())?,
                payload,
            ))
        }
        ScType::Tuple(element_types) => {
            let Some(items) = json.as_array() else {
                return Err("expected a JSON array for tuple".to_string());
            };
            if items.len() != element_types.len() {
                return Err(format!(
                    "tuple expects {} element(s), got {}",
                    element_types.len(),
                    items.len()
                ));
            }
            let mut values = Vec::with_capacity(items.len());
            for (item, item_ty) in items.iter().zip(element_types.iter()) {
                values.push(parse_value(item, item_ty, module, depth + 1, budget)?);
            }
            Ok(ScValue::Tuple(values))
        }
        ScType::Array(element_ty, declared_len) => {
            if *declared_len > MAX_ARRAY_LEN {
                return Err("array length exceeds MAX_ARRAY_LEN".to_string());
            }
            let Some(items) = json.as_array() else {
                return Err("expected a JSON array for fixed array".to_string());
            };
            if items.len() as u64 != *declared_len {
                return Err(format!(
                    "array expects {} element(s), got {}",
                    declared_len,
                    items.len()
                ));
            }
            let elem_type_index = array_elem_index(module, element_ty)?;
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(parse_value(item, element_ty, module, depth + 1, budget)?);
            }
            Ok(ScValue::Array(elem_type_index, values))
        }
    }
}

fn parse_hex(json: &Value, label: &str) -> Result<Vec<u8>, String> {
    let Value::String(text) = json else {
        return Err(format!("expected a hex string for {label}"));
    };
    let Some(digits) = text.strip_prefix("0x") else {
        return Err(format!("{label} hex string must start with `0x`"));
    };
    if digits.len() % 2 != 0 {
        return Err(format!("{label} hex digits must be even"));
    }
    hex::decode(digits).map_err(|_| format!("invalid hex digits for {label}"))
}

/// Resolve the canonical entry function (`functions[0]`), shared by typed
/// input decoding, entry signatures and input templates.
fn entry_function(module: &ScModule) -> Result<&ScFunction, String> {
    if module.header.entry_function != 0 {
        return Err("Stage A entry function must be functions[0]".to_string());
    }
    module
        .functions
        .first()
        .ok_or_else(|| "module has no entry function".to_string())
}

/// Resolve the canonical `TYPE_TABLE` alias index of an array element type.
fn array_elem_index(module: &ScModule, elem_ty: &ScType) -> Result<u32, String> {
    let mut opcode_index: Option<u32> = None;
    for function in &module.functions {
        for block in &function.blocks {
            for instr in &block.instructions {
                let candidate = match instr.op {
                    crate::ScOp::ArrayNew {
                        elem_type_index, ..
                    }
                    | crate::ScOp::ArrayGet { elem_type_index }
                    | crate::ScOp::ArraySet { elem_type_index } => Some(elem_type_index),
                    _ => None,
                };
                if let Some(index) = candidate {
                    if is_alias_of(index, elem_ty, &module.type_table) {
                        opcode_index =
                            Some(opcode_index.map_or(index, |current: u32| current.min(index)));
                    }
                }
            }
        }
    }
    if let Some(index) = opcode_index {
        return Ok(index);
    }
    let alias_index = module
        .type_table
        .iter()
        .enumerate()
        .find_map(|(index, desc)| match desc {
            TypeDescriptor::Alias { ty, .. } if ty == elem_ty => u32::try_from(index).ok(),
            _ => None,
        });
    alias_index.ok_or_else(|| {
        format!(
            "no TYPE_TABLE alias for array element type `{elem_ty:?}`; cannot construct a canonical array input"
        )
    })
}

fn is_alias_of(index: u32, expected: &ScType, type_table: &[TypeDescriptor]) -> bool {
    matches!(type_table.get(index as usize), Some(TypeDescriptor::Alias { ty, .. }) if ty == expected)
        && type_of_descriptor(index, type_table).as_ref() == Ok(expected)
}

/// Human- and machine-readable signature of a module's entry function.
///
/// Types are rendered in the canonical Stage A surface syntax accepted by
/// [`parse_typed_inputs`] (`unit`, `bool`, `u64`, `bytes`, `hash256`, named
/// struct/enum descriptors, `(T1, T2)` tuples and `[T; N]` fixed arrays), so a
/// host can discover the exact input arity and shapes without reading source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntrySignature {
    /// Index of the entry function in `module.functions`.
    pub entry_function: u32,
    /// Declared entry function name.
    pub name: String,
    /// Canonical type expression of each parameter in declaration order.
    pub params: Vec<String>,
    /// Canonical type expression of the return value (`unit` when none).
    pub returns: String,
}

/// Derive the canonical entry signature of `module`, failing closed on
/// malformed type descriptors or an out-of-range entry index.
pub fn entry_signature(module: &ScModule) -> Result<EntrySignature, String> {
    let entry = entry_function(module)?;
    let mut params = Vec::with_capacity(entry.params.len());
    for (position, ty) in entry.params.iter().enumerate() {
        params.push(
            type_expression(ty, &module.type_table)
                .map_err(|error| format!("entry param[{position}]: {error}"))?,
        );
    }
    let returns = match entry.returns.as_slice() {
        [] => "unit".to_string(),
        [ty] => type_expression(ty, &module.type_table)
            .map_err(|error| format!("entry return: {error}"))?,
        many => {
            let mut items = Vec::with_capacity(many.len());
            for (position, ty) in many.iter().enumerate() {
                items.push(
                    type_expression(ty, &module.type_table)
                        .map_err(|error| format!("entry return[{position}]: {error}"))?,
                );
            }
            format!("({})", items.join(", "))
        }
    };
    Ok(EntrySignature {
        entry_function: module.header.entry_function,
        name: entry.name.clone(),
        params,
        returns,
    })
}

/// Render a canonical Stage A type expression from `TYPE_TABLE`.
pub fn type_expression(ty: &ScType, type_table: &[TypeDescriptor]) -> Result<String, String> {
    match ty {
        ScType::Unit => Ok("unit".to_string()),
        ScType::Bool => Ok("bool".to_string()),
        ScType::U64 => Ok("u64".to_string()),
        ScType::Bytes => Ok("bytes".to_string()),
        ScType::Hash256 => Ok("hash256".to_string()),
        ScType::Struct(index) | ScType::Enum(index) => {
            let expected = matches!(ty, ScType::Struct(_));
            match type_table.get(*index as usize) {
                Some(TypeDescriptor::Struct { name, .. }) if expected => Ok(name.clone()),
                Some(TypeDescriptor::Enum { name, .. }) if !expected => Ok(name.clone()),
                _ => Err(format!(
                    "type table index {index} is not a valid {} descriptor",
                    if expected { "struct" } else { "enum" }
                )),
            }
        }
        ScType::Tuple(elements) => {
            let mut items = Vec::with_capacity(elements.len());
            for element in elements {
                items.push(type_expression(element, type_table)?);
            }
            Ok(format!("({})", items.join(", ")))
        }
        ScType::Array(element, len) => {
            if *len > MAX_ARRAY_LEN {
                return Err("array length exceeds MAX_ARRAY_LEN".to_string());
            }
            Ok(format!(
                "[{}; {len}]",
                type_expression(element, type_table)?
            ))
        }
    }
}

/// Build a deterministic, canonical JSON input template matching the entry
/// signature of `module`.
///
/// The template is guaranteed to satisfy [`parse_typed_inputs`] when the
/// module declares a canonical `TYPE_TABLE` alias for any array element type;
/// otherwise it fails closed instead of emitting an input that could not be
/// decoded. Scalar fields default to `0` / `false` / `null` / `"0x"` / 32 zero
/// bytes, structs use all declared fields, enums pick the first variant, and
/// tuples/arrays use the exact declared arity.
pub fn input_template(module: &ScModule) -> Result<Vec<Value>, String> {
    let entry = entry_function(module)?;
    let mut budget = NodeBudget(0);
    let mut values = Vec::with_capacity(entry.params.len());
    for (position, ty) in entry.params.iter().enumerate() {
        values.push(
            template_value(ty, module, 0, &mut budget)
                .map_err(|error| format!("input[{position}]: {error}"))?,
        );
    }
    Ok(values)
}

/// Serialize [`input_template`] as a compact JSON array string.
pub fn input_template_json(module: &ScModule) -> Result<String, String> {
    let template = input_template(module)?;
    serde_json::to_string(&template)
        .map_err(|error| format!("cannot serialize input template: {error}"))
}

fn template_value(
    ty: &ScType,
    module: &ScModule,
    depth: usize,
    budget: &mut NodeBudget,
) -> Result<Value, String> {
    budget.consume()?;
    if depth > MAX_DEPTH {
        return Err("input template depth exceeds MAX_DEPTH".to_string());
    }
    match ty {
        ScType::Unit => Ok(Value::Null),
        ScType::Bool => Ok(json!(false)),
        ScType::U64 => Ok(json!(0)),
        ScType::Bytes => Ok(json!("0x")),
        ScType::Hash256 => Ok(json!(format!("0x{}", "00".repeat(32)))),
        ScType::Struct(type_index) => {
            let Some(TypeDescriptor::Struct { fields, .. }) =
                module.type_table.get(*type_index as usize)
            else {
                return Err(format!("invalid struct type index {type_index}"));
            };
            let mut object = serde_json::Map::new();
            for (name, field_ty) in fields {
                object.insert(
                    name.clone(),
                    template_value(field_ty, module, depth + 1, budget)
                        .map_err(|error| format!("field `{name}`: {error}"))?,
                );
            }
            Ok(Value::Object(object))
        }
        ScType::Enum(type_index) => {
            let Some(TypeDescriptor::Enum { variants, .. }) =
                module.type_table.get(*type_index as usize)
            else {
                return Err(format!("invalid enum type index {type_index}"));
            };
            let Some((name, payload_ty)) = variants.first() else {
                return Err(format!("enum type index {type_index} has no variants"));
            };
            let mut object = serde_json::Map::new();
            object.insert("case".to_string(), json!(name));
            if let Some(payload_ty) = payload_ty {
                object.insert(
                    "payload".to_string(),
                    template_value(payload_ty, module, depth + 1, budget)
                        .map_err(|error| format!("variant `{name}` payload: {error}"))?,
                );
            }
            Ok(Value::Object(object))
        }
        ScType::Tuple(elements) => {
            let mut items = Vec::with_capacity(elements.len());
            for (position, element) in elements.iter().enumerate() {
                items.push(
                    template_value(element, module, depth + 1, budget)
                        .map_err(|error| format!("tuple[{position}]: {error}"))?,
                );
            }
            Ok(Value::Array(items))
        }
        ScType::Array(element, len) => {
            if *len > MAX_ARRAY_LEN {
                return Err("array length exceeds MAX_ARRAY_LEN".to_string());
            }
            // Preflight the canonical TYPE_TABLE alias so the emitted template
            // is always accepted by `parse_typed_inputs`.
            array_elem_index(module, element)?;
            let mut items = Vec::with_capacity(*len as usize);
            for position in 0..*len {
                items.push(
                    template_value(element, module, depth + 1, budget)
                        .map_err(|error| format!("array[{position}]: {error}"))?,
                );
            }
            Ok(Value::Array(items))
        }
    }
}
