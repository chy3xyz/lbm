//! Prototype wire encoding for the 0.2 capability-values draft.
//!
//! This is a sketch of the format delta a 0.2 revision would need (a `cap<E>`
//! type tag, new statement opcodes, import/export tables, a linked component
//! container; a root grant index per handle is *not* encoded because it is
//! derived at runtime). Modules use their own magic (`LBM02PRT`) and
//! components use `LBM02LNK`; neither is an LBM 0.1 module: nothing here is
//! accepted by the 0.1 parser, and the prototype hashes are plain SHA-256
//! over these bytes with no relationship to 0.1 `module_hash` values.
//!
//! Encoding is canonical for a given prototype module or component:
//! fixed-width little-endian fields, length-prefixed UTF-8 strings and byte
//! strings, no padding and no alternative spellings. Decoding rejects trailing
//! bytes, non-canonical module sections and non-canonical module order.

use std::fmt;

use lbm_core::{EffectSet, Hash256};
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;

use crate::codes::*;
use crate::ir::{Carry, Constant, Function, Import, PrototypeModule, Stmt, Type, ValueId};
use crate::link::{LinkedComponent, resolve_modules};
use crate::{
    MAX_BLOCK_DEPTH, MAX_BYTES, MAX_COMPONENT_MODULES, MAX_FUNCTIONS, MAX_GRANTS, MAX_IMPORTS,
    MAX_LOOP_ITERATIONS, MAX_STMTS, MAX_STRING, MAX_VALUES,
};

/// Prototype magic for modules (`LBM02PRT`).
pub const MAGIC: [u8; 8] = *b"LBM02PRT";
/// Prototype magic for linked components (`LBM02LNK`).
pub const LINK_MAGIC: [u8; 8] = *b"LBM02LNK";
/// Draft major version.
pub const MAJOR: u16 = 0;
/// Draft minor version.
pub const MINOR: u16 = 2;
/// Draft patch version.
pub const PATCH: u16 = 0;
/// Draft ABI number claimed by the prototype encoding (imports, component
/// linking, loop-carried values, branch result bindings and early loop exit).
pub const ABI: u16 = 6;

const TYPE_UNIT: u8 = 0;
const TYPE_BOOL: u8 = 1;
const TYPE_U64: u8 = 2;
const TYPE_BYTES: u8 = 3;
const TYPE_CAP: u8 = 4;

const CONST_UNIT: u8 = 0;
const CONST_BOOL: u8 = 1;
const CONST_U64: u8 = 2;
const CONST_BYTES: u8 = 3;

const STMT_CONST: u8 = 0;
const STMT_CAP_REF: u8 = 1;
const STMT_CAP_DERIVE: u8 = 2;
const STMT_CAP_CALL: u8 = 3;
const STMT_CALL: u8 = 4;
const STMT_DROP: u8 = 5;
const STMT_RETURN: u8 = 6;
const STMT_IF: u8 = 7;
const STMT_LOOP: u8 = 8;
const STMT_CALL_IMPORT: u8 = 9;
const STMT_CONTINUE: u8 = 10;
const STMT_YIELD: u8 = 11;
const STMT_BREAK: u8 = 12;

/// Prototype decoding failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError {
    /// Stable code (see [`crate::codes`]).
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl DecodeError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for DecodeError {}

/// Encode the 16-byte prototype module header.
pub fn encode_header() -> Vec<u8> {
    header(MAGIC)
}

/// Encode the 16-byte prototype component header.
pub fn encode_component_header() -> Vec<u8> {
    header(LINK_MAGIC)
}

fn header(magic: [u8; 8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&MAJOR.to_le_bytes());
    out.extend_from_slice(&MINOR.to_le_bytes());
    out.extend_from_slice(&PATCH.to_le_bytes());
    out.extend_from_slice(&ABI.to_le_bytes());
    out
}

/// SHA-256 of a prototype encoding. Prototype-local only; not a 0.1 hash.
pub fn proto_hash(bytes: &[u8]) -> Hash256 {
    sha256(bytes)
}

/// Deterministically encode one prototype module.
pub fn encode(module: &PrototypeModule) -> Vec<u8> {
    let mut out = encode_header();
    put_u64(&mut out, module.declared_effects.bits());
    put_u32(&mut out, module.grants.len() as u32);
    for grant in &module.grants {
        put_str(&mut out, &grant.capability_id);
        put_str(&mut out, &grant.resource_id);
        put_str(&mut out, &grant.operation);
        put_str(&mut out, &grant.scope);
        put_u64(&mut out, grant.quota);
        put_u64(&mut out, grant.expiry);
        out.push(grant.delegation_policy);
        put_str(&mut out, &grant.revocation_id);
    }
    put_u32(&mut out, module.imports.len() as u32);
    for import in &module.imports {
        out.extend_from_slice(import.module.as_bytes());
        put_str(&mut out, &import.function);
    }
    put_u32(&mut out, module.exports.len() as u32);
    for export in &module.exports {
        put_u32(&mut out, *export);
    }
    put_u32(&mut out, module.functions.len() as u32);
    for function in &module.functions {
        put_str(&mut out, &function.name);
        put_u64(&mut out, function.effects.bits());
        put_u32(&mut out, function.params.len() as u32);
        for ty in &function.params {
            put_type(&mut out, *ty);
        }
        put_u32(&mut out, function.returns.len() as u32);
        for ty in &function.returns {
            put_type(&mut out, *ty);
        }
        put_block(&mut out, &function.body);
    }
    out
}

fn put_block(out: &mut Vec<u8>, stmts: &[Stmt]) {
    put_u32(out, stmts.len() as u32);
    for stmt in stmts {
        put_stmt(out, stmt);
    }
}

fn put_value_list(out: &mut Vec<u8>, values: &[ValueId]) {
    put_u32(out, values.len() as u32);
    for value in values {
        put_u32(out, *value);
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    put_u32(out, value.len() as u32);
    out.extend_from_slice(value.as_bytes());
}

fn put_type(out: &mut Vec<u8>, ty: Type) {
    match ty {
        Type::Unit => out.push(TYPE_UNIT),
        Type::Bool => out.push(TYPE_BOOL),
        Type::U64 => out.push(TYPE_U64),
        Type::Bytes => out.push(TYPE_BYTES),
        Type::Cap(bound) => {
            out.push(TYPE_CAP);
            put_u64(out, bound.bits());
        }
    }
}

fn put_stmt(out: &mut Vec<u8>, stmt: &Stmt) {
    match stmt {
        Stmt::Const { dst, value } => {
            out.push(STMT_CONST);
            put_u32(out, *dst);
            match value {
                Constant::Unit => out.push(CONST_UNIT),
                Constant::Bool(flag) => {
                    out.push(CONST_BOOL);
                    out.push(u8::from(*flag));
                }
                Constant::U64(number) => {
                    out.push(CONST_U64);
                    put_u64(out, *number);
                }
                Constant::Bytes(bytes) => {
                    out.push(CONST_BYTES);
                    put_u32(out, bytes.len() as u32);
                    out.extend_from_slice(bytes);
                }
            }
        }
        Stmt::CapRef { dst, grant } => {
            out.push(STMT_CAP_REF);
            put_u32(out, *dst);
            put_u32(out, *grant);
        }
        Stmt::CapDerive { dst, parent, grant } => {
            out.push(STMT_CAP_DERIVE);
            put_u32(out, *dst);
            put_u32(out, *parent);
            put_u32(out, *grant);
        }
        Stmt::CapCall { dst, cap, arg } => {
            out.push(STMT_CAP_CALL);
            put_u32(out, *dst);
            put_u32(out, *cap);
            put_u32(out, *arg);
        }
        Stmt::Call {
            dsts,
            function,
            args,
        } => {
            out.push(STMT_CALL);
            put_value_list(out, dsts);
            put_u32(out, *function);
            put_value_list(out, args);
        }
        Stmt::ImportCall { dsts, import, args } => {
            out.push(STMT_CALL_IMPORT);
            put_value_list(out, dsts);
            put_u32(out, *import);
            put_value_list(out, args);
        }
        Stmt::Drop { value } => {
            out.push(STMT_DROP);
            put_u32(out, *value);
        }
        Stmt::Return { values } => {
            out.push(STMT_RETURN);
            put_u32(out, values.len() as u32);
            for value in values {
                put_u32(out, *value);
            }
        }
        Stmt::If {
            cond,
            results,
            then_body,
            else_body,
        } => {
            out.push(STMT_IF);
            put_u32(out, *cond);
            put_value_list(out, results);
            put_block(out, then_body);
            put_block(out, else_body);
        }
        Stmt::Loop {
            count,
            carries,
            body,
        } => {
            out.push(STMT_LOOP);
            put_u32(out, *count);
            put_u32(out, carries.len() as u32);
            for carry in carries {
                put_u32(out, carry.init);
                put_u32(out, carry.binding);
                put_u32(out, carry.result);
            }
            put_block(out, body);
        }
        Stmt::Continue { values } => {
            out.push(STMT_CONTINUE);
            put_u32(out, values.len() as u32);
            for value in values {
                put_u32(out, *value);
            }
        }
        Stmt::Yield { values } => {
            out.push(STMT_YIELD);
            put_value_list(out, values);
        }
        Stmt::Break { values } => {
            out.push(STMT_BREAK);
            put_value_list(out, values);
        }
    }
}

/// Decode one prototype module; trailing bytes and out-of-range fields fail.
pub fn decode(bytes: &[u8]) -> Result<PrototypeModule, DecodeError> {
    let mut reader = Reader { bytes, pos: 0 };
    if reader.take(8)? != MAGIC {
        return Err(DecodeError::new(
            BAD_MAGIC,
            "prototype magic must be LBM02PRT",
        ));
    }
    let major = reader.u16()?;
    let minor = reader.u16()?;
    let patch = reader.u16()?;
    let abi = reader.u16()?;
    if (major, minor, patch, abi) != (MAJOR, MINOR, PATCH, ABI) {
        return Err(DecodeError::new(
            UNSUPPORTED_VERSION,
            format!("unsupported draft version {major}.{minor}.{patch} abi {abi}"),
        ));
    }
    let declared_effects = reader.effects()?;
    let grant_count = reader.count(MAX_GRANTS, "grants")?;
    let mut grants = Vec::with_capacity(grant_count);
    for _ in 0..grant_count {
        grants.push(CapabilityGrant {
            capability_id: reader.string()?,
            resource_id: reader.string()?,
            operation: reader.string()?,
            scope: reader.string()?,
            quota: reader.u64()?,
            expiry: reader.u64()?,
            delegation_policy: reader.u8()?,
            revocation_id: reader.string()?,
        });
    }
    let import_count = reader.count(MAX_IMPORTS, "imports")?;
    let mut imports = Vec::with_capacity(import_count);
    for _ in 0..import_count {
        imports.push(Import {
            module: reader.hash()?,
            function: reader.string()?,
        });
    }
    let export_count = reader.count(MAX_FUNCTIONS, "exports")?;
    let mut exports = Vec::with_capacity(export_count);
    for _ in 0..export_count {
        exports.push(reader.u32()?);
    }
    let function_count = reader.count(MAX_FUNCTIONS, "functions")?;
    let mut functions = Vec::with_capacity(function_count);
    for _ in 0..function_count {
        let name = reader.string()?;
        let effects = reader.effects()?;
        let param_count = reader.count(MAX_VALUES, "parameters")?;
        let mut params = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            params.push(reader.ty()?);
        }
        let return_count = reader.count(MAX_VALUES, "returns")?;
        let mut returns = Vec::with_capacity(return_count);
        for _ in 0..return_count {
            returns.push(reader.ty()?);
        }
        let body = reader.stmts(0)?;
        functions.push(Function {
            name,
            params,
            returns,
            effects,
            body,
        });
    }
    if reader.pos != bytes.len() {
        return Err(DecodeError::new(
            TRAILING_BYTES,
            format!("{} bytes remain after the module", bytes.len() - reader.pos),
        ));
    }
    Ok(PrototypeModule {
        grants,
        declared_effects,
        functions,
        imports,
        exports,
    })
}

/// Deterministically encode one linked component.
///
/// Layout: the 16-byte component header, the root module's 32-byte prototype
/// hash, the module count, then each module in canonical link order as a
/// length-prefixed canonical module encoding.
pub fn encode_component(component: &LinkedComponent) -> Vec<u8> {
    let mut out = encode_component_header();
    if let Some(root) = component.modules.first() {
        out.extend_from_slice(root.hash.as_bytes());
    } else {
        out.extend_from_slice(Hash256::ZERO.as_bytes());
    }
    put_u32(&mut out, component.modules.len() as u32);
    for linked in &component.modules {
        let bytes = encode(&linked.module);
        put_u32(&mut out, bytes.len() as u32);
        out.extend_from_slice(&bytes);
    }
    out
}

/// Decode a linked component; module sections must be canonical, the import
/// graph must resolve inside the listed modules and the module order must be
/// the canonical link order (root first, depth-first in import order).
pub fn decode_component(bytes: &[u8]) -> Result<LinkedComponent, DecodeError> {
    let mut reader = Reader { bytes, pos: 0 };
    if reader.take(8)? != LINK_MAGIC {
        return Err(DecodeError::new(
            BAD_MAGIC,
            "component magic must be LBM02LNK",
        ));
    }
    let major = reader.u16()?;
    let minor = reader.u16()?;
    let patch = reader.u16()?;
    let abi = reader.u16()?;
    if (major, minor, patch, abi) != (MAJOR, MINOR, PATCH, ABI) {
        return Err(DecodeError::new(
            UNSUPPORTED_VERSION,
            format!("unsupported component version {major}.{minor}.{patch} abi {abi}"),
        ));
    }
    let root_hash = reader.hash()?;
    let module_count = reader.count(MAX_COMPONENT_MODULES, "component modules")?;
    if module_count == 0 {
        return Err(DecodeError::new(MALFORMED, "component lists no modules"));
    }
    let mut modules = Vec::with_capacity(module_count);
    let mut listed_hashes = Vec::with_capacity(module_count);
    for _ in 0..module_count {
        let len = reader.u32()? as usize;
        let raw = reader.take(len)?;
        let module = decode(raw)?;
        if encode(&module) != raw {
            return Err(DecodeError::new(
                MALFORMED,
                "module section is not a canonical prototype encoding",
            ));
        }
        listed_hashes.push(sha256(raw));
        modules.push(module);
    }
    if reader.pos != bytes.len() {
        return Err(DecodeError::new(
            TRAILING_BYTES,
            format!(
                "{} bytes remain after the component",
                bytes.len() - reader.pos
            ),
        ));
    }
    let component = resolve_modules(root_hash, &modules).map_err(|diagnostics| {
        let detail = diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone())
            .unwrap_or_else(|| "unresolved component".to_string());
        DecodeError::new(MALFORMED, detail)
    })?;
    let resolved_hashes: Vec<Hash256> = component.modules.iter().map(|m| m.hash).collect();
    if resolved_hashes != listed_hashes {
        return Err(DecodeError::new(
            MALFORMED,
            "component modules are out of canonical link order or include unreachable entries",
        ));
    }
    Ok(component)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DecodeError::new(TRUNCATED, "field length overflow"))?;
        if end > self.bytes.len() {
            return Err(DecodeError::new(
                TRUNCATED,
                format!(
                    "need {len} bytes at offset {}, only {} left",
                    self.pos,
                    self.bytes.len() - self.pos
                ),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn hash(&mut self) -> Result<Hash256, DecodeError> {
        let bytes = self.take(32)?;
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(Hash256::from_bytes(array))
    }

    fn count(&mut self, max: usize, what: &str) -> Result<usize, DecodeError> {
        let value = self.u32()? as usize;
        if value > max {
            return Err(DecodeError::new(
                LIMIT_EXCEEDED,
                format!("{what} count {value} exceeds the prototype limit {max}"),
            ));
        }
        Ok(value)
    }

    fn effects(&mut self) -> Result<EffectSet, DecodeError> {
        let bits = self.u64()?;
        EffectSet::from_bits(bits).ok_or_else(|| {
            DecodeError::new(
                UNKNOWN_EFFECT_BITS,
                format!("unknown effect bits 0x{bits:016x}"),
            )
        })
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        let len = self.u32()? as usize;
        if len > MAX_STRING {
            return Err(DecodeError::new(
                LIMIT_EXCEEDED,
                format!("string length {len} exceeds the prototype limit {MAX_STRING}"),
            ));
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| DecodeError::new(MALFORMED_UTF8, "string field is not valid UTF-8"))
    }

    fn constant(&mut self) -> Result<Constant, DecodeError> {
        match self.u8()? {
            CONST_UNIT => Ok(Constant::Unit),
            CONST_BOOL => match self.u8()? {
                0 => Ok(Constant::Bool(false)),
                1 => Ok(Constant::Bool(true)),
                other => Err(DecodeError::new(
                    MALFORMED,
                    format!("boolean literal byte {other} is neither 0 nor 1"),
                )),
            },
            CONST_U64 => Ok(Constant::U64(self.u64()?)),
            CONST_BYTES => {
                let len = self.u32()? as usize;
                if len > MAX_BYTES {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "byte literal length {len} exceeds the prototype limit {MAX_BYTES}"
                        ),
                    ));
                }
                Ok(Constant::Bytes(self.take(len)?.to_vec()))
            }
            other => Err(DecodeError::new(
                UNKNOWN_TAG,
                format!("unknown constant tag 0x{other:02x}"),
            )),
        }
    }

    fn ty(&mut self) -> Result<Type, DecodeError> {
        match self.u8()? {
            TYPE_UNIT => Ok(Type::Unit),
            TYPE_BOOL => Ok(Type::Bool),
            TYPE_U64 => Ok(Type::U64),
            TYPE_BYTES => Ok(Type::Bytes),
            TYPE_CAP => Ok(Type::Cap(self.effects()?)),
            other => Err(DecodeError::new(
                UNKNOWN_TAG,
                format!("unknown type tag 0x{other:02x}"),
            )),
        }
    }

    fn value_list(&mut self) -> Result<Vec<ValueId>, DecodeError> {
        let count = self.count(MAX_VALUES, "value list")?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(self.u32()?);
        }
        Ok(values)
    }

    fn stmts(&mut self, depth: usize) -> Result<Vec<Stmt>, DecodeError> {
        let count = self.count(MAX_STMTS, "statements")?;
        let mut stmts = Vec::with_capacity(count);
        for _ in 0..count {
            stmts.push(self.stmt(depth)?);
        }
        Ok(stmts)
    }

    /// Decode one statement found at block nesting `depth` (top level is 0).
    fn stmt(&mut self, depth: usize) -> Result<Stmt, DecodeError> {
        match self.u8()? {
            STMT_CONST => {
                let dst = self.u32()?;
                let value = self.constant()?;
                Ok(Stmt::Const { dst, value })
            }
            STMT_CAP_REF => Ok(Stmt::CapRef {
                dst: self.u32()?,
                grant: self.u32()?,
            }),
            STMT_CAP_DERIVE => Ok(Stmt::CapDerive {
                dst: self.u32()?,
                parent: self.u32()?,
                grant: self.u32()?,
            }),
            STMT_CAP_CALL => Ok(Stmt::CapCall {
                dst: self.u32()?,
                cap: self.u32()?,
                arg: self.u32()?,
            }),
            STMT_CALL => {
                let dsts = self.value_list()?;
                let function = self.u32()?;
                let args = self.value_list()?;
                Ok(Stmt::Call {
                    dsts,
                    function,
                    args,
                })
            }
            STMT_CALL_IMPORT => {
                let dsts = self.value_list()?;
                let import = self.u32()?;
                let args = self.value_list()?;
                Ok(Stmt::ImportCall { dsts, import, args })
            }
            STMT_DROP => Ok(Stmt::Drop { value: self.u32()? }),
            STMT_RETURN => Ok(Stmt::Return {
                values: self.value_list()?,
            }),
            STMT_IF => {
                let cond = self.u32()?;
                let results = self.value_list()?;
                if depth >= MAX_BLOCK_DEPTH {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "control-flow nesting exceeds the prototype limit {MAX_BLOCK_DEPTH}"
                        ),
                    ));
                }
                let then_body = self.stmts(depth + 1)?;
                let else_body = self.stmts(depth + 1)?;
                Ok(Stmt::If {
                    cond,
                    results,
                    then_body,
                    else_body,
                })
            }
            STMT_LOOP => {
                let count = self.u32()?;
                if count > MAX_LOOP_ITERATIONS {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "loop count {count} exceeds the prototype limit {MAX_LOOP_ITERATIONS}"
                        ),
                    ));
                }
                let carry_count = self.u32()?;
                if carry_count as usize > MAX_VALUES {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "loop carries {carry_count} values; the prototype limit is {MAX_VALUES}"
                        ),
                    ));
                }
                let mut carries = Vec::with_capacity(carry_count as usize);
                for _ in 0..carry_count {
                    let init = self.u32()?;
                    let binding = self.u32()?;
                    let result = self.u32()?;
                    carries.push(Carry {
                        init,
                        binding,
                        result,
                    });
                }
                if depth >= MAX_BLOCK_DEPTH {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "control-flow nesting exceeds the prototype limit {MAX_BLOCK_DEPTH}"
                        ),
                    ));
                }
                let body = self.stmts(depth + 1)?;
                Ok(Stmt::Loop {
                    count,
                    carries,
                    body,
                })
            }
            STMT_CONTINUE => {
                let len = self.u32()?;
                if len as usize > MAX_VALUES {
                    return Err(DecodeError::new(
                        LIMIT_EXCEEDED,
                        format!(
                            "continue passes {len} values; the prototype limit is {MAX_VALUES}"
                        ),
                    ));
                }
                let mut values = Vec::with_capacity(len as usize);
                for _ in 0..len {
                    values.push(self.u32()?);
                }
                Ok(Stmt::Continue { values })
            }
            STMT_YIELD => Ok(Stmt::Yield {
                values: self.value_list()?,
            }),
            STMT_BREAK => Ok(Stmt::Break {
                values: self.value_list()?,
            }),
            other => Err(DecodeError::new(
                UNKNOWN_TAG,
                format!("unknown statement tag 0x{other:02x}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Constant;

    fn sample() -> PrototypeModule {
        PrototypeModule {
            grants: vec![CapabilityGrant {
                capability_id: "emit".into(),
                resource_id: "out".into(),
                operation: "OUTPUT_EMIT".into(),
                scope: "stdout".into(),
                quota: 2,
                expiry: 0,
                delegation_policy: 1,
                revocation_id: "rev".into(),
            }],
            declared_effects: EffectSet::PURE,
            functions: vec![Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::PURE,
                body: vec![
                    Stmt::Const {
                        dst: 1,
                        value: Constant::Bytes(b"ok".to_vec()),
                    },
                    Stmt::CapRef { dst: 2, grant: 0 },
                    Stmt::CapCall {
                        dst: 3,
                        cap: 2,
                        arg: 1,
                    },
                    Stmt::Call {
                        dsts: vec![4],
                        function: 1,
                        args: vec![3],
                    },
                    Stmt::Drop { value: 2 },
                    Stmt::Return { values: vec![4] },
                ],
            }],
            imports: Vec::new(),
            exports: Vec::new(),
        }
    }

    #[test]
    fn roundtrip_is_deterministic_and_rejects_trailing() {
        let module = sample();
        let bytes = encode(&module);
        assert_eq!(decode(&bytes).expect("decode"), module);
        assert_eq!(encode(&module), bytes);
        assert_eq!(
            proto_hash(&bytes).to_hex().len(),
            64,
            "hash prints as 64 hex chars"
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(decode(&trailing).unwrap_err().code, TRAILING_BYTES);
    }
}
