# ADR-037: LBM 0.2 Semantic Contract Stage A 算术溢出显式 Trap

Status: accepted (Stage A semantic hardening, append-only trap code)
Snapshot: 2027-01-02
Related: `docs/architecture/KNOT-LBM-ARCH-003.md`（§5, §11.1, §12.2, §13.1）,
ADR-034（0.2 Semantic Contract Stage A）,
`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`（§4, §10 Q2）,
`sc/lbm-sc-core/src/types.rs`, `sc/lbm-sc-runtime/src/interp.rs`,
`sc/lbm-sc-runtime/src/tests.rs`, `tests/suite/tests/knotlang_sc_differential.rs`,
`docs/guide/KNOTLANG.md`, `docs/guide/TEST-CASES.md`

## Context

LBM 0.2 Semantic Contract Stage A（ADR-034）把「语义先于执行、验证先于运行、
证据先于信任」落到一条独立的解释器与证据链上。运行时已为六类运行期语义违例
定义了稳定、可诊断的 trap：`SC-T001` 越界、`SC-T002` 深度超限、`SC-T003` 预算耗尽、
`SC-T004` 类型/形状错配、`SC-T005` 非法 enum case、`SC-T006` 除零
（`sc/lbm-sc-core/src/types.rs:157-184`）。Trap 会终止执行、输出 `TRAPPED(SC-Tnnn)`
证据且不产生部分输出。

但 `sc/lbm-sc-runtime/src/interp.rs:324-326` 对三种基本 `u64` 算术采用了
静默回绕：

```rust
ScOp::AddU64 => a.wrapping_add(b),
ScOp::SubU64 => a.wrapping_sub(b),
ScOp::MulU64 => a.wrapping_mul(b),
```

这留下了一个真实的语义缺口：

1. **静默值域逃逸**：`u64::MAX + 1` 返回 `0`，`0 - 1` 返回 `u64::MAX`。
   在 KnotLang 面向的账本、配额、权限计数等纯函数式规则内核中，回绕会把
   本应拒绝的算术错误转换为看似合法的返回值，直接违背「语义先于执行」。
2. **与现有 trap 体系不一致**：`DivU64` / `RemU64` 已经以 `SC-T006` 显式
   fail-closed，而同组的加/减/乘却静默 wrap，执行证据无法区分「真实结果」
   与「溢出后的回绕结果」。
3. **规范未明确**：`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md:159-161`
   列举了 `SC-T001`–`SC-T006`，但没有规定 `ADD_U64` / `SUB_U64` / `MUL_U64`
   的溢出行为；实现层的 `wrapping_*` 成为未被 ADR 记录的隐含决定。

冻结的 LBM 0.1 协议（`LBM0` / ABI 1）及其 verifier/runtime 不在本 ADR 范围内，
保持逐字节不变；0.2 golden vectors 亦不含溢出用例，因此本改造不改变任何既有
向量摘要或 pilot 快照。

## Decision

### D1. 追加稳定 trap `SC-T007`（`ArithmeticOverflow`）

在 `ScTrap` 枚举末尾追加 `ArithmeticOverflow = 7`，`code()` 返回 `"SC-T007"`。
这是 append-only 的 discriminant 与诊断码扩展：既有 `SC-T001`–`SC-T006` 的数值、
文本、触发条件与证据格式完全不变；`LBM02SC` 二进制编码、section 布局、
`module_hash`、`semantic_contract_hash` 与 `evidence_digest` 的计算方式不变。

### D2. `ADD_U64` / `SUB_U64` / `MUL_U64` 改为 checked 语义

```rust
ScOp::AddU64 => a.checked_add(b).ok_or(ScTrap::ArithmeticOverflow)?,
ScOp::SubU64 => a.checked_sub(b).ok_or(ScTrap::ArithmeticOverflow)?,
ScOp::MulU64 => a.checked_mul(b).ok_or(ScTrap::ArithmeticOverflow)?,
```

溢出即 Trap，与除零同为确定性运行期错误：`RunResult.status = Trapped(SC-T007)`，
`ExecutionEvidence.status = TRAPPED(SC-T007)`，无部分输出；触发指令的 `ScSpan`
仍通过 `RunResult.trap_span` 作为诊断-only 字段上报，供 `knot run --json` 的
`trap_location` 使用，不进入 `evidence_digest`。

### D3. 签名与验证边界不变

本决策不改变 `ScOp` 表、不改变 V1–V9 验证规则、不改变 KSIR/BSIR、不改变
`knot-sc-lower` 的代码生成，也不放宽 `parse_typed_inputs` 的 canonical JSON 约束。
所有既有程序（包括 `stdlib/knotlang/` 与 E1–E10 示例）继续按原语义运行；只有
真正发生 `u64` 值域溢出的执行路径才会从「回绕返回」转为 `TRAPPED(SC-T007)`。

### D4. 规范与测试门禁同步

* 更新 `docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` 的 trap 清单与
  Stage A 算术语义描述，明确 `SC-T007` 为 append-only 稳定码。
* 补 `sc/lbm-sc-runtime/src/tests.rs` 的加/减/乘溢出 trap 与 `trap_span` 单测，
  补 `tests/suite/tests/knotlang_sc_differential.rs` 的独立 Rust oracle 差分测试，
  确认 `ok:false ⇒ exit 1` 与 `TRAPPED(SC-T007)` envelope 一致。
* `fuzz/fuzz_targets/lbm_sc_run.rs` 的确定性与证据一致性断言天然覆盖新 trap，
  无需调整 11 个 campaign 目标与 17 个外部评审 crate 范围。
* 既有 0.1 / 0.2 golden vectors 摘要与 pilot 快照保持不变；`pilot ready /
  production blocked` 不变。

## Consequences

### Positive

* 消除 Stage A 中唯一一类静默值域逃逸，账本/配额/权限计数等规则内核的算术
  错误现在可由 `TRAPPED(SC-T007)` 与 `trap_location` 精确定位并纳入证据链。
* 与 `SC-T006` 除零形成一致的 fail-closed 算术语义，便于宿主 stub 与独立 TCB
  证据校验器统一处理。

### Negative / Trade-offs

* 依赖 `wrapping` 语义的 Stage A 源码（若有）会在溢出时改为 trap；这是有意
  的语义收紧，不提供关闭开关，以避免证据语义出现配置分叉。
* 0.2 golden vectors 未新增溢出向量，以保持既定摘要 `3abb2343…` 零漂移；
  溢出回归由差分测试与 runtime 单测锁定。

### Alternatives considered

* **保持 wrapping 并仅在规范中写明**：实现成本低，但静默回绕仍会污染返回值
  与证据，不满足确定性规则内核的安全预期。
* **新增 `ADD_CHECKED` / `SUB_CHECKED` / `MUL_CHECKED` opcode 并保留旧指令**：
  会造成两套算术语义并存、证据解释复杂化，且需要修改 KSIR lowering 与 V3；
  与 Stage A 尚未进入生产、无存量二进制兼容负担的事实不匹配。
* **把溢出归入 `SC-T004` 类型/形状错配**：会混淆静态类型错配与运行期值域
  错误，降低诊断可操作性；追加独立 `SC-T007` 更清晰且 append-only。
