# ADR-038: LBM 0.2 Semantic Contract Stage A 位运算与 bytes 原语（append-only）

Status: accepted (Stage A expressiveness, append-only opcodes / KSIR / trap codes)
Snapshot: 2027-01-02
Related: `docs/architecture/KNOT-LBM-ARCH-003.md`（§5, §11.1, §12.2, §13.1）,
ADR-034（0.2 Semantic Contract Stage A）, ADR-037（checked 算术溢出显式 trap）,
`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`（§3, §4, §5, §7, §10）,
`docs/guide/KNOTLANG.md`, `docs/guide/TEST-CASES.md`,
`sc/lbm-sc-core/src/{types,module}.rs`, `sc/lbm-sc-verifier/src/stack.rs`,
`sc/lbm-sc-runtime/src/interp.rs`, `knotlang/knot-sc-lower/src/codegen.rs`

## Context

按 2027-01-02 的 DSL 表达力评估，P0-1 / P0-2 / P0-3 三项纯前端与标准库改造
已落地（提交 `aef9ff6` / `c32569b`），KnotLang 在「三源语义 + 授权 + 结构化数据
变换 + 单步状态转移」上闭环。下一组真实表达力瓶颈是 **P1-1**：

1. **位运算缺失**：词法器已有 `Punct::Amp` 与 `Punct::Pipe`，但 `BinOp` 与
   `ScOp` 均无按位与/或/异或/移位。协议字段解析、掩码、标志位判定与摘要类
   规则因此无法在规则内核内表达，只能外推到宿主，破坏「语义先于执行」与
   证据链完整性。
2. **bytes / hash256 不可操作**：Stage A 已支持 `bytes`、`hash256` 值类型与
   `hash(e)` 原语，以及结构化值的 `==`/`!=`，但缺少长度、按字节读取、切片与
   拼接。现有 `stdlib/knotlang/bytes.knot` 只能做相等性与哈希比较，无法构造
   或解析字节序列。
3. **既有扩展模式已验证**：ADR-034 的 KSIR `10..19` 与 `LOAD_LOCAL`/`STORE_LOCAL`
   opcode `33`/`34`、ADR-037 的 `SC-T007` 均已证明 append-only 扩展可在不触碰
   冻结 LBM 0.1（ABI 1）与既有 golden vectors 的前提下安全落地。

冻结的 LBM 0.1 协议（`LBM0` / ABI 1）、其 verifier/runtime/opcode/canonical/hash、
`tests/vectors/knotlang.json`（`ca646fdb…`）以及 pilot 快照（`a21a745d…`）不在
本 ADR 范围内，保持逐字节不变。0.2 golden vectors（`3abb2343…`）不含新 opcode，
亦须零漂移。

## Decision

### D1. append-only 追加 9 条 Stage A `ScOp`（opcode 35..43）

既有 opcode `1..=34` 与 `ScOp` 枚举顺序完全不变；在 `sc/lbm-sc-core/src/types.rs`
末尾追加、在 `sc/lbm-sc-core/src/module.rs` 的 `OP_*` 常量与 `encode_instr` /
`decode_instr` 中成对登记（未知 opcode 仍 `InvalidOpcode` fail-closed）：

| opcode | `ScOp` | 栈签名 | 语义 |
|---|---|---|---|
| 35 | `BitAndU64` | `(u64, u64) -> u64` | 按位与 |
| 36 | `BitOrU64` | `(u64, u64) -> u64` | 按位或 |
| 37 | `BitXorU64` | `(u64, u64) -> u64` | 按位异或 |
| 38 | `ShlU64` | `(u64, u64) -> u64` | 左移；shift ≥ 64 ⇒ `SC-T008` |
| 39 | `ShrU64` | `(u64, u64) -> u64` | 逻辑右移（无符号）；shift ≥ 64 ⇒ `SC-T008` |
| 40 | `BytesLen` | `(bytes) -> u64` | 字节长度 |
| 41 | `BytesGet` | `(bytes, u64) -> u64` | 读取第 `i` 字节（`0..=255`）；`i ≥ len` ⇒ `SC-T001` |
| 42 | `BytesSlice` | `(bytes, u64, u64) -> bytes` | 半开区间 `[lo, hi)`；`lo > hi` 或 `hi > len` ⇒ `SC-T001` |
| 43 | `BytesConcat` | `(bytes, bytes) -> bytes` | 顺序拼接；结果长度 > `MAX_BYTES_LEN` ⇒ `SC-T009` |

所有新指令为纯函数式、确定性，每次执行消耗 1 fuel；动态产生的 bytes 按实际
长度计入 `memory_peak` 与预算检查。既有 34 条指令的编码、类型规则与运行语义
完全不变。

### D2. append-only 追加稳定 trap `SC-T008` / `SC-T009`

在 `ScTrap` 末尾追加 `ShiftOverflow = 8` 与 `BytesLimitExceeded = 9`，分别映射
`"SC-T008"` 与 `"SC-T009"`。既有 `SC-T001`–`SC-T007` 不变。

* `SC-T008`：移位数 ≥ 64。与 ADR-037 一致采用显式 trap，避免 WASM 式隐式取模
  掩码把非法移位静默转换为看似合法的位模式。
* `SC-T009`：动态 bytes 构造超过 `MAX_BYTES_LEN = 65536`（与
  `MAX_CONSTANT_BYTES` 对齐）。常量池与 `parse_typed_inputs` 的上限不变；
  `BytesGet` / `BytesSlice` 越界沿用 `SC-T001 OutOfBounds`。

trap 均终止执行、输出 `TRAPPED(SC-Tnnn)`、无部分输出，并通过 `trap_span`
上报精确诊断定位（不进入 `evidence_digest`）。

### D3. 前端语法与 KSIR append-only 扩展（仅 Stage A / ABI 2）

* 词法器在末尾追加 `Punct::Caret`（`^`）、`Punct::Shl`（`<<`）、
  `Punct::Shr`（`>>`），保持既有 `Lt`/`LtEq`/`Gt`/`GtEq`/`Amp`/`AmpAmp`/
  `Pipe`/`PipePipe` 的行为与 discriminant 不变；`>>` 在 `GtEq` 之后贪婪匹配。
* 位运算优先级从低到高位于 `&&` 与 `==` 之间：`|` → `^` → `&` →
  `==`/`!=` → `<`/`<=`/`>`/`>=` → `<<`/`>>` → `+`/`-`。AST 追加
  `BitOp` 与 `KsirExpr::BitOp`（KSIR discriminant `20`，append-only）。
* 追加四个 Stage A 内建：`bytes_len(e)`、`bytes_get(e, i)`、
  `bytes_slice(e, lo, hi)`、`bytes_concat(a, b)`，与 `case_of`/`payload_of`/
  `array_set` 同属前端归一化内建；AST 追加 `BytesBuiltin`，KSIR 追加
  `KsirExpr::BytesBuiltin`（KSIR discriminant `21`，append-only），并更新
  canonical 表与 fail-closed 解码器（`COUNT` 20 → 22）。
* 0.1 目标（ABI 1）下所有新语法与新内建一律报 `K301 DEFERRED`，消息指向
  ADR-038 与 `--target lbm02-sc`；既有 KSIR `0..=19` 的 canonical 字节与哈希
  逐字节不变。`hash(e)` 仍映射到既有 `HashSha256`，无新 opcode。

### D4. 验证与代码生成

* V3（`sc/lbm-sc-verifier/src/stack.rs`）为 9 条新指令加入精确操作数与结果
  类型检查；V1/V2/V4–V9 其余规则与 `SEMANTIC_CONTRACT` 绑定机制不变。
* `knotlang/knot-sc-lower/src/codegen.rs` 将 `KsirExpr::BitOp` /
  `KsirExpr::BytesBuiltin` 直接映射到对应 `ScOp`，不引入新控制流或局部槽规则。
* V8 预算、deny-by-default 授权、独立验证器入口 `VerifiedModule` 与 transcript
  证据格式均不变。

### D5. 规范、测试与门禁同步

* 0.2 规范升至 v0.2.2（二进制 format 仍 `0.2.0`），登记 opcode `35..43`、
  V3 规则、`SC-T008`/`SC-T009` 与前端文法。
* 补 runtime 单测、`tests/suite/tests/knotlang_sc_differential.rs` 独立 Rust
  oracle 差分测试（含 trap 与 canonical 证据确定性）、CLI `SC-T008`/`SC-T009`
  与 `0.1 DEFERRED` 负例、`docs/guide/KNOTLANG.md` 与 `docs/guide/TEST-CASES.md`。
* `fuzz/fuzz_targets/lbm_sc_run.rs` 的确定性与证据一致性断言天然覆盖新 trap；
  11 个 campaign fuzz targets 与 17 个外部评审 crate 范围不变。
* 0.1 / 0.2 golden vectors 与 pilot 快照零漂移；`pilot ready / production
  blocked` 不变。

## Consequences

### Positive

* 规则内核可直接表达掩码/标志位与字节级解析，账本前缀、协议头校验、摘要分段
  等场景无需外推到宿主，执行证据完整覆盖规则本身。
* 移位与动态 bytes 上限采用显式 trap，与 ADR-037 一起形成一致的 fail-closed
  运行期语义。

### Negative / Trade-offs

* `ScOp`、`KsirExpr`、`Punct` 与 `ScTrap` 各新增有限 append-only 变体，verifier、
  runtime、formatter、LSP 与治理断言须同步；0.2 规范与 ADR 体系扩大一档。
* `MAX_BYTES_LEN = 65536` 限制了单次动态构造的 bytes 长度，超过即 `SC-T009`；
  这是为保持确定性与有界内存计量的有意约束，不提供关闭开关。

### Alternatives considered

* **仅通过内建函数实现位运算**（不新增运算符）：可少改词法与优先级，但源码
  可读性差，且与既有算术/逻辑运算符风格不一致。
* **移位采用 WASM 式 mod 64**：无新 trap，但会把 `x << 64` 静默解释成
  `x << 0`，与 ADR-037 的显式 trap 方向相悖。
* **复用 `SC-T001` / `SC-T003` 表达移位与 bytes 上限**：减少两个 trap 码，
  但会混淆「数组/切片越界」与「非法移位」、以及「预算耗尽」与「单次值长度
  上限」，降低宿主 stub 与诊断的可操作性。
* **把 bytes/hash256 原语放进 `stdlib/knotlang/bytes.knot`**：不可行，因为
  字节切片与拼接需要新 `ScOp`，无法用既有 Stage A 指令合成。
