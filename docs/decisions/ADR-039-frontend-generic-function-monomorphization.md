# ADR-039: KnotLang 泛型函数前端单态化（compiler-only, backward-compatible）

Status: accepted (frontend expressiveness, compiler-only)
Snapshot: 2027-01-02
Related: `docs/architecture/KNOT-LBM-ARCH-003.md`（§2.2, §4.3, §5.2–§5.5, §11.1, §13.1）,
ADR-034（0.2 Semantic Contract Stage A）, ADR-036（模块可见性）, ADR-038（位运算与 bytes 原语）,
`docs/specification/TYPE-0.1.md`, `docs/guide/KNOTLANG.md`, `docs/guide/TEST-CASES.md`,
`knotlang/knot-ast/src/lib.rs`, `knotlang/knot-parser/src/lib.rs`,
`knotlang/knot-sema/src/{lib,expr}.rs`, `knotlang/knot-fmt/src/lib.rs`

## Context

按 2027-01-02 的 DSL 表达力评估，P0-1（`match`）、P0-2（stdlib 泛化）、P0-3
（块表达式与 `let` 解构）与 P1-1（ADR-038 位运算与 `bytes` 原语）均已落地。
下一个真实表达力瓶颈是 **P1-2 用户自定义泛型**：

1. **重复代码无法抽象**：`stdlib/knotlang/{option,result,array,bytes}.knot` 中
   大量函数只在参数/返回值类型上不同（如 `unwrap_or`、`map`-like 变换、
   `array_get` / `bytes_get` 风格访问器），因缺少类型参数而被迫逐个手写。
2. **类型应用语法已就位但不可执行**：parser 已支持 `<...>` 通用类型参数，
   AST `StructuredType::Applied(name, args)` 已存在；但 sema 明确将除
   `Option`/`Result` 外的所有类型应用判为 `K301 DEFERRED`，函数声明也没有
   类型参数列表。
3. **不希望扩大协议 TCB**：`TYPE-0.1.md` 明确 generics 与 subtyping 不在
   0.1 语义范围内；Stage A 的 `ScType` / 8-section `LBM02SC` 编码 / V1–V9
   验证器与解释器均按具体类型工作。若把泛型下沉到二进制，将扩大 TCB 并
   破坏冻结基线。

本 ADR 选择**纯前端按需单态化**：泛型只存在于 AST 与 sema 阶段，KSIR 及
以下各层只看见具体类型的普通函数。冻结的 LBM 0.1（`LBM0` / ABI 1）、
0.2 Stage A 二进制格式 `0.2.0`、opcode `1..=43`、`SC-T001`–`SC-T009`、
两份 golden vectors（`ca646fdb…` / `3abb2343…`）与 pilot 快照（`a21a745d…`）
均逐字节不变。

## Decision

### D1. 范围限定为泛型函数；类型级泛型继续 DEFERRED

* 函数声明支持可选类型参数列表：`fn identity<T>(x: T) -> T { return x; }`，
  多参数以逗号分隔：`fn choose<T, U>(a: T, b: U) -> T { return a; }`。
* 调用点支持显式类型参数 `identity<u64>(7)`，也支持由实参类型推断
  `identity(7)`；显式类型参数优先。
* 用户自定义泛型 `struct` / `enum`（如 `struct Pair<A, B> { ... }`）与
  `StructuredType::Applied` 除 `Option`/`Result` 外**保持 `K301 DEFERRED`**，
  不在本 ADR 范围内。理由：类型级泛型会向下影响 `ScType` 类型表、struct/enum
  描述符、V3/V4 验证与 typed JSON 输入解析，超出 compiler-only 边界。

### D2. 按需单态化，KSIR 与以下各层完全具体化

* `knot-sema` 在处理函数签名时记录每个函数的类型参数列表与**泛型签名模板**
  （含参数与返回类型的 `Type` 表达式，其中类型参数用 `Type::Named(param)` 表示）。
* `Expr::Call` 在实际实参类型检查完成后：
  1. 若被调用函数为泛型函数：解析显式 `type_args`（若有）或由形参模板与
     实参类型做结构化统一（unification）推断每个类型参数的具体 `Type`；
  2. 以具体类型替换模板，得到该次调用的 `(param_types, return_types)`，
     按既有规则检查实参兼容性；
  3. 以替换后的签名检查并生成该实例的 `KsirFunction`，名称 mangled 为
     `name<T1, T2>`（类型以 `Type::display()` 规范化），随后把调用改写为
     `KsirExpr::Call { name: mangled, .. }`。
* 泛型函数模板本身**不进入 KSIR**；非泛型函数保持原有的 `FunctionId` 索引与
  声明顺序，单态实例按确定性发现顺序（函数声明顺序 × 语句/表达式遍历顺序）
  追加到 `KsirModule.functions` 末尾，并按此分配 `FunctionId`。
* `knot-sc-lower` / `knot-lowering` 均以 `KsirExpr::Call.name` 查找
  `KsirFunction`，因此**无需修改**，单态实例与手写普通函数走完全相同的
  CFG 内联或 BSIR 生成路径。

### D3. 确定性、上限与 fail-closed

* 单态化实例总数上限 `MAX_MONOMORPHIZATIONS = 64`；单态实例内部再次调用
  泛型函数时，实例化深度上限 `MAX_INSTANTIATION_DEPTH = 16`；超限报 `K301`。
* 下列情况一律 `K301` fail-closed，且给出精确 `Span`：
  * 重复类型参数名、类型参数与已有类型/函数重名；
  * 显式类型参数数量与声明不符；
  * 类型参数无法从实参或显式参数完全推断（歧义或未绑定）；
  * 实参类型与替换后的形参类型不兼容；
  * 泛型函数直接或间接递归实例化（沿用 V8 禁递归约束）；
  * 类型参数被替换为非可执行类型（按目标 ABI 的既有 `check_executable_type`）。
* 类型参数只可绑定具体 Stage A / 0.1 可执行类型；不支持高阶类型参数、默认
  类型参数、trait bound 或类型推断时的隐式强制转换。

### D4. 诊断与兼容性边界

* 不新增诊断码、不新增 `ScOp`、不新增 `ScTrap`、不新增 KSIR / 0.2 二进制
  标签或 section；所有拒绝复用 `K301`，消息中说明具体原因并附 `ADR-039`。
* 泛型是纯前端归一化，0.1（ABI 1）与 0.2（ABI 2）均可使用；函数体内使用
  结构化值或 ADR-038 原语时仍遵守既有 ABI 门禁（0.1 报 `K301 DEFERRED`，
  0.2 允许）。
* 既有非泛型程序（含两份 golden vectors、E1–E10 示例、stdlib、LSP 与宿主
  stub 夹具）的 AST、KSIR、二进制、`source_hash`、`module_hash`、
  `semantic_contract_hash` 与 `evidence_digest` 逐字节不变。

### D5. 验证要求

* parser 测试覆盖泛型函数声明、显式类型参数调用、与 `<` 比较运算符的歧义消解；
* formatter 幂等与 `knot fmt --check` 覆盖泛型声明与调用；
* sema 测试覆盖类型推断、显式类型参数、多类型参数、嵌套泛型调用、全部 D3 负例；
* 差分测试对照独立 Rust 泛型/oracle 实现，验证 `knot run --target lbm02-sc`
  与 `lbm-sc-cli` 的 `outputs_digest` / `evidence_digest` / `module_hash` 一致；
* `docs/guide/KNOTLANG.md` EBNF 与 `docs/guide/TEST-CASES.md` 同步；
* 全量门禁 `./scripts/check.sh` 通过，且两份 golden vectors 与 pilot 快照零漂移。

## Consequences

* **收益**：消除 stdlib 与规则内核中按类型重复的函数族；保持「语义先于执行，
  约束先于授权」与最小 TCB；不引入任何二进制或验证器变更。
* **代价**：编译期单态化有代码膨胀风险，故设置 64 实例 / 16 深度上限；
  类型级泛型仍不可用，需在后续 ADR 单独评估并扩容 `ScType` 与 typed JSON 解析。
* **治理**：不改变 `pilot ready / production blocked` 判定；72h fuzz campaign、
  17 crate 外部安全评审与真实五阶段 rollout 证据仍为生产放行前置条件。
