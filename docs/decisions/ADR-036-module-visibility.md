# ADR-036: KnotLang 多文件模块可见性与导出表（P0-1）

Status: accepted (compiler-only, backward-compatible)
Snapshot: 2027-01-02
Related: `docs/architecture/KNOT-LBM-ARCH-003.md`（§4.3, §10.1, §10.3, §11.1, §11.2, §12.2, §13.1, §13.2, §13.3, §14.2, §14.3）,
ADR-028（golden vectors）, ADR-034（0.2 Semantic Contract Stage A）,
`knotlang/knot-compiler/src/module.rs`, `knotlang/knot-ast/src/lib.rs`,
`knotlang/knot-parser/src/lib.rs`, `knotlang/knot-resolver/src/lib.rs`,
`knotlang/knot-sema/src/lib.rs`, `knotlang/knot-sema/src/expr.rs`,
`knotlang/knot-cli/src/main.rs`, `examples/knotlang/03-multi-module/`

## Context

ARCH-003 v0.3 的多文件模块链接路径已经稳定：`load_modules_with_sources`
（`knotlang/knot-compiler/src/module.rs:152`）按 post-order DFS 形成确定性拓扑序
`Loader::order`（同文件 `:286-287`、`:526`），每个参与文件以独立 `SourceId` 注册进
`SourceMap`（`:70-74`），使链接、语义、lowering 与报告阶段都能保留精确的
`file:line:column`（`:14-15`、`:96-116`、`:546-554`）。`source_hash` 按同一拓扑序对
`(module name, content_hash)` 做长度前缀哈希（`:670-679`），满足 §11.1 确定性要求。
`merge_ast`（`:613-666`）把拓扑序 AST 合并为**单一编译单元**：入口模块的 `module`
名与 `budget` 拥有该单元，导入模块的 `effect` 按文本去重合并、`capability` 在无显式
`scope` 时以本模块名为 scope、`import` 按 `path` 去重（`:619-654`）；而所有顶层声明
被无条件拼接：

```rust
type_decls.extend(node.ast.type_decls.iter().cloned());
items.extend(node.ast.items.iter().cloned());
```
（`knotlang/knot-compiler/src/module.rs:655-656`）

AST 与语义侧同样是扁平的：`Module` 仅持有 `header`、`items`、`span`、`imports`、
`type_decls`（`knotlang/knot-ast/src/lib.rs:13-24`）；`FunctionDecl`（`:392-409`）与
`TypeDecl`（`:355-364`）均无可见性字段，`ImportDecl`（`:368-375`）只有 `path`、
`path_span`、`span`，不含命名空间或别名；`analyze_with_imports`
（`knotlang/knot-sema/src/lib.rs:65-70`）在合并后的 AST 上调用
`resolve_with_imports`，`declared_types`（`:559-604`）把全部 `type_decls` 收进一个
`HashMap<String, Type>`，`function_signatures`（`:188`、`:469-471`）与
`knot-sema/src/expr.rs:729-744` 的 `Expr::Call` 也按裸函数名查表。

因此当前不存在 `pub` / `private` 区分、不存在导出表、不存在命名空间：任何模块的顶层
声明一旦合并即对整个编译单元可见。`examples/knotlang/03-multi-module/main.knot:9-10`
直接调用 `math.knot` 的 `apply_fee` 与 `policy.knot` 的 `fee_bps`，二者都没有任何可见性
标注；这是既有 0.1/0.2 夹具依赖「默认跨模块可见」的具体证据。同名符号冲突目前由
`knot-resolver/src/lib.rs` 在合并单元上以既有 `K201` 拒绝：`register_type_decl`
（`:152-174`）报 `duplicate declaration of type`、`resolve_items` 的 `Item::Function`
分支（`:249-259`）报 `duplicate function`。但公共 API 边界完全失控：一个被导入的
「库模块」无法阻止其辅助函数或内部类型被上游直接调用， ARCH-003 §11.2 把外部导入模块
列为不可信输入，而扁平合并放大了这类意外暴露面。

本 ADR 评估：能否在**不改 KSIR / BSIR / `LBM02SC`、不改冻结 0.1 二进制、不改既有诊断
文本与 golden vectors 摘要**的前提下，为多文件模块引入可见性标注与确定性导出表。

## Decision

### D1. 软关键字 `pub` / `private`，归一化到现有 AST 节点

引入仅在顶层声明前缀位置识别的软关键字 `pub` 与 `private`，可修饰 `fn`、`type`、
`struct`、`enum`。沿用 `knot-parser/src/lib.rs:290-334` 已有的软关键字机制
（`at_soft_ident` / `soft_word_text`，`struct` / `enum` 已按 `:849-859` 归一化到同一个
`TypeDecl` 以保持 KSIR、canonical 哈希与 golden vectors 逐字节一致）：`pub` / `private`
目前不在 `knot_lexer::Keyword` 中（`knot-lexer/src/lib.rs:20-102`），按位置识别即可，
不占用普通标识符。

在 `FunctionDecl` 与 `TypeDecl` 上新增 `visibility: Visibility`（或等价的编译器内部可见性
记录），取值 `Inherited`（默认，未标注）、`Pub`、`Private`；不新增 AST 节点种类，不把
可见性传入 KSIR，因而不触发 ARCH-003 §14.2 的 KSIR 版本升级。语法形式示例：

```knot
pub fn apply_fee(amount: u64) -> u64 { ... }
private fn helper() -> u64 { ... }
pub type Amount { property value: u64; }
private struct Internal { property tag: u64; }
private enum Mode = A | B;
```

### D2. `owner_module` 归属与确定性导出表

在 `merge_ast` 合并过程中，为每个顶层声明记录 `owner_module`（`LoadedNode::name`，
连同其 `Span::source_id`），并按既有确定性拓扑序 `order` 构建**编译单元内部导出表**，
登记每个可见顶层符号的 `(name, owner_module, visibility, span)`。导出表是链接期元数据，
不序列化进 KSIR/BSIR/二进制，不改变 `compute_source_hash` 与任何产物哈希；表构建与查找
不依赖 `HashMap` 迭代顺序。

可见性判定：

* 显式 `private`：仅 `owner_module` 内部可见；跨模块引用（函数调用、类型引用）报 `K201`，
  诊断主 span 指向引用点，经 `SourceMap::location` / `SourceMap::render`
  （`module.rs:97-116`）或 `Loader::located_error`（`:546-554`）输出精确
  `file:line:column`，并带指向声明处的 `related` 位置。
* 显式 `pub`：允许跨模块引用。
* `Inherited`（未标注）：默认兼容模式下仍允许跨模块引用，保证既有 0.1/0.2 夹具、
  `examples/knotlang/03-multi-module/` 与 golden vectors 零漂移。

### D3. 可选 `--require-pub` 严格模式

新增默认关闭的 CLI 开关 `--require-pub`（与 `--module-path` 并列，经
`knot-cli/src/main.rs:701-706` 的 `load_entry` 链路传入编译配置）。开启后，跨模块引用
的目标必须显式 `pub`，否则报 `K201`（同样含 `file:line:column`）；`Inherited` 与
`Private` 均不得跨模块使用，本模块内部引用不受影响。该模式仅用于库模块治理，不改变默认
编译行为、诊断码集合或产物格式。

### D4. 保持既有冲突拒绝与导入模型

跨模块同名符号冲突继续由既有 `K201` 重复声明拒绝（`duplicate function` /
`duplicate declaration of type`），可见性标注不覆盖、不绕过该检查；入口 `budget` 排他、
导入 `effect`/`capability` 合并及 `MAX_MODULES` 等 fail-closed 资源上限全部不变。
`import "name";` → `<module-path>/name.knot` 的映射与 `ImportDecl` 结构不变；
命名空间隔离与别名导入（`use` / `as`）不在本 ADR 范围内，留作后续议题。

### D5. 诊断稳定性约束

`K201` 含义仍为 ARCH-003 §12.2 的「名称解析失败」，不新增错误码、不修改任何既有诊断
文案。新增文案仅用于 D2 / D3 的可见性违规新路径；对既有源码（无 `pub` / `private`、
无 `--require-pub`）不产生任何新诊断，与 `knot-sema/src/lib.rs:776`
「Frozen 0.1 diagnostic text must stay byte-identical」的约束一致。

## Rationale

1. **最小切面。** 扁平合并是 ARCH-003 §4.3 / §10.1 的既定设计，且每个 `SourceId` 已能
   定位到源文件。在 `merge_ast` 阶段附加 `owner_module` 与导出表，早于语义分析即可
   判定可见性，无需改动 `Expr::Call` 的调用形式、KSIR 节点或 Harmony Sema H1–H7；
   同时沿用 `Diagnostic.span` 与 `RelatedDiagnostic` 机制（§12.2），定位精度不退化。

2. **向后兼容与冻结基线。** 既有 `03-multi-module` 等夹具与 0.1/0.2 golden vectors
   完全没有可见性标注；若按 Rust 默认私有会立即破坏这些输入。以 `Inherited` 作为默认
   值、软关键字按位置识别，既允许新库模块显式收紧边界，又保证既有源码、0.1 冻结协议
   （§14.3）、ADR-034 Stage A 与 ADR-028 golden vectors 摘要零漂移；不触及
   `ksir_hash`、`semantic_contract_hash`、`module_hash`、`outputs_digest` 与
   `evidence_digest`（§11.1、§13.2 T8）。

3. **确定性与可复现诊断。** 导出表按 `Loader::order` 构建，与 `compute_source_hash`
   使用同一拓扑序；诊断按 `(span.start, code)` 排序（`knot-sema/src/lib.rs:543-548`），
   不引入文件系统顺序或哈希遍历顺序依赖，满足 §11.1 与 §13.3 Binary Determinism 门禁。

4. **不可信导入的边界治理。** §11.2 将外部导入模块视为不可信输入。显式 `private` 让
   库作者能把辅助 `fn` 与内部 `type` 留在模块内；`--require-pub` 为需要严格公共 API
   审查的库提供编译期强制清单（遗漏标注即 `K201`），而默认关闭避免把治理策略强加给
   既有 0.1/0.2 用户。

## Considered Options

1. **Rust 风格 `pub`、默认私有。**
   优点：公共 API 边界默认收紧，语义清晰。
   缺点：与既有扁平合并语义正面冲突；`examples/knotlang/03-multi-module/main.knot` 对
   `math` / `policy` 的未标注跨模块调用、既有 0.1/0.2 夹具与 golden vectors 全部需要
   迁移，且会改变既有 `K201` 诊断集合。**结论：拒绝。**

2. **仅「兼容默认可见 + 显式 `private`」（不提供严格模式）。**
   优点：零迁移成本，已能阻止显式私有的内部符号被跨模块引用。
   缺点：库模块无法检测「忘记写 `pub`」的遗漏——未标注声明仍对外可见，公共 API 边界
   只能靠人工约定，无法满足库治理的可审计要求。**结论：作为 D2 默认层采纳，但不足以单独
   满足治理目标。**

3. **命名空间隔离与别名导入（`use` / `as`）。**
   优点：彻底解决跨模块重名与限定引用问题，是更完整的模块系统。
   缺点：需扩展 `ImportDecl`、模块解析与 `Expr::Call` 的引用语法，影响 resolver / sema /
   KSIR 命名模型，超出 P0-1 编译器兼容增量的范围。**结论：本轮不做，留作后续 ADR。**

4. **本方案：兼容默认可见 + 显式 `private` + 可选 `--require-pub` + 保留既有 `K201`
   重名拒绝（采纳）。**
   优点：默认零漂移，显式 `private` 提供即时边界，`--require-pub` 提供可选的严格公共
   API 门禁；导出表确定性、诊断位置精确，不触及任何冻结 ABI 与哈希域。
   缺点：默认模式下未标注声明仍可见，严格模式需要库作者自行开启；无命名空间与别名。
   **结论：采纳。**

## Consequences

* **收益。** 在不改变 KSIR / BSIR / `LBM02SC`、0.1 冻结二进制与 golden vectors 的前提下，
  建立了可审计的编译单元导出表与两级可见性控制（`private` 强制隐藏、`--require-pub`
  强制显式导出）；跨模块违规定位沿用 `file:line:column`，与 ARCH-003 §12.2 诊断体系
  一致。
* **成本。** Parser / AST / `merge_ast` / sema / CLI 均需增加小型兼容路径与相应单测、
  集成测试；`--require-pub` 需要文档说明其 opt-in 治理语义；导出表须在所有引用路径
  （函数调用、类型引用）保持一致，避免漏检。
* **风险与缓解。** 风险一：软关键字误伤既有名为 `pub` / `private` 的标识符——通过仅在
  顶层声明前缀按位置识别规避，并纳入 Parser 回归测试。风险二：默认兼容模式难以暴露
  遗漏标注——由 `--require-pub` 在库侧按需开启缓解。风险三：诊断文本漂移——既有文案
  一字不改，新增文案只出现在可见性违规新路径，并以 golden vectors 与诊断快照测试锁定。
* **非目标。** 不改变 `pilot ready / production blocked` 门禁（ADR-034 D9），不合并
  `lbm-capval` 原型，不修改 ADR-005 的 `LOOP.BOUND` 或 ADR-034 Stage A 规则，不引入
  `use` / `as` 命名空间与别名导入。

## Verification Checklist

1. **解析（Parser / AST）。** `pub` / `private` 可前置修饰 `fn`、`type`、`struct`、
   `enum`；`struct` / `enum` 仍归一化到 `TypeDecl`，`visibility` 默认 `Inherited`；
   既有标识符 `pub` / `private` 在非前缀位置仍可解析；无新 `Keyword` 变体需求与无语法
   错误文案变化。
2. **语义（Sema）。** 显式 `private` 的 `fn` / `type` 跨模块引用报 `K201` 并带
   `file:line:column` 与声明处 `related`；同模块引用合法；显式 `pub` 跨模块引用合法；
   默认模式未标注跨模块引用合法；交叉验证 `declared_types` 与 `Expr::Call` 均经过导出表
   判定，而非绕过表直接读扁平映射。
3. **链接（Linking）。** `merge_ast` 为每个顶层声明记录正确 `owner_module` 与
   `SourceId`；导出表按 `Loader::order` 确定性构建，重复构建结果一致；`source_hash`
   不变；跨模块同名 `fn` / `type` 仍报既有 `K201`（`duplicate function` /
   `duplicate declaration of type`）；导入 `budget` 拒绝与 `MAX_MODULES` 等上限不变。
4. **CLI。** `--require-pub` 默认关闭；开启后跨模块引用 `Inherited` / `Private` 报
   `K201`，`Pub` 通过，同模块引用不受影响；help 文本列出该开关；文本与 JSON 诊断均含
   `file:line:column`。
5. **治理断言。** `tests/suite/tests/governance.rs` 中与 ADR-028（0.1 module format 不
   变）、ADR-034 D9（TCB crates / fuzz targets / 门禁快照）相关的既有断言保持通过且
   无需修改；ARCH-003 §13.3 CI Gate（`cargo fmt --check`、`cargo clippy --workspace
   --all-targets -- -D warnings`、`cargo test --workspace`、LBM 0.1 Conformance、
   Fuzz 冒烟、Binary Determinism、禁止新增未经批准 `unsafe`、禁止循环依赖）全部通过。
6. **Golden vectors 零漂移。** `tests/vectors/knotlang-0.2.json` 的
   `module_hash`、`semantic_contract_hash`、`outputs_digest`、`evidence_digest` 全部
   不变；0.1 pinned fixtures 与 `examples/knotlang/03-multi-module/` 等既有冻结输入
   在未标注、默认模式下编译产物与诊断逐字节一致。
