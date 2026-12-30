# KnotLang + LBM Unified Rust Architecture Specification v0.3

**Document ID:** KNOT-LBM-ARCH-003  
**Version:** 0.3  
**Status:** Architecture Baseline  
**Implementation Language:** Rust  
**Target Protocol:** LBM 0.1  
**Future Compatibility:** LBM 0.2+  
**Date:** 2026-12-30

---

# 0. 规范约束与术语

## 0.1 规范级别

本文使用以下规范词汇：

- **MUST**：强制要求，不得违反。
- **MUST NOT**：禁止事项。
- **SHOULD**：强烈建议，除非有经过评审的充分理由。
- **MAY**：可选能力。
- **DEFERRED**：暂不进入当前版本实现范围。

所有 MUST / MUST NOT 条款均属于工程验收依据。

## 0.2 核心架构原则

KnotLang 与 LBM 采用统一 Rust 工程体系，但不是同一个语义系统。

必须严格区分四个层次：

| 层次 | 名称 | 核心职责 |
|---|---|---|
| L1 | KnotLang | 面向开发者和 AI 的高级语言 |
| L2 | KSIR | 三源语义及其关系的形式化表达 |
| L3 | BSIR | 类型化、可执行的程序中间表示 |
| L4 | LBM | 可编码、可验证、可签名、可执行的程序协议 |

标准编译路径：

`KnotLang Source → AST → KSIR → Harmony Sema → BSIR → LBM Binary`

必须遵守：

1. KnotLang 不得直接绕过 KSIR 生成 BSIR。
2. KSIR 不得与 BSIR 合并。
3. LBM 不得承担 KnotLang 全部高级语义。
4. BSIR 不得承载无法执行或无法验证的描述性语义。
5. 语义验证失败时，不得生成可执行 LBM 产物。
6. Rust 是统一实现语言，不意味着各层必须共享内部数据结构。
7. 所有跨层转换必须存在显式接口和可测试的转换规则。

---

# 1. 项目目标与边界

## 1.1 项目目标

构建一套 AI 原生、安全优先、语义可验证的编程语言与执行体系。

系统应具备：

- AI 可生成的结构化源代码。
- 明确的物、象、义语义模型。
- 静态类型检查。
- 三源关系验证。
- 显式 Effect 和 Capability 控制。
- 确定性编译和规范化编码。
- 独立验证与安全执行。
- 可追溯的执行证据。
- 面向未来的多后端能力。

## 1.2 非目标

v0.3 不要求：

- 替代 Zig、Rust 或其他通用系统语言。
- 重新实现 LBM 0.1 已有的二进制协议。
- 重新实现 LBM 现有 Verifier 和 Interpreter。
- 引入第二套生产执行引擎。
- 实现完整的形式化定理证明系统。
- 实现分布式共识或区块链网络。
- 实现通用 AI Agent 平台。
- 将自然语言直接解释为可信执行指令。

## 1.3 关键架构决策

| ID | 决策 | 约束 |
|---|---|---|
| ADR-001 | 统一使用 Rust | 核心工程不得引入 MoonBit 作为必需依赖 |
| ADR-002 | KSIR 独立存在 | 不得以 BSIR 替代 KSIR |
| ADR-003 | LBM 0.1 作为首个目标后端 | 不得破坏现有 ABI |
| ADR-004 | Rust Interpreter 为生产执行引擎 | 不得在 v0.3 引入第二套生产执行语义 |
| ADR-005 | 编译与验证分离 | 编译器输出不自动等于可信产物 |
| ADR-006 | 显式 Capability | 不得依赖隐式权限推断执行外部副作用 |
| ADR-007 | 确定性构建 | 相同规范输入必须产生相同规范化输出 |
| ADR-008 | 三源关系显式化 | 物象、象义、物义必须能够被独立表达和检查 |

---

# 2. 总体系统架构

## 2.1 系统结构

```text
                    AI / Human Developer
                             |
                             v
                       KnotLang Source
                             |
                             v
                    +------------------+
                    | KnotLang Frontend|
                    | Lexer / Parser   |
                    | AST / Resolver   |
                    +------------------+
                             |
                             v
                    +------------------+
                    | KnotLang Type    |
                    | System           |
                    +------------------+
                             |
                             v
                    +------------------+
                    | KSIR             |
                    | Semantic Graph   |
                    +------------------+
                             |
                             v
                    +------------------+
                    | Harmony Sema     |
                    | 物象 / 象义 / 物义|
                    +------------------+
                             |
                             v
                    +------------------+
                    | KSIR Lowering    |
                    +------------------+
                             |
                             v
                    +------------------+
                    | LBM BSIR         |
                    +------------------+
                             |
                             v
                    +------------------+
                    | LBM Verifier     |
                    +------------------+
                             |
                    +--------+---------+
                    |                  |
                    v                  v
               Rejected             Verified
                                       |
                                       v
                               LBM Interpreter
                                       |
                                       v
                               Execution Evidence
```

## 2.2 编译阶段

编译器必须采用明确的阶段划分：

| 阶段 | 输入 | 输出 | 失败条件 |
|---|---|---|---|
| Lexing | Source | Tokens | 词法错误 |
| Parsing | Tokens | AST | 语法错误 |
| Resolution | AST | Resolved AST | 名称解析失败 |
| Type Checking | Resolved AST | Typed AST | 类型错误 |
| KSIR Construction | Typed AST | KSIR | 语义结构不完整 |
| Harmony Sema | KSIR | Verified KSIR | 三源关系不成立 |
| Lowering | Verified KSIR | BSIR | 无法映射为目标执行语义 |
| LBM Encoding | BSIR | LBM Binary | 编码或规范化失败 |
| Independent Verification | LBM Binary | Verification Result | LBM 规则验证失败 |

任何阶段失败，都必须终止后续依赖阶段。

编译器不得通过自动补全缺失语义、自动扩大权限或忽略验证错误来生成可执行产物。

---

# 3. Rust Workspace 工程结构

## 3.1 总体目录

在现有 LBM 仓库中增加 KnotLang 工程，不重构现有 LBM 核心目录。

```text
lbm/
├── Cargo.toml
├── crates/
│   ├── lbm-core/
│   ├── lbm-types/
│   ├── lbm-ir/
│   ├── lbm-opcode/
│   ├── lbm-binary/
│   ├── lbm-parser/
│   ├── lbm-encoder/
│   ├── lbm-canonical/
│   ├── lbm-hash/
│   ├── lbm-verifier/
│   ├── lbm-effects/
│   ├── lbm-resource/
│   ├── lbm-interpreter/
│   ├── lbm-runtime/
│   ├── lbm-capability/
│   ├── lbm-evidence/
│   └── ... existing crates
│
├── knotlang/
│   ├── knot-lexer/
│   ├── knot-parser/
│   ├── knot-ast/
│   ├── knot-source/
│   ├── knot-diagnostics/
│   ├── knot-resolver/
│   ├── knot-types/
│   ├── knot-sema/
│   ├── knot-material/
│   ├── knot-symbol/
│   ├── knot-meaning/
│   ├── knot-harmony/
│   ├── knot-ksir/
│   ├── knot-lowering/
│   ├── knot-compiler/
│   └── knot-cli/
│
├── shared/
│   ├── semantic-schema/
│   ├── source-map/
│   ├── test-fixtures/
│   └── diagnostics/
│
├── specs/
│   ├── knotlang/
│   ├── ksir/
│   ├── harmony/
│   └── lbm/
│
├── tests/
│   ├── frontend/
│   ├── types/
│   ├── semantic/
│   ├── lowering/
│   ├── conformance/
│   └── integration/
│
└── tools/
    ├── corpus/
    └── scripts/
```

## 3.2 Crate 职责约束

| Crate | 唯一职责 |
|---|---|
| knot-lexer | 源代码词法分析 |
| knot-parser | 语法解析 |
| knot-ast | AST 数据结构 |
| knot-source | Source File、Span、Source ID |
| knot-diagnostics | 编译诊断和错误报告 |
| knot-resolver | 符号及模块解析 |
| knot-types | 类型系统及类型检查基础 |
| knot-sema | 高级语义分析调度 |
| knot-material | 物域建模 |
| knot-symbol | 象域建模 |
| knot-meaning | 义域建模 |
| knot-harmony | 三源关系与约束验证 |
| knot-ksir | KSIR 数据结构及稳定接口 |
| knot-lowering | KSIR 到 BSIR 的转换 |
| knot-compiler | 编译流程编排 |
| knot-cli | 命令行接口 |

每个 crate 必须有明确的 public API。

不得通过跨 crate 直接访问内部模块来绕过接口。

## 3.3 依赖方向

允许：

```text
knot-cli
  ↓
knot-compiler
  ↓
knot-parser / knot-resolver / knot-types / knot-sema
  ↓
knot-ksir / knot-harmony
  ↓
knot-lowering
  ↓
lbm-ir / lbm-types / lbm-encoder
```

禁止：

```text
lbm-interpreter → knotlang
lbm-verifier    → knotlang
lbm-binary      → knotlang
knot-ast        → lbm-interpreter
knot-material   → knot-cli
```

LBM 的底层实现不得依赖 KnotLang。

这样才能保证 LBM 是独立的可执行协议，而不是 KnotLang 的私有运行时。

---

# 4. KnotLang Frontend 规范

## 4.1 Lexer

Lexer 必须支持：

- 标识符。
- 关键字。
- 数值字面量。
- 字符串。
- 布尔值。
- 注释。
- 运算符。
- 类型标记。
- 结构化语义声明。
- Source Span。

Token 必须携带源位置：

```rust
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}
```

```rust
pub struct Span {
    pub source_id: SourceId,
    pub start: u32,
    pub end: u32,
}
```

不得将源位置丢失到 AST 或诊断阶段。

## 4.2 Parser

Parser 必须：

1. 生成稳定 AST。
2. 保留必要的源代码位置信息。
3. 对可恢复语法错误提供诊断。
4. 不在 Parser 中执行语义判断。
5. 不在 Parser 中生成 LBM 指令。

Parser 只负责语法结构，不负责三源关系验证。

## 4.3 AST

AST 是源代码语法结构，不是 KSIR。

核心结构建议：

```rust
pub struct Module {
    pub id: ModuleId,
    pub items: Vec<Item>,
    pub span: Span,
}

pub enum Item {
    Function(FunctionDecl),
    Type(TypeDecl),
    Material(MaterialDecl),
    Symbol(SymbolDecl),
    Meaning(MeaningDecl),
    Harmony(HarmonyDecl),
    Import(ImportDecl),
}
```

AST 必须支持：

- 函数定义。
- 类型定义。
- 物域声明。
- 象域声明。
- 义域声明。
- 三源关系声明。
- Effect 声明。
- Capability 声明。
- 模块导入。

具体语法可在 KnotLang Language Specification v0.1 中进一步冻结。

---

# 5. KnotLang 类型系统

## 5.1 设计原则

类型系统必须支持传统编程语言的数据类型，同时为三源语义提供类型化表达。

不能把三源概念仅仅实现成三个普通的字符串标签。

## 5.2 基础类型

第一阶段至少支持：

```rust
pub enum PrimitiveType {
    Unit,
    Bool,
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
    String,
    Bytes,
}
```

## 5.3 复合类型

```rust
pub enum Type {
    Primitive(PrimitiveType),
    Tuple(Vec<Type>),
    Array(Box<Type>, usize),
    Vector(Box<Type>),
    Struct(StructType),
    Enum(EnumType),
    Option(Box<Type>),
    Result(Box<Type>, Box<Type>),
    Function(FunctionType),
    Reference(Box<Type>),
    Capability(CapabilityType),
    Semantic(SemanticType),
}
```

## 5.4 三源类型

三源类型是语义类型，不得与底层存储类型混为一谈。

```rust
pub enum SemanticDomain {
    Material,
    Symbol,
    Meaning,
}

pub struct SemanticType {
    pub domain: SemanticDomain,
    pub type_id: SemanticTypeId,
}
```

三源类型必须具有明确的定义、身份和类型规则。

## 5.5 类型检查规则

必须检查：

- 类型一致性。
- 函数参数及返回值。
- 结构体字段。
- 枚举分支。
- 泛型参数（如当前实现阶段支持）。
- Effect 兼容性。
- Capability 使用约束。
- 三源关系的类型兼容性。

禁止以隐式类型转换掩盖三源不匹配。

---

# 6. KSIR：Knot Semantic Intermediate Representation

## 6.1 KSIR 定位

KSIR 是 KnotLang 的核心语义中间表示。

它负责描述：

1. 物：现实对象、资源、状态和可观察属性。
2. 象：对象的表征、符号、模型、状态映射和结构。
3. 义：目标、意图、约束、价值判断和赋义关系。
4. 合恰：三源之间关系成立的条件及验证结果。

KSIR 不负责直接执行机器指令。

## 6.2 三源基本模型

```text
                    KSIR
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
       Material     Symbol      Meaning
          |           |           |
          +-----------+-----------+
                      |
                      v
                 Harmony Graph
                      |
                      v
               Harmony Constraints
```

三源不是简单的三层继承结构。

物、象、义是三个具有独立身份的语义域，可以独立存在，也可以建立关联。

## 6.3 核心数据结构

```rust
pub struct KsirModule {
    pub header: KsirHeader,
    pub materials: Vec<MaterialNode>,
    pub symbols: Vec<SymbolNode>,
    pub meanings: Vec<MeaningNode>,
    pub relations: Vec<HarmonyRelation>,
    pub constraints: Vec<HarmonyConstraint>,
    pub functions: Vec<KsirFunction>,
}
```

## 6.4 MaterialNode

物域必须表达客观对象、物理资源或可操作状态。

```rust
pub struct MaterialNode {
    pub id: NodeId,
    pub type_id: SemanticTypeId,
    pub properties: Vec<MaterialProperty>,
    pub state: MaterialState,
    pub provenance: Option<Provenance>,
}
```

```rust
pub struct MaterialProperty {
    pub property_id: PropertyId,
    pub value_type: Type,
    pub mutability: Mutability,
}
```

物域约束：

- 物的属性必须有类型。
- 可变状态必须明确声明。
- 外部资源必须明确其来源。
- 不得将纯描述性文本视为已经验证的客观事实。
- 对外部世界的读取和修改必须通过明确的 Effect 和 Capability。

## 6.5 SymbolNode

象域表达对物或其他信息的表征。

```rust
pub struct SymbolNode {
    pub id: NodeId,
    pub type_id: SemanticTypeId,
    pub representation: RepresentationKind,
    pub source: Option<NodeId>,
    pub properties: Vec<SymbolProperty>,
}
```

```rust
pub enum RepresentationKind {
    Scalar,
    Vector,
    Matrix,
    Tensor,
    Graph,
    Text,
    Image,
    Audio,
    StructuredData,
    Custom(String),
}
```

象域约束：

- 象必须明确其表征类型。
- 象与物之间的映射必须显式声明。
- 映射不得自动等价于真实世界事实。
- 映射必须能够被追踪和检查。

## 6.6 MeaningNode

义域表达意图、目标、解释、约束及其赋义关系。

```rust
pub struct MeaningNode {
    pub id: NodeId,
    pub type_id: SemanticTypeId,
    pub intent: Intent,
    pub conditions: Vec<MeaningCondition>,
    pub authority: MeaningAuthority,
    pub evidence_policy: EvidencePolicy,
}
```

```rust
pub struct Intent {
    pub goal: Goal,
    pub scope: IntentScope,
    pub priority: Priority,
}
```

```rust
pub enum MeaningAuthority {
    Declared,
    Derived,
    Authorized,
    Verified,
}
```

义域约束：

- 意图必须具有明确作用范围。
- 义不得自动等价于事实。
- 赋义者和授权来源必须能够追踪。
- 由 AI 推导的意义不得自动升级为授权意义。
- 义的成立必须依据明确条件和证据策略。

特别规定：

**MeaningAuthority::Verified 不得由编译器根据自然语言描述直接赋值。**

只有通过规定的验证流程后，才可以形成对应的验证记录。

## 6.7 HarmonyRelation

HarmonyRelation 表示三源之间的关联。

```rust
pub enum HarmonyRelationKind {
    MaterialSymbol,
    SymbolMeaning,
    MaterialMeaning,
    CrossSource,
}
```

```rust
pub struct HarmonyRelation {
    pub id: RelationId,
    pub source: NodeId,
    pub target: NodeId,
    pub kind: HarmonyRelationKind,
    pub mapping: MappingDefinition,
    pub constraints: Vec<ConstraintId>,
}
```

必须支持：

| 关系 | 语义 | 检查目标 |
|---|---|---|
| 物象 | 物与其表征之间的关系 | 表征是否具有明确来源和映射规则 |
| 象义 | 表征与意义之间的关系 | 赋义是否符合定义的条件 |
| 物义 | 物与意图之间的关系 | 意图是否适用于该对象及其状态 |
| 跨源 | 多个语义节点之间的关系 | 关系组合是否满足整体约束 |

关系类型必须与关系验证规则分离。

不能因为声明了关系，就认为关系已经成立。

---

# 7. Harmony Sema：三源合恰验证引擎

## 7.1 核心职责

Harmony Sema 是 KSIR 的语义验证层。

它必须回答：

- 物是否具有合法的属性和状态？
- 象是否具有合法的表征来源？
- 义是否具有明确的赋义依据？
- 物象关系是否成立？
- 象义关系是否成立？
- 物义关系是否成立？
- 多个关系组合后是否仍然成立？

## 7.2 验证模型

```rust
pub enum HarmonyCheck {
    MaterialValidity,
    SymbolValidity,
    MeaningValidity,
    MaterialSymbolConsistency,
    SymbolMeaningConsistency,
    MaterialMeaningConsistency,
    GlobalHarmonyConsistency,
}
```

```rust
pub struct HarmonyResult {
    pub passed: bool,
    pub diagnostics: Vec<HarmonyDiagnostic>,
    pub evidence: Vec<HarmonyEvidence>,
}
```

## 7.3 验证规则

### H1：物域合法性

物节点必须具有有效类型、合法属性和明确状态定义。

### H2：象域合法性

象节点必须具有合法表征类型，且其来源声明必须符合对应规则。

### H3：义域合法性

义节点必须具有合法的目标、作用范围和依据声明。

### H4：物象一致性

如果象声明映射到物，则必须具有可检查的映射定义。

### H5：象义一致性

如果义依赖象，则必须具有可检查的赋义条件。

### H6：物义一致性

如果意图作用于物，则必须检查意图范围、物状态及相应约束。

### H7：整体合恰

所有强制关系必须满足其约束。

## 7.4 三种验证状态

```rust
pub enum HarmonyStatus {
    Valid,
    Invalid,
    Undetermined,
}
```

语义：

- Valid：在当前验证规则和证据范围内成立。
- Invalid：存在明确违反规则的情况。
- Undetermined：缺乏足够信息，无法判定。

不得把 Undetermined 自动转换为 Valid。

## 7.5 重要限制

v0.3 的 Harmony Sema 属于可执行规则验证系统，不是完整的哲学意义证明系统，也不是完整的现实世界真理判定系统。

对于无法静态判定的外部事实：

- 必须保留 Undetermined。
- 可以生成运行时检查要求。
- 必须明确所需 Capability。
- 不得伪造静态证明。

---

# 8. KSIR → BSIR Lowering

## 8.1 转换原则

KSIR 表达语义关系。

BSIR 表达可以进入 LBM 执行模型的程序结构。

因此 Lowering 必须将高级语义映射为：

- 类型。
- 函数。
- 指令。
- 控制流。
- Effect。
- Capability。
- Resource Budget。
- 必要的 Contract 和 Evidence Metadata。

## 8.2 Lowering 接口

```rust
pub struct LoweringContext {
    pub target: TargetVersion,
    pub type_map: TypeMap,
    pub capability_policy: CapabilityPolicy,
    pub resource_policy: ResourcePolicy,
}
```

```rust
pub struct LoweringResult {
    pub module: lbm_ir::Module,
    pub metadata: LoweringMetadata,
}
```

```rust
pub fn lower_ksir(
    module: &KsirModule,
    context: &LoweringContext,
) -> Result<LoweringResult, LoweringError>;
```

## 8.3 转换规则

| KSIR 内容 | BSIR 对应内容 |
|---|---|
| Material 类型 | LBM Type |
| Symbol 类型 | LBM Type |
| Meaning 类型 | LBM Type / Contract Metadata |
| KSIR Function | BSIR Function |
| KSIR 控制流 | BSIR BasicBlock / Terminator |
| 外部资源访问 | Effect |
| 授权操作 | Capability |
| 资源限制 | ResourceBudget |
| 可执行约束 | Contract / Verifier-compatible structure |
| 语义追踪信息 | Evidence Metadata |

## 8.4 不可转换规则

以下情况必须拒绝 Lowering：

1. KSIR 中存在未解决的强制 Harmony 约束。
2. 义域要求某种授权，但没有对应 Capability。
3. 某个操作无法映射到目标 BSIR 指令或明确的运行时接口。
4. 类型无法安全映射。
5. 资源预算无法满足目标执行要求。
6. 需要的运行时检查没有明确实现。
7. 目标 LBM ABI 不支持所需结构。

不得将不支持的语义静默降级成普通数据或注释。

## 8.5 语义保真要求

Lowering 必须建立语义保真检查。

```rust
pub struct LoweringMetadata {
    pub source_module_hash: Hash,
    pub ksir_hash: Hash,
    pub target_abi: AbiVersion,
    pub semantic_mapping: Vec<SemanticMapping>,
}
```

每个重要 KSIR 节点和约束必须能够关联到对应的 BSIR 表达或显式的非执行元数据。

对于无法保留的语义，必须报告，不得隐式丢弃。

---

# 9. LBM Backend 集成规范

## 9.1 复用现有 LBM

KnotLang 不得重新实现 LBM 现有基础设施。

必须优先复用：

- lbm-ir
- lbm-types
- lbm-opcode
- lbm-binary
- lbm-encoder
- lbm-canonical
- lbm-hash
- lbm-verifier
- lbm-effects
- lbm-resource
- lbm-interpreter
- lbm-runtime
- lbm-capability
- lbm-evidence

具体 crate 名称及 API 以现有仓库实际实现为准。

## 9.2 ABI 约束

v0.3 首选目标：

**LBM 0.1 / Magic LBM0 / ABI 1**

必须：

- 保持现有 0.1 Binary Layout。
- 保持现有 Opcode 语义。
- 保持现有 Canonicalization 规则。
- 保持现有 Hash 计算规则。
- 保持现有 Verifier 的规范行为。
- 不得为了支持 KnotLang 而修改冻结协议。

如果需要新能力，必须先形成明确的 LBM 0.2 规范提案。

## 9.3 Capability

所有外部副作用必须明确授权。

例如：

- 文件访问。
- 网络访问。
- 资产转移。
- 数据库写入。
- 外部 Agent 调用。
- 系统资源操作。

KnotLang 不能通过自然语言意图直接获得 Capability。

Capability 必须由明确的授权流程提供。

## 9.4 执行引擎

v0.3 生产执行路径：

```text
KnotLang
   ↓
KSIR
   ↓
BSIR
   ↓
LBM Binary
   ↓
LBM Verifier
   ↓
LBM Interpreter
```

Verifier 未通过时，Runtime 不得执行。

---

# 10. 编译器统一接口

## 10.1 Compiler API

```rust
pub struct CompilerConfig {
    pub target: TargetVersion,
    pub optimization: OptimizationLevel,
    pub verify_harmony: bool,
    pub verify_lbm: bool,
    pub emit_debug_info: bool,
}
```

```rust
pub struct CompilationArtifact {
    pub binary: Vec<u8>,
    pub source_hash: Hash,
    pub ksir_hash: Hash,
    pub binary_hash: Hash,
    pub diagnostics: Vec<Diagnostic>,
    pub evidence_metadata: EvidenceMetadata,
}
```

```rust
pub fn compile(
    source: &str,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError>;
```

## 10.2 编译结果状态

```rust
pub enum CompilationStatus {
    Success,
    Failed,
}
```

不允许存在“有错误但仍然成功生成可执行产物”的模糊状态。

未来可增加仅供编辑器使用的 Partial Compilation，但不得将其标记为可信执行产物。

## 10.3 CLI

第一阶段至少实现：

```bash
knot check <file>
knot build <file>
knot explain <file>
knot inspect <file>
knot verify <file>
knot run <file>
```

命令定义：

| 命令 | 职责 |
|---|---|
| check | 语法、类型及三源语义检查 |
| build | 编译并生成 LBM Binary |
| explain | 解释编译诊断和语义关系 |
| inspect | 检查 KSIR / BSIR / Binary |
| verify | 独立调用 LBM Verifier |
| run | 仅运行验证通过的 LBM |

`run` 必须先执行或确认有效的 LBM 验证结果。

---

# 11. 确定性与安全要求

## 11.1 确定性

相同的：

- KnotLang Source。
- 编译器版本。
- 编译配置。
- 目标 ABI。
- 依赖版本。

必须产生相同的规范化 LBM Binary。

如果源代码包含不确定性来源，必须将其明确化，或在构建环境中排除。

## 11.2 不可信输入

所有外部输入均视为不可信：

- AI 生成的源代码。
- 外部导入模块。
- LBM Binary。
- 用户提供的语义声明。
- 运行时数据。
- 外部 Agent 返回值。

必须执行边界检查、类型检查、资源限制和权限验证。

## 11.3 禁止行为

系统 MUST NOT：

1. 在 Harmony 验证失败后生成可执行产物。
2. 在 LBM 验证失败后执行程序。
3. 自动扩大 Capability。
4. 把自然语言意图直接视为授权。
5. 把 Undetermined 当作 Valid。
6. 静默丢弃语义约束。
7. 静默修改 LBM 0.1 ABI。
8. 通过编译器内部状态绕过独立 Verifier。
9. 将编译成功等同于现实世界行为安全。
10. 将 Rust 内存安全等同于业务语义安全。

---

# 12. 错误与诊断体系

## 12.1 错误分类

```rust
pub enum DiagnosticCategory {
    Lexical,
    Syntax,
    Resolution,
    Type,
    Material,
    Symbol,
    Meaning,
    Harmony,
    Lowering,
    Encoding,
    Verification,
    Runtime,
}
```

## 12.2 Diagnostic

```rust
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub category: DiagnosticCategory,
    pub message: String,
    pub span: Option<Span>,
    pub related: Vec<RelatedDiagnostic>,
    pub help: Option<String>,
}
```

每个错误必须具备稳定错误码。

例如：

| 错误码 | 含义 |
|---|---|
| K001 | 词法错误 |
| K101 | 语法错误 |
| K201 | 名称解析失败 |
| K301 | 类型不匹配 |
| K401 | 物域定义不完整 |
| K501 | 象域映射不完整 |
| K601 | 义域授权缺失 |
| K701 | 物象关系不成立 |
| K702 | 象义关系不成立 |
| K703 | 物义关系不成立 |
| K704 | 整体合恰失败 |
| K801 | Lowering 失败 |
| K901 | LBM 编码失败 |
| K1001 | LBM 验证失败 |

错误码一旦公开发布，不得随意改变其含义。

---

# 13. 测试体系与质量门禁

## 13.1 测试分层

必须建立以下测试：

| 测试类别 | 验证内容 |
|---|---|
| Unit Tests | 单个 crate 的局部行为 |
| Parser Tests | 语法解析正确性 |
| Type Tests | 类型规则 |
| KSIR Tests | 语义 IR 结构 |
| Harmony Tests | 三源关系 |
| Lowering Tests | KSIR 到 BSIR |
| LBM Conformance | LBM 协议兼容 |
| Differential Tests | 多实现行为一致性 |
| Fuzz Tests | 不可信输入鲁棒性 |
| Security Tests | 权限和资源边界 |
| Integration Tests | 全链路编译与执行 |

## 13.2 核心测试案例

至少建立以下测试族：

### T1：合法三源程序

物、象、义均合法，所有强制关系成立。

预期：通过 Harmony Sema。

### T2：物象映射错误

象声明映射到物，但映射类型不兼容。

预期：K701。

### T3：象义赋义错误

义依赖某个象，但没有符合规则的赋义条件。

预期：K702。

### T4：物义冲突

义要求对物执行操作，但物状态不满足约束。

预期：K703 或 Undetermined，依据规则定义。

### T5：Capability 缺失

程序要求外部副作用，但没有对应授权。

预期：拒绝 Lowering 或 LBM Verification。

### T6：未决语义

某个关系依赖运行时外部事实。

预期：Undetermined；必须存在明确的运行时检查策略，否则拒绝 Lowering。

### T7：LBM 0.1 兼容

KnotLang 编译产物通过现有 LBM 0.1 Verifier。

预期：通过。

### T8：确定性构建

相同输入和环境重复构建。

预期：规范化 Binary Hash 一致。

## 13.3 CI Gate

合并主分支必须满足：

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- 关键语义测试全部通过。
- LBM 0.1 Conformance 测试通过。
- Fuzz 冒烟测试通过。
- Binary Determinism 测试通过。
- 禁止新增未经批准的 unsafe 代码。
- 禁止出现循环依赖。

---

# 14. 版本兼容与演进

## 14.1 KnotLang 版本

KnotLang 语言版本与编译器版本分开管理。

```text
Language Version: 0.x
Compiler Version: 0.x
KSIR Version: 0.x
Target LBM ABI: 1
```

## 14.2 KSIR 版本

KSIR 必须有独立版本号。

任何影响以下内容的变更都必须升级相应版本：

- 节点结构。
- 关系类型。
- 约束语义。
- 类型映射。
- Canonicalization。
- Hash 计算。

## 14.3 LBM 兼容策略

v0.3 不修改 LBM 0.1 规范。

未来如果需要表达新的三源语义验证合同，应通过 LBM 0.2 Semantic Contract 扩展完成。

LBM 0.2 CapVal 原型继续独立管理，不得默认并入 LBM 0.1 正式生产路径。

## 14.4 多后端

未来允许：

- LBM Binary。
- WASM。
- Zig Native Backend。
- 其他经过规范定义的目标。

但所有后端必须共享同一套 KSIR 语义规则。

不同后端不得自行定义互相冲突的三源语义。

---

# 15. 开发阶段与交付要求

## Phase 0：工程基线

目标：

- 审查现有 Cargo Workspace。
- 确定 crate 依赖边界。
- 建立 KnotLang Workspace members。
- 建立 CI 基础门禁。

交付：

- Workspace Architecture。
- Crate Dependency Graph。
- ADR Register。
- CI Workflow。

验收：

- 现有 LBM 测试不回归。
- 新增 KnotLang crate 可以独立编译。
- 不产生循环依赖。

## Phase 1：Frontend

目标：

- Lexer。
- Parser。
- AST。
- Diagnostics。
- Source Mapping。

交付：

- KnotLang Lexer。
- KnotLang Parser。
- AST Schema。
- Parser Test Corpus。

验收：

- 能够解析最小 KnotLang 程序。
- 语法错误具备准确 Span。
- 不依赖 LBM Runtime。

## Phase 2：Type System

目标：

- 基础类型。
- 复合类型。
- 函数类型。
- 三源类型。
- 类型检查。

验收：

- 类型错误可以稳定复现。
- 不允许隐式类型规则绕过检查。

## Phase 3：KSIR

目标：

- MaterialNode。
- SymbolNode。
- MeaningNode。
- HarmonyRelation。
- HarmonyConstraint。
- KSIR Canonicalization。

验收：

- 三源结构可以完整表达。
- 语义节点有稳定身份。
- KSIR 可序列化、可反序列化。
- 相同 KSIR 输入产生相同规范化 Hash。

## Phase 4：Harmony Sema

目标：

- 物域检查。
- 象域检查。
- 义域检查。
- 物象关系检查。
- 象义关系检查。
- 物义关系检查。
- 整体合恰检查。

验收：

- 所有核心测试族通过。
- Undetermined 不会被自动转换为 Valid。
- 每个失败结果都有诊断和定位信息。

## Phase 5：LBM Lowering

目标：

- KSIR → BSIR。
- 类型映射。
- Effect 映射。
- Capability 映射。
- Resource Budget 映射。

验收：

- 能编译最小合法程序。
- 语义不兼容时拒绝生成。
- 不修改 LBM 0.1 ABI。

## Phase 6：Full Pipeline

目标：

- CLI。
- LBM Encoding。
- LBM Verification。
- Runtime Execution。
- Execution Evidence。

验收：

```text
Source
  → AST
  → KSIR
  → Harmony Sema
  → BSIR
  → LBM Binary
  → Verifier
  → Interpreter
  → Evidence
```

全链路成功运行。

---

# 16. 工程验收总标准

v0.3 不以代码量或 crate 数量作为完成标准。

必须同时满足：

1. KnotLang 具备独立 Frontend。
2. KSIR 是独立、明确、可测试的语义 IR。
3. 三源关系具备明确的数据结构和验证规则。
4. Harmony Sema 能够识别 Valid、Invalid、Undetermined。
5. KSIR 能够安全 Lowering 到 BSIR。
6. LBM 0.1 ABI 保持兼容。
7. LBM Verifier 独立验证编译产物。
8. 未验证产物不得进入生产执行。
9. 关键构建具备确定性。
10. 所有核心语义规则具备测试。
11. 编译错误和语义错误具备稳定诊断码。
12. 工程具备完整 CI 质量门禁。

---

# 17. 最终架构原则

KnotLang 不是 Rust 的语法封装。

KSIR 不是 BSIR 的另一种命名。

LBM 不是 KnotLang 的私有运行时。

三者必须形成明确的分工：

- KnotLang：表达程序和意图。
- KSIR：表达物、象、义及其关系。
- Harmony Sema：验证三源关系是否满足规则。
- BSIR：表达可执行的类型化程序。
- LBM：提供规范化、可验证的程序载体。
- Verifier：独立检查执行前置条件。
- Runtime：在授权和资源边界内执行。

最终目标不是让 AI 更快生成代码，而是让 AI 生成的程序能够被结构化表达、静态验证、独立复核、受控执行和持续追溯。

**工程总原则：语义先于执行，约束先于授权，验证先于运行，证据先于信任。**
