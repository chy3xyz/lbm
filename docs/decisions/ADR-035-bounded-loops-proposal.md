# ADR-035: KnotLang 有界循环与可变局部状态提案（proposed / NOT ADOPTED）

Status: proposed / NOT ADOPTED（本轮不采纳；KnotLang 维持纯函数式规则内核 + 外部宿主驱动帧循环；
0.1 冻结协议、ADR-034 Stage A 与 `pilot ready / production blocked` 门禁均不变）
Snapshot: 2027-01-02
Related: `docs/architecture/KNOT-LBM-ARCH-003.md`（§0.2, §5, §8, §9, §11, §13, §14.2, §14.3）,
`docs/specification/KNOTLANG-0.1.md`（§5.1）,
`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`（§4, §6, §7, §8, §9, §10）,
`docs/specification/VERIFIER-0.1.md`（§3.3, §3.6, §4）,
`docs/specification/RESOURCE-0.1.md`（§2–§4）,
`docs/guide/EXAMPLES.md`, `examples/knotlang/06-snake-kernel/{main.knot,play.py}`,
ADR-005（0.1.1 `LOOP.BOUND`）, ADR-010（确定性 fuel 截止）, ADR-013（生产执行引擎）,
ADR-020（外部安全评审）, ADR-023（72 小时 fuzz 门禁）, ADR-033（capval 语义基线）,
ADR-034（0.2 Semantic Contract Stage A）,
ADR-037（0.2 Stage A 算术溢出 append-only trap）

## Context

ARCH-003 v0.3 在冻结的 LBM 0.1 ABI（`LBM0` / ABI 1）上确立了四层分工：
`KnotLang → AST → KSIR → Harmony Sema → BSIR → LBM Binary`（§0.2），
生产执行路径固定为「独立 Verifier 通过后由 Rust Interpreter 执行」（§9.4、ADR-013）。
0.1 侧由 ADR-005 以 append-only 的 `LOOP.BOUND = 0x0305` 支持 BSIR 层声明式有界循环：
循环头首条指令携带非零 `u64` 界，DFS 回边仅允许指向合法 `LOOP.BOUND` 头，
静态 fuel 上界乘以各 `LOOP.BOUND` 的 checked product（`loop_iteration_multiplier`，溢出则
`STATIC_FUEL_EXCEEDED`），运行时计数超限触发 `TrapCode(4)`（`trap::LOOP_BOUND`）。
这是**计数上界，不是语义终止证明**（`VERIFIER-0.1.md` §4）。

ADR-034 接受的 `LBM02SC` / ABI 2（Stage A）在加法式格式上引入结构化值、
显式 `SEMANTIC_CONTRACT` 段与本地槽，但不改变任何 0.1 二进制、操作码、规范化、哈希、
pinned fixture、golden vector 与门禁状态（ADR-034 D1/D8/D9；`LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` §1）。
Stage A 的关键执行约束包括：

* 指令为栈式无 SSA 基本块形式，`Jump { target }` / `BranchIf { target }` 使用函数内块索引，
  `BranchIf` 为假时落到紧邻的下一块（`block_index + 1`），代码生成必须保证每条可达分支块都满足该契约（§4）。
* 本地槽通过 append-only 的操作码 33 `LOAD_LOCAL` 与 34 `STORE_LOCAL` 实现，
  槽位上限 `MAX_LOCAL_SLOTS = 256`；函数参数与每个 `let` 绑定写入新槽，
  `LOAD_LOCAL` 以自由复制语义压栈；V3 以单调 CFG 不动点传播 `Uninitialized` / `Maybe` /
  `Initialized` 三类抽象槽态，仅当某槽在所有到达路径上以同一类型初始化时才允许 `LOAD_LOCAL`（§4、§6 V3）。
* `ARRAY_SET` 为函数式更新，返回新数组值，不原地修改；结构化值可自由复制（§10 Q1）。
* 静态类型/形状错配由 V3/V4 在执行前拒绝；运行时稳定 trap 为 `SC-T001`–`SC-T007`
  （越界、深度溢出、预算耗尽、类型/形状错配、非法 enum case、除零、`u64` 算术溢出；
  ADR-037 以 append-only 方式追加），以 `TRAPPED(SC-Txxx)` 记录且不产生部分输出（§4、§10 Q2）。
* V8 约束预算不超上限，递归与无界循环仍被拒绝，确定性 fuel-only 为默认（§6 V8、§7）；
  ADR-034 D10 明确将「无独立 `while` 构造、无无界循环」列为非目标。

`examples/knotlang/06-snake-kernel/main.knot` 具体展示了当前分工的代价与收益：
`shift_body` 用 16 条 `array_set` 展开实现 16 格身体平移，`hits_body` 展开 16 项布尔比较；
文件头注释明确指出 KnotLang 仅拥有单次纯可验证转移步骤，帧循环、键盘与渲染由宿主
`examples/knotlang/06-snake-kernel/play.py` 拥有（`docs/guide/EXAMPLES.md` 亦如此说明）。
非规范性的 `lbm-capval` 原型（ADR-030/033）曾探索带 `break`/`continue` 的循环，
但按 ADR-034 D5 与 ARCH-003 §14.3 保持独立管理，不得并入 0.1 生产路径或 Stage A。

本 ADR 评估的问题是：在 KnotLang 语言层与 `LBM02SC` 路径引入「显式有界循环 + 可变局部赋值」
是否应当成为下一阶段规范变更，以及在不采纳的前提下继续维持何种分工与兼容边界。

## Decision

### D1. 本轮明确 NOT ADOPTED

不采纳 KnotLang 层的有界 `for`/`while` 语法、可变局部赋值，也不为此扩展 `LBM02SC` 指令或
验证规则。维持「KnotLang 纯函数式规则内核 + 外部宿主驱动帧循环」分工：
以 `examples/knotlang/06-snake-kernel/main.knot` 为规范范例，单次 `main` 调用是一个纯确定性
状态转移，外部宿主 `play.py` 负责帧循环、输入与呈现，并通过独立 oracle 逐帧复核结果。

### D2. 冻结协议与 Stage A 兼容边界不变

* LBM 0.1（`LBM0` / ABI 1）、ADR-005 的 `LOOP.BOUND` 扩展、0.1 操作码表、规范化、
  哈希、pinned fixtures 与 golden vectors 全部不变；KnotLang 默认目标仍为 `LBM0` / ABI 1，
  `--target lbm02-sc` 仍为显式 opt-in（ADR-034 D1/D7、ARCH-003 §9.2）。
* `LBM02SC` / ABI 2 Stage A 的 V1–V9、V3 不动点规则、操作码 33/34、
  `MAX_LOCAL_SLOTS = 256`、`BranchIf` 落空路径 `block_index + 1`、`ARRAY_SET` 自由复制、
  `SC-T001`–`SC-T007` 与 `EVIDENCE_BINDING` 哈希绑定均不变。
* 递归与无界循环继续被拒绝（§6 V8；KnotLang 侧以 `K301` 等稳定诊断 fail-closed）；
  不合并 `lbm-capval` 原型，不改变 `pilot ready / production blocked` 与 ADR-034 D9 的
  评审/fuzz 门禁断言（ADR-020、ADR-023）。

### D3. 当前表达迭代的合规方式

需要固定规模变换时，仍使用 Stage A 的结构化值 + 展开的函数式表达（如 `06-snake-kernel` 的
`shift_body`、`hits_body`）；需要跨帧/动态次数的迭代时，由宿主按帧重复调用已验证的纯规则内核，
并自行保证输入序、终止条件与可重放性。不得以 `LOOP.BOUND` 的既存性为由在 KnotLang 0.2 路径
隐式放开循环语义。

## Rationale

1. **停机性。** 当前 `LBM02SC` 无循环构造、`CALL` 指令与递归，配合 `BranchIf` 落空路径
   `block_index + 1` 的前向布局，使每次执行的控制流步数由程序结构直接受限，Verifier 接受后
   不存在由回边引入的不确定性。ADR-005 的 `LOOP.BOUND` 已证明「声明计数上界」足以在 0.1
   侧给出静态资源界，但它**不提供终止证明**（`VERIFIER-0.1.md` §4）。把循环提升到 KnotLang
   层后，类型不动点收敛不等于程序终止，必须另行设计带静态上界的循环不变式与终止论证；
   在 Stage A 生产门禁尚未解除前扩大这一证明面收益不足。

2. **确定性哈希。** ARCH-003 §11.1 要求相同源码、编译器版本、配置、目标 ABI 与依赖版本产生
   相同规范化二进制；`LBM02SC` 以 `SHA-256("LBM02SC-VALUE-V0.1" || tagged_bytes)`、
   `SHA-256("LBM02SC-MODULE-V0.1" || canonical_section_bytes)` 与
   `SHA-256("LBM02SC-CONTRACT-V0.1" || canonical_contract_bytes)` 绑定值、模块与契约，
   并由 V9 重算校验（§3、§6 V9）。新增循环/赋值会改变 AST、KSIR、BSIR lowering 与
   canonicalization，按 ARCH-003 §14.2 必须升级 KSIR 版本并重新冻结哈希域，
   直接影响 `ksir_hash`、`semantic_contract_hash`、`module_hash` 与 `evidence_digest`
   的回归基线。

3. **V3 局部槽不动点。** 现有 `Uninitialized` / `Maybe` / `Initialized` 单调不动点是建立在
   「`let` 只向新槽写入一次、槽类型全程不变」之上的：回边/合流处的 `merge_slot` 将
   `Initialized(t)` 与 `Uninitialized` 合并为 `Maybe(t)`，冲突类型直接报 V3 失败。
   可变赋值允许同一槽被多次写入，循环体还会把上一轮的值带回循环头，
   因此必须把槽状态提升为循环不变式，明确强更新（strong update）与条件写入语义，
   并证明不动点在有限格上终止且无 `Maybe` 泄漏到 `LOAD_LOCAL`。这是验证器 TCB 的实质扩张。

4. **fuel / memory 计量。** 0.1 静态估计依赖 `loop_iteration_multiplier` 与
   `STATIC_FUEL_EXCEEDED`（`RESOURCE-0.1.md` §3），0.2 V8 对 `budget.fuel` /
   `budget.memory` 施加 policy 与核心 ceiling（默认 policy `max_fuel = 1_000_000`、
   `max_memory = 1_048_576`），解释器逐指令计费并对结构化操作叠加操作数长度，
   耗尽触发 `SC-T003`（`LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` §7）。`ARRAY_SET` 自由复制
   意味着循环内每次更新都可能产生新数组值，静态上界必须同时覆盖「迭代次数 × 每轮燃料」与
   分配峰值，不能仅靠运行时 fuel 兜底；而纯函数式单步规则内核把内存峰值限制在单次转移内。

5. **差分 oracle 可验证性。** ARCH-003 §13.1 要求 Unit / Parser / Type / KSIR / Harmony /
   Lowering / LBM Conformance / Differential / Fuzz / Security / Integration 全分层测试，
   §13.2 T8 要求确定性构建哈希一致，§13.3 要求 CI Gate 含 conformance、fuzz 冒烟、
   二进制确定性与禁止新增未经批准 `unsafe`。当前 `tests/vectors/knotlang-0.2.json`
   （schema `knot-vectors-0.2/1`）与独立 Rust/Python oracle 对纯函数式逐步转移逐项比对
   `module_hash`、`semantic_contract_hash`、`outputs_digest` 与 `evidence_digest`。
   循环与可变状态使状态空间随迭代次数增长，差分测试需覆盖 0 次、1 次、界次、早退、
   嵌套回边、槽冲突与各 trap 边界，才能维持同等可信度。

6. **0.1 冻结协议与 ADR-034 Stage A 兼容边界。** ADR-034 D1/D8 规定 0.1 二进制永不迁移、
   0.2 只能作为加法式格式演进，且新 opcode 必须 append-only，不得改写现有 33/34 与
   `BranchIf` 落空契约；D9 明确在外部安全评审与 72 小时 fuzz 完成前不提升生产门禁。
   在 Stage A 尚未通过生产门禁时叠加循环与可变状态，会同时扩大验证器、解释器与 oracle 的
   审查面，并破坏「一次只开放一个能力轴」的既有治理节奏。

## Considered Options

1. **有界 `for`/`while` 语法糖（desugar 为展开或显式界循环）。**
   优点：可显著缩短 `shift_body` / `hits_body` 一类固定规模展开代码；与 ADR-005 的
   `LOOP.BOUND` 设计思路一致，界可由编译器静态检查。
   缺点：KnotLang 层需新增语法、AST/KSIR 节点与 lowering 规则；`LBM02SC` 当前没有
   循环头界声明与循环不变式验证，落空路径 `block_index + 1` 的块布局约束、V3 不动点与
   fuel 静态上界都需重新定义；展开策略还会受 `MAX_BLOCKS = 4096`、
   `MAX_INSTRUCTIONS = 65536` 与预算限制。**结论：本轮拒绝，列入 Future Adoption Checklist。**

2. **可变局部赋值（复用同一 `STORE_LOCAL` 槽）。**
   优点：贴近常见命令式写法，便于表达累加器与状态更新。
   缺点：破坏 Stage A `let` 单赋值与 `Uninitialized/Maybe/Initialized` 不动点的简化前提；
   需要强更新/条件写入分析与循环不变式；与 `ARRAY_SET` 自由复制的值语义叠加后，
   状态别名与哈希可复现性的论证成本明显上升。**结论：本轮拒绝。**

3. **在 Stage B 引入递归 / 循环到 `LBM02SC`（放宽 V8 或引入 `CALL`）。**
   优点：一次性获得通用递归与迭代表达能力。
   缺点：直接触及 ADR-034 D10 非目标；递归会引入调用图环与过程间 fuel 估计问题，
   而 Stage A 连非递归 `CALL` 都没有（辅助函数以 CFG 拼接内联，递归由 `K301` 拒绝）；
   同时与独立管理的 `lbm-capval` 原型能力轴重叠，违反 ARCH-003 §14.3 与 ADR-034 D5。
   **结论：本轮拒绝。**

4. **维持宿主驱动帧循环（采纳）。**
   优点：KnotLang 规则内核保持纯函数式、无回边、无可变槽，V3、V9 与 trap 分类维持已验证
   形态；0.1 冻结协议、Stage A 哈希基线与 ADR-034 D9 门禁全部不变；
   `06-snake-kernel` 已给出可运行、可独立 oracle 复核的宿主分工范例。
   缺点：固定规模迭代需展开，动态迭代留在宿主侧（见 Consequences）。
   **结论：采纳。**

## Consequences

* **收益。** 验证器与解释器 TCB 不扩张；V3 单调不动点、`BranchIf` 落空契约与
  `MAX_LOCAL_SLOTS = 256` 的语义保持稳定；`module_hash` / `semantic_contract_hash` /
  golden vectors 与 ADR-034 D9 的评审与 fuzz 范围无需重定；纯单步内核与宿主帧循环的边界
  使交互程序（如 `06-snake-kernel`）的事件来源、重放与逐帧证据核验清晰可测试。
* **成本。** 固定规模数组变换必须展开（`shift_body` 16 步 `array_set`、`hits_body` 16 项），
  源码冗长；程序规模受 `MAX_BLOCKS = 4096`、`MAX_INSTRUCTIONS = 65536`、
  `MAX_ARRAY_LEN = 4096` 及 `budget.fuel` / `budget.memory` 上限约束；
  动态次数或长生命周期状态迭代必须放在宿主，KnotLang 无法通过单个已验证模块表达完整会话。
* **风险与缓解。** 宿主帧循环不自动进入 `LBM02SC` 可执行模块与执行证据链，
  因此宿主的确定性、输入排序与终止条件仍需外部约束；`06-snake-kernel` 通过独立 Python oracle
  逐帧复算规则并比对 `evidence_digest` 提供可复核样例。本决策是范围控制，
  不等同于宿主侧安全证明，也不改变 `pilot ready / production blocked` 状态。

## Future Adoption Checklist

若未来重新提议采纳有界循环与可变局部状态，必须逐项完成以下条件，且不得修改 0.1 冻结协议、
不得合并 `lbm-capval`、不得在评审完成前提升生产门禁：

1. **语法与诊断。** 定义 `for` / `while` 语法与强制静态上界标注形式
   （如常量/参数化上界表达式及其合法域），规定无界循环与非法上界以稳定诊断
   fail-closed（沿用 `K301`/`K801` 或分配经评审的新稳定码），并明确与现有 `let`
   单赋值语法的互斥或类型化区分规则。
2. **AST / KSIR。** 新增 append-only AST/KSIR 节点与 discriminant（保持 §10 Q6 的
   编译期唯一性断言风格），按 ARCH-003 §14.2 升级 KSIR 版本与
   `KSIR_STAGE_A_VERSION`；冻结 canonicalization 与 `ksir_hash` 哈希域；
   规定循环不变式、上界证据及可变槽语义在 `SEMANTIC_CONTRACT` 或 `LoweringMetadata`
   中的显式承载方式（ARCH-003 §8.5，禁止静默丢弃或把自然语言当授权）。
3. **BSIR / opcode / V3 循环不变式与终止证明。** 为 `LBM02SC` 定义显式循环头界声明与
   回边验证规则（append-only opcode，不得改写操作码 33/34 或 `BranchIf` 落空
   `block_index + 1` 契约）；给出带回边的 V3 类型与局部槽不变式（含
   `Uninitialized/Maybe/Initialized` 在回边上的强更新/冲突诊断）及终止证明或
   可判定的静态上界论证；明确静态类型错配与运行时 trap（`SC-T001`–`SC-T007`
   或后续 append-only 新增稳定码）的分界。
4. **fuel 上界与内存峰值。** 定义 checked 的「迭代上界 × 每轮最坏燃料 + 循环外燃料」
   静态估计、溢出拒绝条件、`max_fuel` / `max_memory` 与 policy ceiling 的关系，
   并单独计量 `ARRAY_SET` 自由复制及结构化值在循环内的峰值分配；确定性 fuel-only
   仍为默认（ADR-010）。
5. **golden vectors 与差分 oracle。** 扩展 `tests/vectors/knotlang-0.2.json`
   （或新增带独立 digest 的向量文件），覆盖 0 次/1 次/界次迭代、早退、嵌套循环、
   局部槽冲突、越界与 fuel/memory 耗尽；由独立 Rust/Python oracle 比对
   `module_hash`、`semantic_contract_hash`、`outputs_digest`、`evidence_digest`
   与 `TRAPPED(SC-Txxx)` 结果，并满足 ARCH-003 §13.2 T8 与 §13.3 CI Gate。
6. **fuzz campaign 与安全评审。** 按 ARCH-003 §13.1 全测试分层补齐 Parser / Type /
   KSIR / Harmony / Lowering / LBM Conformance / Differential / Fuzz / Security /
   Integration 用例；为新增 decode/verify/run 路径扩展 `lbm_sc_decode`、`lbm_sc_verify`、
   `lbm_sc_run` 等 cargo-fuzz 目标与种子语料；完成 ADR-020 外部安全评审与
   ADR-023 要求的 72 小时 fuzz campaign。
7. **ADR-034 D9 评审范围与治理断言变更清单。** 逐处同步并在测试中验证：
   * `lbm-security-review/1` 中的五个 0.2 TCB crates（`sc/lbm-sc-core`、
     `sc/lbm-sc-verifier`、`sc/lbm-sc-runtime`、`sc/lbm-sc-cli`、
     `knotlang/knot-sc-lower`）及新增循环 opcode / V3 不变式逻辑的审查范围；
   * `lbm-fuzz-campaign/1` 中的六个 0.2/KnotLang fuzz targets
     （`knot_parse`、`knot_ksir_decode`、`knot_compile_pipeline`、
     `lbm_sc_decode`、`lbm_sc_verify`、`lbm_sc_run`）与新增/扩展目标；
   * `scripts/fuzz-campaign.sh`、`scripts/fuzz_report.py` 的目标覆盖清单与
     `lbm-release-gate` 的 crate/target 要求；
   * `tests/suite/tests/governance.rs` 中 ADR-034 D9 相关断言及新增 ADR 的治理断言；
   * `README.md`、`CHANGELOG.md`、`docs/ROADMAP-production.md`、
     `docs/guide/EXAMPLES.md`、`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`
     与 `examples/knotlang/06-snake-kernel/` 的分工描述；若采纳后改变该示例的
     宿主/规则内核边界，必须同步更新治理测试对示例的断言。
   在以上全部完成并获正式接受前，`pilot ready / production blocked` 门禁快照不得改变。
