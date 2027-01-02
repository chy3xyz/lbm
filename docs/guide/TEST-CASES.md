# KnotLang 测试用例表

本表按 ARCH-003 §13.1 的测试分层、ADR-034 的双 ABI 边界与 ADR-035（proposed / NOT ADOPTED）的治理边界组织，覆盖 0.1 冻结协议、0.2 Semantic Contract Stage A 及本轮归一化到既有 AST/KSIR 边界的语法改进。目标是让每条用例都有**明确输入、可判定的预期结果和可复现的自动化锚点**，避免「只测通过路径」或「用编译器自证」。

## 使用约定

| 字段 | 约定 |
|---|---|
| 场景类型 | 正常 / 边界 / 异常 / 权限 / 兼容 / 回归 |
| 优先级 | P0 阻断放行；P1 核心能力；P2 重要边界；P3 补充覆盖 |
| 预期结果 | 明确到诊断码、trap 分类、退出码、哈希字段或证据字段 |
| 自动化锚点 | 仓库内真实向量 ID、测试函数名或脚本；未自动化者标注「手工」 |
| 判定原则 | `ok:false ⇒ exit 1`；每个正向用例必须配对应 fail-closed 负例；不得用单实现自证 |

**锚点路径缩写**：表中 `knot-cli/tests/cli.rs`、`knot-parser/tests/syntax.rs` 指 `knotlang/` 下同名路径；`knotlang.rs`、`knotlang_syntax.rs`、`knotlang_differential.rs`、`knotlang_sc_differential.rs`、`governance.rs`、`release_gate.rs`、`fuzz_smoke.rs`、`knotlang_fuzz.rs` 均指 `tests/suite/tests/` 下同名文件；`E1`–`E10`、`S1`–`S3` 分别指 `scripts/examples.sh` 与 `scripts/demo-scenarios.sh` 中的场景。

## 执行入口

```sh
./scripts/check.sh                                  # 提交前全量门禁
./scripts/examples.sh                               # E1–E7 场景化验收
./scripts/demo-scenarios.sh --scenario all           # S1–S3 能力 demo
./scripts/bench.sh 10.0 && ./scripts/bench-sc.sh 10.0 # 双栈性能门禁
./scripts/fuzz-targets.sh 60                        # 12 个 cargo-fuzz 目标
```

---

## A. 前端、类型与诊断（TC-FE）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-FE-01 | 正常 | 合法三源 `u64` 程序、`hello.knot` | `check/explain/inspect/build/verify/run` 全通过，H1–H7 `Valid` | `knot-cli/tests/cli.rs::all_six_commands_work`；`knotlang.json::compile/operators` | P0 |
| TC-FE-02 | 异常 | 表达式中出现非法字符 | `K001`（Lexical），带精确 `file:line:column` | `knotlang.json::diagnostic/lexical-k001`；`tests/suite/tests/knotlang.rs::diagnostic_K001_lexical_error` | P1 |
| TC-FE-03 | 异常 | 语句缺少分号 | `K101`（Syntax），Span 指向出错 token | `knotlang.json::diagnostic/syntax-k101`；`diagnostic_K101_syntax_error` | P1 |
| TC-FE-04 | 异常 | 引用未声明标识符 | `K201`（Resolution） | `knotlang.json::diagnostic/unresolved-name-k201`；`diagnostic_K201_name_resolution_error` | P1 |
| TC-FE-05 | 异常 | `u64 + bool` 严格类型冲突 | `K301`（Type） | `knotlang.json::diagnostic/type-mismatch-k301`；`knotlang-0.2.json::diagnostic/type-mismatch-k301` | P0 |
| TC-FE-06 | 边界 | 源码超过 4 MiB 上限 | 词法分析前拒绝，`K001` | `knotlang.json::diagnostic/source-size-k001` | P1 |
| TC-FE-07 | 边界 | token > 20000、嵌套深度 > 64、字面量 > 64 KiB | fail-closed，返回稳定诊断码且不 panic | `knot-lexer/tests/lexer.rs`；`knot-parser/tests/parser_corpus.rs`；`tests/suite/tests/knotlang_fuzz.rs` | P2 |
| TC-FE-08 | 兼容 | 0.1 目标下使用 `struct` 值级类型或 `string` 返回 | `K301` DEFERRED，消息含 `ADR-034` 与 `--target lbm02-sc`，`ok:false ⇒ exit 1` | `knotlang.json::diagnostic/deferred-struct-value-k301`、`diagnostic/deferred-base-type-k301`；`E5` | P0 |
| TC-FE-09 | 正常 | `knot explain` 无文件参数 | 输出 14 个稳定诊断码 K001–K1001 与固定描述 | `knot-cli/tests/cli.rs::explain_without_file_prints_stable_catalog`、`explain_catalog_includes_descriptions`；`knotlang.rs::diagnostic_catalog_is_stable` | P1 |
| TC-FE-10 | 正常 | 触发带关联位置的诊断 | JSON 含 `related_locations` 与精确 Span | `knot-cli/tests/cli.rs::diagnostic_json_includes_related_locations` | P2 |
| TC-FE-11 | 边界 | Stage A `let` 声明复合类型 `[Receipt; 2]` | `TypeExpr.structured` 被保留并正确解析，不报 `K301` | `tests/suite/tests/knotlang_sc_differential.rs::stage_a_local_composite_types_resolve_declared_elements` | P1 |
| TC-FE-12 | 兼容 | 显式 `struct Name { property x: T; }`（含省略 `property`）、`enum Name = A(T) \| B;` 与 `enum Name { A(T); B; }` 对比旧 `type` 写法；`struct` 含变体 / `enum` 含字段 / 混写 | 三种显式写法归一化为同一 `TypeDecl`，Stage A 模块 `type_table`/`constant_pool` 与 opcode 序列逐项相等；形态错误报 `K101`（`expected struct field` / `expected enum variant`） | `knotlang_syntax.rs::explicit_struct_and_enum_keywords_match_legacy_type_declarations`；`knot-parser/tests/syntax.rs::struct_and_enum_declarations_normalize_to_type_decls` | P1 |
| TC-FE-13 | 异常 | `<...>` 通用类型参数：`Option<u64>`、`Result<u64, bytes>`、`Box<u64>`、`Option<u64, bool>`；`&T` 在 0.1 / 0.2 下使用 | `Option`/`Result` 归一化到既有类型并编译通过；其他 `Name<...>` 产出 `StructuredType::Applied`，sema 报 `K301`（仅内置 `Option<T>`/`Result<T, E>`）；`Option` 元数错误报 `K101`；`&T` 两代均不可执行（`K301`） | `knotlang_syntax.rs::generic_type_arguments_normalize_builtins_and_reject_applied_types`；`knot-parser/tests/syntax.rs::generic_type_arguments_parse_into_builtins_and_applied` | P1 |
| TC-FE-14 | 回归 | `4096 > b` 与等价 `b < 4096` 编译对比 | AST 保留 `BinOp::Gt` 且操作数保持源码顺序（`7 > 3`）；sema 翻转为 `b < 4096`，canonical LBM binary、`binary_hash` 与 `semantic_contract_hash` 完全相等 | `knotlang_syntax.rs::ast_preserves_gt_and_ksir_matches_flipped_lt`；`knot-parser/tests/syntax.rs::gt_is_preserved_in_ast_with_source_operand_order` | P2 |
| TC-FE-15 | 兼容 | `if ... else if ... else ...` 与显式嵌套 `else { if ... }` 编译对比 | `else if` 归一化为 `else_body` 中的单个嵌套 `Stmt::If`，canonical LBM binary 与 `binary_hash` 完全相等 | `knotlang_syntax.rs::else_if_sugar_matches_nested_else_blocks`；`knot-parser/tests/syntax.rs::else_if_normalizes_to_nested_if_statement` | P3 |
| TC-FE-16 | 边界 | 源码头加入 `//!` 模块文档与 `///` 条目文档注释 | 词法器跳过 `///`/`//!`（与 `//`、`/* ... */` 一致），解析零诊断，canonical LBM binary 与 `binary_hash` 不变 | `knotlang_syntax.rs::documentation_comments_do_not_affect_canonical_binary`；`knot-parser/tests/syntax.rs::doc_comments_are_skipped` | P3 |
| TC-FE-17 | 正常/回归 | `match expr { Enum::V [ (b) ] => e, ..., _ => e }` 覆盖 `enum`/`Option`/`Result`、payload 绑定与通配臂；`match` 作为软关键字兼容 `let match = 1;` | 归一化为唯一临时 `let` + `if case_of(tmp) == index` 链、`payload_of` 绑定；归一化前后 `sc_ops` 与 `outputs_digest` 完全一致，不改 KSIR/BSIR/ScOp | `knotlang_syntax.rs::match_enum_option_result_and_wildcard_match_handwritten_case_of_payload_of`；`knot-parser/tests/syntax.rs::match_statement_parses_arms_with_payload_binding_and_trailing_comma`、`match_patterns_accept_soft_keywords_as_variant_and_binding_names`、`match_remains_usable_as_an_identifier` | P1 |
| TC-FE-18 | 异常/兼容 | 缺失变体、未知 enum/变体、重复臂、尾随或重复 `_`、非 enum scrutinee；0.1 目标下使用 `match` | 前五类以 `K201`/`K301` fail-closed 且诊断明确；0.1 下保留 `K301/ADR-034` 边界，软标识符仍可用 | `knotlang_syntax.rs::match_rejects_incomplete_unknown_duplicate_and_non_enum_cases`、`match_under_01_preserves_adr_034_boundary_and_soft_identifier` | P1 |
| TC-FE-19 | 正常/回归 | `knot fmt <file>` / `--write` / `--check` 处理 CRLF、连续空行、缩进漂移、`} else {`、字符串内花括号与 `///`/`//` 注释 | 仅改空白，token 与注释原文保留；4 空格缩进、LF、幂等；源码 fmt 前后 `outputs`/`outputs_digest` 一致（源码 span 与 `module_hash` 按规范变化） | `knotlang/knot-fmt/src/lib.rs` 4 项单测；`knot-cli/tests/cli.rs::fmt_check_write_and_json_preserve_semantics`、`help_lists_fmt_command` | P1 |
| TC-FE-20 | 异常 | `knot fmt` 处理未闭合块注释、`--check` 与 `--write` 同时传入 | 词法 `K001` fail-closed；互斥参数报 `ok:false, exit 1` | `knotlang/knot-fmt/src/lib.rs::lexical_errors_fail_closed`；`knot-cli/tests/cli.rs::fmt_lexical_errors_fail_closed`、`fmt_check_write_and_json_preserve_semantics` | P2 |
| TC-FE-21 | 正常/异常 | `match` 字面量与区间模式：`u64`/`bool`/`bytes` 字面量、`lo..=hi` 闭区间与 `lo..hi` 半开区间、缺兜底、重复/重叠区间、非法边界 | 归一化为 `let __match_tmp_N = scrutinee;` + `if` 链（与手写等价物 ScOp/二进制一致）；标量与区间要求末尾无 guard `_`，重复或重叠报 `K201`，非法边界/类型错配/非穷尽报 `K301`；0.1 下结构化值仍受 `ADR-034` 边界约束 | `tests/suite/tests/knotlang_syntax.rs::enhanced_match_literal_and_range_normalize_to_handwritten_if_chain`、`enhanced_match_rejects_type_bounds_exhaustiveness_guards_and_blocks`、`enhanced_match_under_01_preserves_adr_034_boundary`；`tests/suite/tests/knotlang_sc_differential.rs::differential_match_literal_patterns_match_rust_reference`、`differential_match_range_patterns_match_rust_reference`；`docs/guide/KNOTLANG.md` | P0 |
| TC-FE-22 | 正常/异常 | `match` guard 与多语句 arm：`Enum::Variant(v) if expr => ...`、字面量 guard、`=> { stmt* return expr; }`、非 bool guard、非穷尽枚举 + guard、arm 无返回 | guard 合并为 `pattern_cond && guard`，payload 绑定在 guard 中替换为 `payload_of` 并在 arm 体中 `let` 绑定；块体 arm 内联 `Vec<Stmt>` 且须满足 `all_paths_return`；带 guard 分支不计入穷尽/重复判定；非法 guard 与非返回块报 `K301` | `tests/suite/tests/knotlang_syntax.rs::enhanced_match_guards_and_block_arms_normalize_and_evaluate`；`tests/suite/tests/knotlang_sc_differential.rs::differential_match_guard_with_enum_binding_matches_rust_reference`、`differential_match_block_arms_and_literal_guards_match_rust_reference`、`differential_match_cli_evidence_matches_lbm_sc_cli` | P0 |
| TC-FE-23 | 正常/异常 | 块表达式 `{ stmt* [expr] }`：`let` 值、实参、二元运算操作数、块内作用域隔离、无尾表达式的 `unit` 哨兵、`&&`/`||` 右操作数含块语句 | 块内语句按序提升为 `KsirStmt`，尾表达式作为结果值；块内 `let` 不泄漏到块外；无尾块仅接受 `return { stmt* };` 或 unit `match` arm，其余值位置报 `K301`；短路右操作数含块语句报 `K301` | `tests/suite/tests/knotlang_syntax.rs::block_expressions_and_destructuring_normalize_to_handwritten_statements`、`block_expression_return_and_scope_rules_are_enforced`、`block_and_destructure_under_01_preserves_adr_034_boundary`；`tests/suite/tests/knotlang_sc_differential.rs::differential_block_expressions_match_rust_reference`；`knotlang/knot-fmt/src/lib.rs` | P1 |
| TC-FE-24 | 正常/异常 | `let` 解构：`let (a, _, b) = expr;`、`let Point { x, y: renamed } = expr;`，tuple arity 不符、struct 名/字段未知、类型错配、重复绑定 | 归一化为临时 `let __destructure_tmp_N = expr;` + 逐字段 `TupleGet` / `StructGet` 绑定，复用既有 KSIR/ScOp，零 ABI 变更；诊断指向源码 span 且不暴露内部临时名；违规定位 `K201`/`K301` | `tests/suite/tests/knotlang_syntax.rs::block_expressions_and_destructuring_normalize_to_handwritten_statements`、`let_destructure_rejects_type_field_arity_and_duplicate_bindings`；`tests/suite/tests/knotlang_sc_differential.rs::differential_tuple_destructuring_matches_rust_reference`、`differential_struct_destructuring_matches_rust_reference`、`differential_block_and_destructure_cli_evidence_matches_lbm_sc_cli` | P1 |
| TC-FE-25 | 正常 | ADR-039 泛型函数：`fn id<T>(x: T) -> T`、`fn choose<T, U>(a: T, b: U) -> T`，显式 `id<u64>(7)` 与类型推断 `id(7)`、复合显式实参 `[u64; 2]`、局部 `let x: Option<T>`、泛型体内 `match`、与 `<`/`<=`/`&& ... > (` 比较歧义消解；`knot fmt` 幂等 | 模板仅存于 AST/sema，KSIR 只含 concrete `name<T1, T2>` 实例（确定性发现序）；parser span 精确，formatter 幂等；0.1 与 0.2 双目标均可编译且两次编译逐字节一致 | `knotlang/knot-parser/tests/adr039.rs`；`tests/suite/tests/knotlang_generics.rs::adr039_generic_functions_compile_for_both_abi_targets`、`adr039_formatter_preserves_generic_syntax_idempotently`；`docs/decisions/ADR-039-frontend-generic-function-monomorphization.md` | P0 |
| TC-FE-26 | 异常 | ADR-039 负例：重复/空类型参数、显式类型实参数量不符、未绑定类型参数、非泛型函数 turbofish、递归/相互递归实例化、64 实例上限、16 层深度上限、未知显式类型、用户泛型 `Box<u64>` | 全部 `K301` fail-closed，消息含 `ADR-039`；类型级泛型仍报 `generic type ... is not supported`；零 KSIR/ScOp/verifier/runtime 变更 | `tests/suite/tests/knotlang_generics.rs::adr039_malformed_generic_declarations_and_calls_fail_closed`、`adr039_monomorphization_instance_limit_fails_closed`、`adr039_type_level_generics_remain_deferred`；`knotlang/knot-parser/tests/adr039.rs::malformed_generic_syntax_fails_closed` | P0 |
| TC-FE-27 | 正常 | 泛型标准库 `option`/`result`/`array` 的 10 个 `*_any` / `array_first_or` API，跨模块 `import` + `--require-pub`，`Option<T>` / `Result<T, E>` / `[T; 2]` 多类型单态化，旧 31 个 `u64` 签名薄包装兼容 | 41 个 `pub fn` 目录精确匹配且 `knot fmt --check` 幂等；E9 12 组 oracle 零漂移；E11 6 组 oracle 与独立 Python oracle 一致，两套 CLI 的 `module_hash` / `semantic_contract_hash` / `outputs_digest` / `evidence_digest` 一致 | `stdlib/knotlang/{option,result,array}.knot`；`examples/knotlang/09-generics/main.knot`；`tests/suite/tests/knotlang_stdlib.rs::stdlib_generic_api_monomorphizes_across_types_and_nested_calls`；`scripts/examples.sh`（`generics`）；`docs/guide/STDLIB.md` | P1 |

## B. 三源模型与 Harmony（TC-HM）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-HM-01 | 正常 | T1：物、象、义均合法，H1–H7 全成立 | Harmony `Valid`；`explain` 输出 H1–H7 | `tests/suite/tests/knotlang.rs::T1_legal_three_source_program`；`E1` | P0 |
| TC-HM-02 | 异常 | T2：象声明映射到物的类型不兼容 | `K701`（H4） | `knotlang.rs::T2_material_symbol_mapping_error`；`knotlang.json::diagnostic/harmony-h4-k701` | P0 |
| TC-HM-03 | 异常 | T3：象义赋义缺少符合条件的规则 | `K702`（H5） | `knotlang.rs::T3_symbol_meaning_assignment_error`；`knotlang.json::diagnostic/harmony-h5-k702` | P0 |
| TC-HM-04 | 异常 | T4：义要求的物状态与声明冲突 | `K703`（H6）或 `Undetermined`（依规则） | `knotlang.rs::T4_material_meaning_conflict`；`knotlang.json::diagnostic/harmony-h6-k703` | P0 |
| TC-HM-05 | 异常 | 物缺状态 / 象属性类型不可执行 / 全局关系不一致 | 分别 `K401`（H1）、`K501`（H2）、`K704`（H7） | `knotlang.json::diagnostic/material-k401`、`symbol-k501`、`harmony-h7-k704`；`knotlang.rs::diagnostic_K401_material_definition_incomplete`、`diagnostic_K501_symbol_mapping_incomplete`、`diagnostic_K704_global_harmony_failure` | P1 |
| TC-HM-06 | 异常 | T6：关系依赖运行时外部事实 | `Undetermined`，不得产出可执行模块 | `knotlang.rs::T6_undetermined_semantics_are_never_promoted`；`E5`；`sc/lbm-sc-verifier/src/tests.rs::v6_rejects_invalid_and_undetermined_statuses` | P0 |
| TC-HM-07 | 权限 | 义声明直接断言 `Verified` authority | `K601`（H3），不因声明而获得权限 | `knotlang.json::diagnostic/meaning-k601`；`knotlang.rs::verified_authority_is_rejected_by_compiler`；`E5` | P0 |
| TC-HM-08 | 权限 | 自然语言 `intent`/`mapping`/`condition` 试图授权 | 拒绝，不能替代显式关系与授权 | `sc/lbm-sc-verifier/src/tests.rs::v6_rejects_asserted_authority_and_natural_language_authorization` | P0 |
| TC-HM-09 | 正常 | `knot explain` 带源码 | 输出 H1–H7 对应关系与诊断解释 | `knot-cli/tests/cli.rs::explain_with_file_reports_code_explanations`；`E1` | P2 |
| TC-HM-10 | 兼容 | 0.2 模块 V6 校验 H1–H7 证据 | 拒绝 `Invalid`/`Undetermined` 与断言 authority | `sc/lbm-sc-verifier/src/tests.rs::v6_requires_h1_through_h7_relation_evidence`、`v6_accepts_equivalent_harmony_names` | P1 |
| TC-HM-11 | 正常/异常 | `knot check --json` 的 `harmony_coverage`；`cap` 调用与 H1–H7 Valid 证据匹配、缺失覆盖、越界 index、`Undetermined` | 覆盖条目按能力索引升序、去重证据按 `HarmonyCheck::ALL` 序；全覆盖 `passed=true`，未覆盖/越界/`Undetermined` 均 `passed=false` | `knotlang/knot-harmony/tests/coverage.rs`；`knot-cli/tests/cli.rs::check_json_exposes_harmony_capability_coverage` | P1 |

## C. 能力授权与权限（TC-AU）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-AU-01 | 权限 | T5：程序要求 `FILE_READ` 副作用，默认纯策略 | `K1001`，含 `EffectNotAllowed`/`CapabilityNotAllowed`，`ok:false ⇒ exit 1` | `knotlang.rs::T5_capability_missing`；`knotlang.json::diagnostic/capability-ungranted-k1001`；`E2` | P0 |
| TC-AU-02 | 正常 | 显式 `--effect` + `--grant` 匹配策略 | `build`/`verify` 通过，policy hash 一致 | `E2`；`knotlang.json::compile/cap-authorization` | P0 |
| TC-AU-03 | 权限 | 已授权二进制在缺少 grant 时 `verify` | `K1001` 拒绝（`verify` 与 `build` 策略必须一致） | `E2`（`verify-without-grant.json`） | P0 |
| TC-AU-04 | 权限 | 策略已授予但宿主为 `DenyAllHost` | 运行时 `CAPABILITY_DENIED`，`ok:false` | `E2`；`knotlang.rs::cap_builtin_requires_matching_host_grant_and_deny_all_host` | P0 |
| TC-AU-05 | 权限 | 0.2 V7：未声明 effect 或 grant 未覆盖 CapCall | fail-closed 拒绝 | `sc/lbm-sc-verifier/src/tests.rs::v7_rejects_undeclared_effects_and_unlisted_grants`、`v7_checks_capcall_indices_and_grant_coverage` | P0 |
| TC-AU-06 | 边界 | `--host-grant` 格式错误或超上限 | 拒绝，不静默忽略 | `knot-cli/tests/cli.rs::host_grant_option_is_accepted_and_bounded` | P2 |
| TC-AU-07 | 异常 | `cap("cap-read", b"...")` 按 `CapabilityDecl.id`、`cap(FILE_READ, b"...")` 按唯一 `operation`；未知 id、未知 operation、多个同 operation 的歧义引用 | 符号引用解析到合并后能力表对应下标；未知 id/operation 或歧义均报 `K201`（歧义提示改用带引号 id），`ok:false ⇒ exit 1` | `knotlang_syntax.rs::symbolic_capability_id_operation_and_index_are_hash_identical`、`symbolic_capability_rejects_missing_and_ambiguous_targets`；`knot-parser/tests/syntax.rs::cap_accepts_index_quoted_id_and_operation` | P0 |
| TC-AU-08 | 兼容 | `cap(0, b"...")` 数字下标与 `cap("cap-read", b"...")` / `cap(FILE_READ, b"...")` 等价；交换 `capability` 声明顺序 | 三种写法生成的 KSIR `CapCall.index` 指向同一 `CapabilitySpec`，canonical LBM binary、`binary_hash` 与 `semantic_contract_hash` 全等；顺序变化不改写符号引用目标 | `knotlang_syntax.rs::symbolic_capability_id_operation_and_index_are_hash_identical`、`symbolic_capability_binding_survives_declaration_reordering` | P0 |

## D. 多文件模块链接（TC-MM）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-MM-01 | 正常 | 3 模块 `import` 拓扑链接 | DFS 后序 `["policy","math","knot.examples.multi_module"]`，6 组 oracle 一致 | `E3`；`knotlang.rs::multi_module_linking_merges_all_declarations_into_one_binary` | P0 |
| TC-MM-02 | 正常 | 0.2 Stage A 跨模块 `Point` struct 与函数链接 | 哈希确定，输出与 Rust oracle 一致 | `E4`；`knot-cli/tests/cli.rs::stage_a_multi_module_links_cross_module_struct_types_deterministically` | P0 |
| TC-MM-03 | 异常 | 循环导入 `cycle_a.knot` / `cycle_b.knot` | `K201` fail-closed，不死锁 | `knotlang.json::fixture/errors/cycle_a`、`fixture/errors/cycle_b`；`knot-cli/tests/cli.rs::circular_import_reports_k201` | P0 |
| TC-MM-04 | 异常 | 缺失导入 / 模块名不匹配 / 名称不一致 | `K201`，带精确来源位置与 `related_locations` | `knotlang.json::fixture/errors/missing_import`、`wrong_name`、`name_mismatch`；`knot-cli/tests/cli.rs::missing_import_reports_k201_with_exact_location`、`module_name_mismatch_reports_k201_with_related_location` | P1 |
| TC-MM-05 | 异常 | 路径穿越 `../`、重复声明、重复模块名、重复 `main` | `K201` fail-closed | `knotlang.json::fixture/errors/traversal`、`dup`、`duplicate_main`、`duplicate_module_name`、`same_name`；`knot-cli/tests/cli.rs::path_traversal_imports_fail_closed`、`duplicate_declaration_across_modules_reports_k201` | P0 |
| TC-MM-06 | 回归 | 修改传递依赖 `base.knot` 后重新构建 | `source_hash`/`ksir_hash`/`module_hash`/`semantic_contract_hash` 全部变化，输出随之变化 | `E3`；`knot-cli/tests/cli.rs::multi_module_rebuild_is_deterministic_and_dependency_change_changes_hashes`；`knotlang.rs::multi_module_deterministic_rebuild_and_dependency_hash_propagation` | P0 |
| TC-MM-07 | 边界 | `--module-path` 重复指定、文件数 > 64、总源码 > 4 MiB、深度 > 32 | 合法路径正常合并；越限 fail-closed | `knot-cli/tests/cli.rs::module_path_is_repeatable_and_rejects_missing_value`；`knotlang.rs::multi_module_module_paths_and_resource_limits_are_enforced` | P2 |
| TC-MM-08 | 兼容 | `.knot` 夹具 CRLF 与 LF 换行 | canonical 摘要一致，不漂移 | `knotlang/knot-vectors/src/cases.rs`；`scripts/check.sh`（`knot-vectors --check --replay`） | P1 |
| TC-MM-09 | 兼容 | 跨模块 `import` 合并后按 `cap("id", e)` / `cap(OP, e)` 引用能力，并调换能力声明次序 | 符号引用在合并后的能力表解析，与声明及模块顺序无关；KSIR `CapCall.index` 指向目标 `CapabilitySpec`，不产生 `K201` 误报或静默改绑；两套 golden vectors 摘要零漂移 | `knotlang_syntax.rs::symbolic_capability_binding_survives_declaration_reordering`；`knotlang.rs::multi_module_linking_merges_all_declarations_into_one_binary`；`E3`；`scripts/check.sh` | P1 |
| TC-MM-10 | 权限/异常 | `private fn` / `private type` / `private struct` / `private enum` 被跨模块调用或引用；`pub` 对应声明跨模块引用；`pub`/`private` 仍可作变量名 | 跨模块 `private` 报 `K201`，含精确 `file:line:column`、声明处 `related` 与 help；`pub` 成功；软关键字兼容既有标识符 | `knot-cli/tests/cli.rs::visibility_private_fn_cross_module_reports_k201_with_exact_location`、`visibility_private_type_cross_module_reports_k201_with_exact_location`、`visibility_private_struct_cross_module_reports_k201_with_exact_location`、`visibility_private_enum_cross_module_reports_k201_with_exact_location`、`visibility_pub_fn_and_pub_type_cross_module_succeed`；`knot-parser/tests/syntax.rs::visibility_soft_keywords_decorate_fn_type_struct_enum`、`pub_and_private_remain_valid_identifiers` | P0 |
| TC-MM-11 | 兼容/回归 | `--require-pub` 严格模式与默认兼容模式；0.2 Stage A `pub struct` + `private fn` 跨模块夹具；导出表确定性 | 严格模式下跨模块引用未标注 `pub` 报 `K201`，本模块内部不受影响；默认模式未标注仍可跨模块（含 `E3`）；导出表按 `Loader::order` 确定性、不入 KSIR/二进制、不改 `source_hash` 与两套向量摘要 | `knot-cli/tests/cli.rs::visibility_require_pub_rejects_unannotated_cross_module_and_allows_same_module`、`visibility_default_compatible_mode_keeps_unannotated_cross_module_references`、`visibility_stage_a_pub_struct_private_fn_fixture`；`knotlang_syntax.rs::visibility_export_table_is_deterministic_and_link_metadata_only`、`visibility_private_and_require_pub_gates_preserve_duplicate_rejection` | P0 |
| TC-MM-12 | 正常/回归 | `stdlib/knotlang/` 五个模块（`math`、`logic`、`option`、`result`、`array`）在 `--require-pub` 下链接；`math`/`logic` 在冻结 0.1 目标下链接 | 五模块 Stage A 两次构建 `source_hash`/`ksir_hash`/`binary_hash` 完全一致且独立 0.2 验证器接受；标量模块通过 0.1 独立验证器；目录与示例满足 `knot fmt --check` | `tests/suite/tests/knotlang_stdlib.rs` 3 项；`E9`；`docs/guide/STDLIB.md` | P1 |

## E. 确定性构建与执行证据（TC-DT）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-DT-01 | 正常 | T8：同源码与环境重复构建两次 | `binary_hash`/`ksir_hash`/`source_hash` 完全一致 | `knotlang.rs::T8_deterministic_build`；`knot-cli/tests/cli.rs::build_is_deterministic`；`E1/E3/E4` | P0 |
| TC-DT-02 | 正常 | 重复 `run` 同一二进制与输入 | `evidence_digest` 一致，`timestamp: 0` | `E1/E4/S1`；`scripts/demo-scenarios.sh`（`r7` vs `r7b`） | P0 |
| TC-DT-03 | 正常 | `build` 与 `verify` 与 `run` 证据交叉核对 | `module_hash` 三处一致；0.1 `verifier_version = lbm-verifier/0.1.0` | `E1`；`knot-cli/tests/cli.rs::run_reports_structured_execution_evidence` | P0 |
| TC-DT-04 | 正常 | 0.2 `check/build/inspect/verify/run` + `lbm-sc-cli` | `abi_version: 2`、`module_hash`、`semantic_contract_hash`、`outputs_digest`、`evidence_digest` 全一致 | `E4`；`S1`；`scripts/demo-scenarios.sh` | P0 |
| TC-DT-05 | 回归 | 两套 golden vectors `--check --replay` | 0.1 digest `ca646fdb…`（36 向量）、0.2 `3abb2343…`（24 向量）不变 | `scripts/check.sh`（`knot-vectors` 两次调用） | P0 |
| TC-DT-06 | 正常 | 0.2 `inspect` 源码视图、二进制视图、TCB 视图 | `entry_signature` 与 `input_template` 三处一致，模板可直接送入两套 CLI 运行 | `knot-cli/tests/cli.rs::stage_a_inspect_exposes_entry_signature_and_runnable_input_template`；`E4` | P1 |
| TC-DT-07 | 正常 | 0.2 canonical 编码与证据绑定 | 8 section 严格升序、`encode_module_with_binding` 与分离调用字节等价、`verify(bytes)` 与 `verify_module` 一致 | `sc/lbm-sc-core/src/tests.rs::encode_module_with_binding_matches_separate_calls`；`sc/lbm-sc-verifier/src/tests.rs::byte_and_module_verification_agree_with_single_pass_binding` | P1 |
| TC-DT-08 | 异常 | 任意 CLI 命令传入非法输入或畸形二进制 | JSON envelope `ok:false` 且进程 `exit 1` | `knot-cli/tests/cli.rs::check_failure_returns_json_envelope_and_exit_one` 等 6 项；`scripts/examples.sh::expect_fail` | P0 |
| TC-DT-09 | 异常 | 0.2 Stage A trap（`SC-T005`）分别以源码与二进制运行 | `ok:false ⇒ exit 1`、保留完整 evidence；源码路径输出 `trap_location` 含 `file`/`line`/`column`/`byte_range`，与二进制路径 `evidence_digest` 一致；`trap_span` 精确指向触发指令且不改变 trap 分类 | `knot-cli/tests/cli.rs::stage_a_trap_envelope_exits_nonzero_with_evidence`；`sc/lbm-sc-runtime/src/tests.rs::trap_span_reports_faulting_instruction_without_altering_evidence_digest` | P1 |
| TC-DT-10 | 回归 | 同一 Stage A 程序内联调用类型不同的分支辅助函数（`bool`、`Option<u64>`、`u64`），复用任一局部槽曾触发 V3 冲突 | CFG 拼接为每次调用保留独立局部槽区间，独立 V3 验证器接受；6 组输入对照独立 Rust oracle | `tests/suite/tests/knotlang_sc_differential.rs::stage_a_inlined_callers_with_different_local_types_do_not_alias_slots`；`E9` | P0 |
| TC-DT-11 | 正常/回归 | `let o: Option<u64> = Option::None;`、`let r: Result<u64, u64> = Result::Err(3);` 与对应 `return` 签名中的 `Option::None`/`Result::Ok`/`Result::Err` | 上下文类型补全无法从 payload 推断的类型参数，产出 `Option<u64>`/`Result<u64, u64>`；独立 V3 验证器接受且输出与 Rust oracle 一致；两套 golden vectors 摘要零漂移 | `tests/suite/tests/knotlang_sc_differential.rs::stage_a_option_none_and_result_variants_infer_contextual_type_parameters`；`knotlang/knot-sema/src/expr.rs::refine_sugar_type`；`scripts/check.sh` | P1 |

## F. LBM 0.1 冻结协议（TC-01）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-01-01 | 正常 | `hello.knot` 经六命令闭环 | 输出 `U64(2097152)`，`evidence.module_hash == binary_hash` | `E1`；`S1`；`knotlang.json::fixture/hello` | P0 |
| TC-01-02 | 正常 | 算术、取模、比较、逻辑与/逻辑或/逻辑非、短路与嵌套 diamond | 5 组程序 × 7 组输入与独立 Rust oracle 一致；被短路的除零不触发 trap | `tests/suite/tests/knotlang_differential.rs`；`knotlang.rs::operators_*`（5 项）；`knotlang.json::compile/control-flow` | P0 |
| TC-01-03 | 正常 | helper 声明在 `main` 之前 | `main` 稳定映射到 `FunctionId(0)` | `knotlang.json::compile/multi-function`；`knotlang_differential.rs::differential_helper_functions_and_entry_order_match_rust_reference`；`knotlang.rs::main_is_entry_function_even_when_helpers_precede_it` | P0 |
| TC-01-04 | 异常 | 除零与无符号溢出 | `TRAPPED(1)`，0.1 envelope 仍 `ok:true`、`outputs: []` | `knotlang_differential.rs::differential_division_by_zero_trap_matches_rust_reference`；`E1`；`knotlang.json::compile/division-trap` | P0 |
| TC-01-05 | 正常 | `hash(bytes)` 内建 | 返回 `hash256`，确定性 | `knotlang.json::compile/hash-builtin`；`knotlang.rs::hash_builtin_compiles_verifies_and_runs` | P2 |
| TC-01-06 | 权限 | 200 例 0.1 红队语料 | 全部在授权前拒绝，语料与基线可复现 | `tests/suite/tests/redteam.rs`；`S3`（`scripts/demo-scenarios.sh`） | P0 |
| TC-01-07 | 回归 | `crates/` 下冻结 crate、`tests/vectors/vectors.json`、`knotlang.json` | 0.1 协议与摘要零漂移，无新增 unsafe | `tests/suite/tests/governance.rs`；`tests/suite/tests/vectors.rs` | P0 |

## G. LBM 0.2 Semantic Contract Stage A（TC-02）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-02-01 | 正常 | `struct` 打包与链式字段投影、嵌套 struct | 结构化值与 Rust oracle 一致 | `knotlang-0.2.json::compile/nested-struct`；`knotlang_sc_differential.rs::differential_nested_struct_projection_matches_rust_reference` | P0 |
| TC-02-02 | 正常 | `enum` 构造、`case_of`、`payload_of`、Option/Result 嵌套 | 分支与 payload 投影正确 | `knotlang-0.2.json::compile/enum-case-payload`、`nested-option-result`；`knotlang_sc_differential.rs::differential_enum_option_result_and_payloads_match_rust_reference` | P0 |
| TC-02-03 | 正常 | `array_set` 函数式更新 + 索引读取 | 原数组不变，更新结果正确 | `knotlang-0.2.json::compile/array-set`；`knotlang_sc_differential.rs::differential_array_set_is_functional_and_matches_rust_reference` | P0 |
| TC-02-04 | 正常 | 嵌套 tuple 打包/投影、结构化 `main` 返回值 | 顺序敏感、结果正确 | `knotlang-0.2.json::compile/nested-tuple`、`structural-return`；`knotlang_sc_differential.rs::differential_nested_tuple_structural_return_matches_rust_reference` | P1 |
| TC-02-05 | 正常 | Stage A `hash(bytes)` 返回 `hash256` | 确定性 | `knotlang-0.2.json::compile/hash-builtin` | P2 |
| TC-02-06 | 正常 | 结构化输入分支与分支 join | 输入相关分支与局部槽传播正确 | `knotlang_sc_differential.rs::differential_structured_control_flow_matches_rust_reference`、`differential_structured_inputs_and_branch_join_match_rust_reference` | P0 |
| TC-02-07 | 正常 | typed JSON 输入覆盖 `unit/bool/u64/bytes/hash256/struct/enum/tuple/array` | `parse_typed_inputs` 解码后执行与 Rust oracle 一致 | `knot-cli/tests/cli.rs::stage_a_run_accepts_typed_json_inputs_and_rejects_malformed`；`sc/lbm-sc-core/src/tests.rs::typed_inputs_decode_all_stage_a_shapes_and_reject_malformed`；`E4` | P0 |
| TC-02-08 | 异常 | 裸 hex、`0X` 前缀、非 canonical hex、额外字段、缺失字段、越界数组、错误 enum 变体 | fail-closed 拒绝，不允许隐式转换 | `sc/lbm-sc-core/src/tests.rs::typed_inputs_require_canonical_hex_prefix`；`knot-cli/tests/cli.rs::stage_a_run_accepts_typed_json_inputs_and_rejects_malformed`；`E4` | P0 |
| TC-02-09 | 正常 | `entry_signature` 与 `input_template` 回环 | 模板经 `parse_typed_inputs` 回环成功并可直接运行 | `sc/lbm-sc-core/src/tests.rs::entry_signature_and_input_template_roundtrip_all_stage_a_types`、`entry_signature_and_template_fail_closed_on_malformed_metadata`；`E4` | P1 |
| TC-02-10 | 正常 | CFG 内联分支辅助函数（含 `if`/`return`、短路条件、嵌套表达式内调用） | 与 Rust oracle 一致，维持 `BranchIf` fallthrough = `block_index + 1` | `knotlang_sc_differential.rs::stage_a_cfg_inlined_helpers_match_rust_reference`、`stage_a_cfg_helpers_return_structured_values_inside_expressions`；`E7` | P0 |
| TC-02-11 | 回归 | 同名/重排 helper 参数、长短路逻辑或链 | 无参数自引用、无 `LoadLocal` 未初始化误报 | `knotlang_sc_differential.rs::differential_same_named_helper_parameters_match_rust_reference`、`stage_a_cfg_fallthrough_local_slots_and_same_name_parameters`；`E6` | P0 |
| TC-02-12 | 异常 | 直接/相互递归、缺返回路径、超 `MAX_BLOCKS`/`MAX_LOCAL_SLOTS` | `K301` fail-closed | `knotlang_sc_differential.rs::stage_a_cfg_inlining_rejects_recursion_and_missing_returns`；`E7`；`sc/lbm-sc-verifier/src/tests.rs::local_slots_require_initialization_on_all_paths`、`store_local_enforces_slot_limit` | P1 |
| TC-02-13 | 异常 | 数组越界 `SC-T001`、非法 enum case/payload `SC-T005`、除零 `SC-T006` | `TRAPPED(SC-Tnnn)`、`ok:false ⇒ exit 1`、保留完整 evidence | `knotlang-0.2.json::trap/divide-by-zero`、`trap/array-out-of-bounds`、`trap/invalid-enum-case`；`knotlang_sc_differential.rs::differential_*_trap_matches_rust_reference`；`knot-cli/tests/cli.rs::stage_a_trap_envelope_exits_nonzero_with_evidence`；`E4` | P0 |
| TC-02-14 | 正常 | V1–V9 验证与 V3 局部槽不动点 | 合法分支/join 通过，冲突或未初始化路径拒绝 | `sc/lbm-sc-verifier/src/tests.rs::v3_*`、`v4_*`、`v5_*`、`v6_*`、`v7_*`、`v8_*`、`v9_*`、`local_slot_fixpoint_propagates_through_branch_and_join` | P0 |
| TC-02-15 | 回归 | 零分配值计量与单次编码绑定复用 | `value_encoded_len`/`canonical_eq_values` 与 `encode_value` 逐项等价；哈希不变 | `sc/lbm-sc-core/src/tests.rs::zero_allocation_length_and_canonical_equality_match_encoding`、`encode_module_with_binding_matches_separate_calls`；`governance.rs` | P2 |
| TC-02-16 | 正常 | 贪吃蛇单步内核 `play.py --replay` | score 20、7 步、final_len 5、6 例负例、6 帧、`evidence_digest` 逐帧一致，独立 TCB 证据一致 | `E6`（`examples/knotlang/06-snake-kernel/play.py`） | P1 |
| TC-02-17 | 异常/回归 | `ADD_U64`/`SUB_U64`/`MUL_U64` 溢出与非溢出边界（ADR-037） | 溢出 `TRAPPED(SC-T007)`、`ok:false ⇒ exit 1`、无部分输出、`trap_location` 指向触发指令；边界 `u64::MAX+0`、`0-0`、`u64::MAX*1` 正常返回；与 Rust `checked_*` oracle 逐项一致；既有向量摘要零漂移 | `sc/lbm-sc-runtime/src/tests.rs::u64_arithmetic_overflow_traps_with_sc_t007_and_never_wraps`、`arithmetic_overflow_trap_span_points_to_faulting_instruction`；`knotlang_sc_differential.rs::differential_u64_arithmetic_overflow_matches_checked_rust_reference`；`knot-cli/tests/cli.rs::stage_a_arithmetic_overflow_traps_with_sc_t007_and_exact_location`；`docs/decisions/ADR-037-arithmetic-overflow-trap.md` | P0 |
| TC-02-18 | 正常 | ADR-038 位运算（`&`/`\|`/`^`/`<<`/`>>`）与 `bytes_len`/`bytes_get`/`bytes_slice`/`bytes_concat`（opcode 35..43、KSIR 20/21） | 与独立 Rust oracle 逐项一致；`bytes` typed JSON 输入经 `knot run --target lbm02-sc` 与 `lbm-sc-cli` 执行，`outputs_digest`/`evidence_digest`/`module_hash`/`semantic_contract_hash` 完全一致；canonical 重编码与两次编译逐字节一致；0.1/0.2 golden vectors 零漂移 | `knotlang_sc_differential.rs::differential_adr038_bitwise_and_shift_match_rust_reference`、`differential_adr038_bytes_builtins_match_rust_reference`、`differential_adr038_cli_evidence_matches_lbm_sc_cli`；`knotlang/knot-ksir/tests/adr038.rs`；`knotlang/knot-sema/tests/adr038.rs`；`knotlang/knot-parser/tests/adr038.rs`；`docs/decisions/ADR-038-stage-a-bitwise-and-bytes-primitives.md` | P0 |
| TC-02-19 | 异常 | ADR-038 移位 ≥ 64、`bytes_get`/`bytes_slice` 越界、动态 `bytes_concat` 长度超 `MAX_BYTES_LEN = 65536` 与 65536 边界 | 分别 `TRAPPED(SC-T008)`、`SC-T001`、`SC-T009`；`ok:false ⇒ exit 1`、无部分输出、`trap_location` 指向触发指令、evidence 确定性；65536 边界正常返回 | `sc/lbm-sc-runtime/src/tests.rs`；`knotlang_sc_differential.rs::differential_adr038_traps_match_stable_codes_and_evidence`；`knot-cli/tests/cli.rs::stage_a_adr038_shift_overflow_traps_with_sc_t008_and_exact_location`；`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` | P0 |
| TC-02-20 | 正常/回归 | ADR-039 泛型函数单态化在 0.2 Stage A 下执行：显式/推断类型实参、多类型参数、`Option<T>` 构造与 `match` 解包、泛型调用泛型、局部类型注解 | 与独立 Rust oracle 逐项一致；两次编译 `binary`/`binary_hash`/`ksir_hash`/`semantic_contract_hash` 一致；canonical 重编码逐字节一致；`knot run --target lbm02-sc` 与 `lbm-sc-cli` 的 `outputs_digest`/`evidence_digest`/`module_hash` 一致；两份 golden vectors 与 pilot 快照零漂移 | `tests/suite/tests/knotlang_sc_differential.rs::differential_adr039_inferred_and_explicit_generic_functions_match_rust_reference`、`differential_adr039_generic_match_and_cfg_inlining_match_rust_reference`；`tests/suite/tests/knotlang_generics.rs::adr039_two_clis_produce_identical_evidence_for_generic_program`；`docs/decisions/ADR-039-frontend-generic-function-monomorphization.md` | P0 |

## H. 兼容性与 fail-closed（TC-CM）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-CM-01 | 兼容 | 0.1 目标下编译 Stage A 源码；0.2 目标下读 `LBM0` 二进制 | 双向拒绝，`K301/ADR-034` 或 `unsupported-format` | `knotlang-0.2.json::diagnostic/abi1-rejects-structure-k301`、`diagnostic/abi1-rejects-array-set-k301`；`knot-cli/tests/cli.rs::stage_a_source_rejected_by_lbm01_target_with_adr034`、`cross_abi_binaries_are_rejected_by_magic_dispatch`；`S3` | P0 |
| TC-CM-02 | 异常 | LBM02SC 截断、magic/ABI/版本/section code 篡改、binding 位翻转、尾部追加字节 | decode 与 verify 确定性拒绝（10 类向量） | `knotlang-0.2.json::binary/truncate-empty`、`truncate-header`、`truncate-section`、`magic-tamper`、`lbm0-magic`、`abi-tamper`、`version-tamper`、`section-code-tamper`、`binding-bit-flip`、`trailing-byte`；`sc/lbm-sc-core/src/tests.rs::decode_module_rejects_*` | P0 |
| TC-CM-03 | 异常 | 未知 opcode、非法 bool、未知 tag、长度/深度溢出、重复或乱序 section、type index 越界 | fail-closed 且不 panic | `sc/lbm-sc-core/src/tests.rs::truncated_values_fail_closed` 等；`sc/lbm-sc-verifier/src/tests.rs::arbitrary_garbage_never_panics` | P0 |
| TC-CM-04 | 异常 | 4 种 0.2 畸形变异 + 双向跨 ABI 混淆（共 6 组） | 6/6 `ok=false, exit 1` | `S3`（`scripts/demo-scenarios.sh` security） | P0 |
| TC-CM-05 | 权限 | scratch 中伪造 `gate_eligible=true` 但 `capability_escapes=1` 的 rollout 报告 | `lbm-release-gate --mode pilot` 拒绝 | `S3`；`tests/suite/tests/release_gate.rs` | P0 |
| TC-CM-06 | 回归 | 12 个 cargo-fuzz 目标冒烟（11 个纳入 ADR-034 D9 campaign，`capval_codec` 除外） | 无崩溃、无 panic、无断言违例 | `scripts/fuzz-targets.sh`；`tests/suite/tests/fuzz_smoke.rs`、`knotlang_fuzz.rs`、`crates/lbm-fuzz/tests/campaign.rs` | P0 |
| TC-CM-07 | 边界 | 确定性不可信输入变异（≤200 次固定种子） | 仅产出稳定诊断或拒绝，无 panic | `tests/suite/tests/knotlang_fuzz.rs` | P2 |
| TC-CM-08 | 异常 | 未知 CLI flag、多余位置参数、非法 `--input`、提供给 `verify` 的源码文件 | JSON envelope `ok:false, exit 1` | `knot-cli/tests/cli.rs::unknown_flag_and_extra_positional_are_rejected`、`verify_rejects_source_input`；`E1` | P2 |
| TC-CM-09 | 兼容 | 冻结 0.1 目标下编译 ADR-038 位运算与 `bytes` 内建 | 两项均报 `K301 DEFERRED`，消息含 `ADR-038` 与 `--target lbm02-sc`；0.1 协议与 canonical 字节零漂移 | `knot-cli/tests/cli.rs::stage_a_adr038_bytes_builtins_deferred_under_frozen_01_with_hint`；`knotlang/knot-sema/tests/adr038.rs::abi1_adr038_syntax_is_deferred_with_explicit_hint`；`docs/decisions/ADR-038-stage-a-bitwise-and-bytes-primitives.md` | P0 |
| TC-CM-10 | 回归 | Stage A 内联变量捕获：被调函数形参与调用方同名，且实参为引用该同名运行时槽的表达式（`first_of(a + b, true)`、`id<T>(a + b)`） | 被调参数与局部绑定 alpha-renaming 为 `__inl{depth}_{name}`，不再自引用或类型串扰；不再误报 `MAX_INLINE_DEPTH` 或 `local type differs`；结果与独立 Rust oracle 一致 | `knotlang/knot-sc-lower/src/codegen.rs::rename_bound_vars`；`tests/suite/tests/knotlang_sc_differential.rs::differential_adr039_inferred_and_explicit_generic_functions_match_rust_reference` | P0 |
| TC-CM-11 | 回归 | 嵌套控制流调用作为实参（如 `first<u64, bool>(id(a + b), a > b)`、`result_err_unwrap_or_any(option_to_result_any(...), true)`），V3 静态局部槽类型可能为 Bool 与 U64 | 实参先求值、再从推进后的 `codegen_next_local` 分配外层参数槽，内层与外层局部区间互不重叠；不再报 `V3 ... conflicting local types Maybe(Bool) and Maybe(U64)`；结果与独立 Rust oracle 一致 | `knotlang/knot-sc-lower/src/codegen.rs::emit_cfg_call`；`tests/suite/tests/knotlang_sc_differential.rs::differential_adr039_nested_cfg_calls_reserve_disjoint_local_slots`；`tests/suite/tests/knotlang_stdlib.rs::stdlib_generic_api_monomorphizes_across_types_and_nested_calls`；`docs/guide/EXAMPLES.md` | P0 |

## I. 场景化验收、性能与放行（TC-RG）

| ID | 场景 | 输入 / 前置条件 | 预期结果 | 自动化锚点 | 优先级 |
|---|---|---|---|---|---|
| TC-RG-01 | 正常 | `E1 harmony-ledger`、`E2 capability-authority` | H1–H7 全 Valid、7 组 oracle、deny-by-default + 授权 + 宿主拒绝 | `scripts/examples.sh` | P0 |
| TC-RG-02 | 正常 | `E3 multi-module`、`E4 structured-domain`、`E5 fail-closed` | 拓扑与传递哈希、7 组 typed JSON + 独立 TCB、三类负例门禁 | `scripts/examples.sh` | P0 |
| TC-RG-03 | 正常 | `E6 snake-kernel`、`E7 branch-helpers` | 确定性回放 + 递归/缺返回拒绝 | `scripts/examples.sh` | P1 |
| TC-RG-04 | 正常 | `S1 functional`、`S2 performance`、`S3 security` | 三场景能力 demo 全通过，产物留在 `target/demo-scenarios/` | `scripts/demo-scenarios.sh --scenario all` | P0 |
| TC-RG-05 | 回归 | 双栈性能门禁与跨语言对比 | 0.1 12 项 + 0.2 6 项在 CI 10.0 因子内；`step(12345)=903711` 经 Rust oracle 校正 | `scripts/bench.sh 10.0`、`scripts/bench-sc.sh 10.0`、`scripts/bench-compare.sh --skip-competitors`；`tests/suite/tests/performance.rs` | P1 |
| TC-RG-06 | 回归 | 治理断言与依赖策略 | `governance.rs` 全过（973 tests、19 KnotLang crates、12 fuzz targets / 11 campaign、17 评审 crate）、`cargo deny check` 通过 | `tests/suite/tests/governance.rs`；`./scripts/check.sh` | P0 |
| TC-RG-07 | 权限 | 生产放行外部证据（手工 / 组织流程） | 72h × 11 目标 campaign、17 crate 外部评审、真实五阶段 rollout 证据齐备；`pilot ready / production blocked` 仅在此后改变 | `scripts/fuzz-campaign.sh`、`crates/lbm-release-gate`、ADR-020/023/034 D9（手工核验，不得伪造） | P0 |
| TC-RG-08 | 回归 | pilot 放行门禁快照 | digest `a21a745d…` 在未提交真实生产证据前保持不变 | `tests/suite/tests/release_gate.rs`；`lbm-release-gate --mode pilot` | P0 |
| TC-RG-09 | 权限 | ADR-035 有界循环与可变局部赋值提案的治理边界；尝试在 KnotLang 层引入 `for`/`while` 或复用 `STORE_LOCAL` 槽可变赋值 | ADR-035 明确 `proposed / NOT ADOPTED`，本轮不引入有界循环与可变局部赋值，不扩展 `LBM02SC` 指令或 V3/V8 规则；维持纯函数式规则内核 + 宿主驱动帧循环（`06-snake-kernel`），0.1 冻结协议、Stage A 与 `pilot ready / production blocked` 门禁不变 | `docs/decisions/ADR-035-bounded-loops-proposal.md`；`tests/suite/tests/governance.rs::snake_kernel_example_and_stage_a_cfg_local_slot_repair`；`E6`；`sc/lbm-sc-verifier/src/tests.rs::v8_rejects_budgets_over_policy_and_core_ceilings`；`TC-02-12` | P0 |
| TC-RG-10 | 正常 | `knot --help` 帮助文本 | 声明双目标 `LBM 0.1 / LBM 0.2 Semantic Contract Stage A`，`verify` 说明按 magic 分发，`run` 说明独立验证后执行 | `knotlang/knot-cli/src/main.rs::print_help` | P3 |
| TC-RG-11 | 正常/异常 | `E8 host-stubs`：`scripts/gen-host-stub.py --self-test`，基于 `entry_signature`/`input_template` 生成 Python/Rust 宿主骨架 | 10 项自检通过：默认输入运行、畸形输入拒绝、`TRAPPED(SC-T005)` envelope 处理、Rust stub 语法检查、4 类畸形 inspect envelope fail-closed；产物仅落临时目录 | `scripts/examples.sh`（`host-stubs`）；`scripts/gen-host-stub.py --self-test`；`docs/guide/HOST-STUBS.md` | P1 |
| TC-RG-12 | 正常/异常 | `E9 stdlib`：六模块 41 个 `pub fn` 目录（含 10 个泛型 API，兼容旧 31 个 `u64` 签名）+ `knot fmt --check` + 双入口 12 组 typed JSON 输入（含 `bytes`/`hash256`）+ 畸形输入 | 目录与两个示例入口符合规范格式；`entry_signature` 为 `["Option_u64","Result_u64_u64","u64"] -> u64`；12 组输出与独立 Python oracle 一致；两套 CLI 的 `outputs_digest`/`evidence_digest` 与 `module_hash`/`semantic_contract_hash` 一致；畸形输入 fail-closed | `scripts/examples.sh`（`stdlib`）；`tests/suite/tests/knotlang_stdlib.rs`；`docs/guide/STDLIB.md`、`docs/guide/FORMATTER.md` | P1 |
| TC-RG-13 | 正常/异常 | `E10 lsp`：`scripts/knot-lsp.py --self-test` 与真实 stdio `initialize`/`shutdown`/`exit` | 合法文档零诊断、非法文档 `K301` 行列映射、格式化编辑与幂等、标准库补全、`K301` hover、未知方法 `-32601`、Content-Length 分帧与 stdio 握手全通过；畸形帧 fail-closed | `scripts/examples.sh`（`lsp`）；`scripts/knot-lsp.py --self-test`；`docs/guide/LSP.md` | P2 |
| TC-RG-14 | 正常/异常 | LSP 语义导航：`documentSymbol`、`definition`（本模块 + `import` 模块）、`signatureHelp`、`Enum::` 变体补全、语义 hover、`import` 边界 | 本地声明优先、导入 `pub fn` 返回真实 `file://` URI 与行列；调用内 `activeParameter` 正确；`Enum::` 仅返回该枚举变体；非法路径/超 16 模块/超 1 MiB 的 `import` fail-closed 跳过；stdio `initialize` 声明全部新能力 | `scripts/knot-lsp.py --self-test`；`scripts/examples.sh`（`lsp`）；`docs/guide/LSP.md` | P2 |
| TC-RG-15 | 正常/异常 | LSP 多模块诊断路由：同目录 `import "helper";`、导入模块含 `K301`、无法归属的诊断 | 当前文档目录插入 `--module-path` 首位，同目录导入不再误报 `K201 unknown module`；导入模块 `K301` 归属到该模块已打开的 `file://` URI 与准确行号，不污染当前文档；无法解析位置的诊断丢弃，fail-closed | `scripts/knot-lsp.py --self-test`；`scripts/examples.sh`（`lsp`）；`docs/guide/LSP.md` | P2 |
| TC-RG-16 | 正常/异常 | LSP 未保存缓冲区覆盖：`didChange` 修改导入模块 `pub fn` 名/返回类型、`didClose` 回退磁盘、补全与定义跟随内存快照 | 内存导入模块物化到最高优先级 overlay，`knot check` 不读取陈旧磁盘内容；改名后依赖方收到 `K201 undefined function`，返回类型错误归属到导入模块准确行号；`didClose` 后依赖方诊断刷新并回退磁盘；补全/定义仅反映内存符号 | `scripts/knot-lsp.py --self-test`；`scripts/examples.sh`（`lsp`）；`docs/guide/LSP.md` | P2 |
| TC-RG-17 | 正常 | `E11 generics` 与 LSP 泛型感知：`fn identity<T>(x: T) -> T` 及 `identity<u64>(7)` 调用的文档符号、导出符号、hover、signatureHelp、completion 与泛型源码 `formatting` | `documentSymbol`/hover/signatureHelp 显示 `<T>` 类型参数，`activeParameter` 正确跳过 `<u64>`；completion 含泛型 stdlib API 与 ADR-038 `bytes_*` 内建；已规范格式源码返回空编辑；E11 6 组 oracle 与两套 CLI 证据一致 | `scripts/examples.sh`（`generics`）；`scripts/knot-lsp.py --self-test`；`docs/guide/LSP.md`、`docs/guide/EXAMPLES.md` | P2 |

---

## 测试准备与缺陷流转提醒

1. 本表可作为测试执行清单上传到项目资料库，并创建测试执行事项分配给测试同学；建议按模块（前端 / Harmony / 授权 / 模块链接 / 0.1 / 0.2 / 安全 / 性能）拆分事项，关联回 ARCH-003 §13、ADR-034 与对应用例 ID。
2. 执行中发现缺陷时，按标准 Bug 描述记录：复现环境、版本、账号/策略、前置条件、复现步骤、实际结果、期望结果、截图/日志、影响范围及对应 TC-ID；创建事项分配研发并关联原需求或用例。
3. 研发修复后需补充修复说明与影响范围，并针对该 TC-ID 及其相邻场景执行回归，再把结果更新到事项中通知产品或测试负责人验收。
4. 所有本地 demo 与门禁全绿均**不构成**生产放行结论；涉及线上事故时优先确认影响范围、止损方案与回滚预案。
