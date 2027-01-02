# 由 `entry_signature` 自动生成宿主 Stub

本指南说明如何用 `scripts/gen-host-stub.py` 从 0.2 Stage A 的 `inspect` 输出生成
Python / Rust 宿主骨架，并在每次内核调用时做 fail-closed 证据校验。

## 1. 「规则内核 + 宿主」分工

LBM 0.2 Stage A（KnotLang）是**纯函数式规则内核**：无循环、无可变全局变量、无 I/O，
一次 `knot run` 只完成一次确定性状态转移。交互式或长期运行程序必须拆成两层：

* **规则内核**：由 `main` 声明的入口签名 `entry_signature`（参数类型表达式与返回类型）
  和 `input_template`（按声明顺序给出的规范默认输入）描述输入边界；经
  `knot build --target lbm02-sc` 编译并由 `knot verify` 独立验证后执行。
* **宿主**：拥有帧循环、事件/键盘、渲染、状态推进和调度；把每帧状态编码成
  `knot run --input` 接受的 typed JSON 数组，再依据 `outputs` 更新下一帧状态。

`examples/knotlang/06-snake-kernel/play.py` 是手写宿主的范例：它调用 `step(...)`
内核并逐帧核对证据。本脚本把「读 `entry_signature` / `input_template` ->
生成默认输入 -> 校验 `knot run` 证据」这段重复工作自动化，消除手写输入编码与
证据核对的偏差。

`knot inspect --target lbm02-sc --json <file>`（源码或 `LBM02SC` 二进制）与
`lbm-sc-cli inspect` 输出一致的 `abi_version: 2`、`module_hash`、
`semantic_contract_hash`、`entry_signature` 与 `input_template`。

## 2. 生成命令

脚本为纯标准库 Python 3，不依赖第三方包；默认输出到 `target/host-stub/`：

```sh
# 方式 A：由 .knot 源码自动调用 target/debug/knot inspect
python3 scripts/gen-host-stub.py \
  --source tests/fixtures/knot-sc/typed-input/main.knot \
  --out target/host-stub --lang all

# 方式 B：直接消费 knot / lbm-sc-cli 的 inspect JSON
knot inspect --target lbm02-sc --json examples/knotlang/04-structured-domain/main.knot \
  > target/host-stub/inspect.json
python3 scripts/gen-host-stub.py \
  --inspect target/host-stub/inspect.json \
  --out target/host-stub --lang all

# 端到端自检（全部产物写入系统临时目录，不在仓库留下脏文件）
python3 scripts/gen-host-stub.py --self-test
```

参数：

| 参数 | 说明 |
|---|---|
| `--inspect <json-file>` | `knot inspect --target lbm02-sc --json` 或 `lbm-sc-cli inspect` 的输出 |
| `--source <file.knot>` | KnotLang 源码，自动调用 `--knot` 指定的 `knot inspect` |
| `--self-test` | 用仓库真实夹具生成并运行 stub、校验 Rust 语法与 fail-closed 分支 |
| `--out <dir>` | 输出目录，默认 `target/host-stub` |
| `--lang python\|rust\|all` | 生成语言，默认 `all` |
| `--knot <path>` | `knot` 可执行文件路径，默认 `target/debug/knot` |

产出两个文件：

* `host_stub.py`（可执行）：Python 宿主骨架。
* `host_stub.rs`：可放进宿主 Rust 项目的模块。

### Fail-closed 输入门禁

生成器在写出任何文件前严格校验 inspect 信封，任一项不满足即非零退出：

* 缺少 `abi_version` / `entry_signature` / `input_template` / `module_hash` /
  `semantic_contract_hash`，或 `ok` 非 `true`、`magic` 非 `LBM02SC0`；
* `abi_version != 2`、`module_hash` / `semantic_contract_hash` 不是小写 64 位十六进制；
* `entry_signature.entry_function != 0`、非法类型表达式（仅接受 `unit`、`bool`、
  `u64`、`bytes`、`hash256`、具名结构/枚举、规范 `(T1, T2)` 元组与 `[T; N]` 数组；
  深度上限 32、数组长度上限 4096）；
* `input_template` 与参数个数不符、含非法字节/哈希字面量或非 canonical hex：
  `bytes` 必须是 `"0x"` + 偶数个小写十六进制字符，`hash256` 必须是 `"0x"` + 64 个
  小写十六进制字符；裸 hex、`"0X"`、大写字母和奇数位 hex 一律拒绝；
* JSON 中出现重复键。

这与 `sc/lbm-sc-core/src/input.rs` 的 `parse_typed_inputs` 及
`docs/guide/KNOTLANG.md` 中的 typed JSON 规范一致。

## 3. Python stub 用法

生成的 `host_stub.py` 内嵌 `ENTRY_SIGNATURE`、`DEFAULT_INPUT`（来自 `input_template`）、
`MODULE_HASH`、`SEMANTIC_CONTRACT_HASH` 以及 `INSPECTED_FILE`，仅用标准库运行：

```sh
python3 target/host-stub/host_stub.py \
  --binary target/examples/structured-domain/a.lbm02sc

# 宿主帧循环传入自定义 typed JSON（字面量或 JSON 文件）
python3 target/host-stub/host_stub.py \
  --binary target/examples/structured-domain/a.lbm02sc \
  --input '[{"x":3,"y":4},[{"id":9,"amount":10},{"id":8,"amount":20}],true]'

# 期望一次稳定 trap 时显式声明，避免把意外 trap 当成正常帧
python3 target/host-stub/host_stub.py \
  --binary target/examples/structured-domain/trap.lbm02sc --expect-trap
```

默认调用等价于：

```sh
knot run --target lbm02-sc --json --input '<DEFAULT_INPUT>' <binary>
```

每次调用都会执行 `validate_run_envelope`，全部通过后打印一行 JSON 摘要
（`ok`、`status`、`outputs`、`evidence_digest`、`module_hash`、
`semantic_contract_hash`、`policy_hash`、`outputs_digest`、`fuel_consumed`、
`memory_peak`），宿主进程返回 0；任何校验失败打印 `HOST-STUB FAIL: ...` 并返回 2。
**stub 只读取并验证 CLI 返回的证据，不构造、不缓存、不伪造任何证据。**

校验清单：

1. `ok` 为布尔值、`abi_version == 2`（信封与 `evidence` 两处）、`evidence` 对象存在；
2. `evidence_digest`、`policy_hash`、`outputs_digest` 为规范小写 64 位十六进制；
3. `evidence.module_hash == MODULE_HASH`、
   `evidence.semantic_contract_hash == SEMANTIC_CONTRACT_HASH`（与 inspect 值一致）；
4. `evidence` 字段集精确等于 `lbm_sc_runtime::ExecutionEvidence` 的 12 个字段，
   `status` 为 `RETURNED` 或 `TRAPPED(SC-Tnnn)`，`outputs_count == len(outputs)`；
5. **重算 `evidence_digest`**：
   `sha256("LBM02SC-EVIDENCE-V0.1" || canonical_evidence_json(evidence))`，
   必须与信封中的 `evidence_digest` 完全一致；
6. `ok: true` 时 `knot` 退出码必须为 0 且无 trap；
7. `ok: false` 时 `knot` 退出码必须非 0、`status` 必须为 `TRAPPED(SC-Tnnn)`、
   `outputs` 必须为空；默认拒绝意外 trap，传入 `--expect-trap` 才接受该次验证过的
   trap 证据。若无完整证据信封（例如输入解码失败或二进制验证失败），直接 fail-closed。

宿主可直接复用 `validate_run_envelope(envelope, exit_code)` 与
`compute_evidence_digest(evidence)`：把 `knot run` 的原始 stdout 与进程退出码交给它们，
不要自行拼装 `evidence` 字段。

## 4. Rust stub 用法

`host_stub.rs` 只需宿主项目声明 `serde_json = "1"`，其余全部来自 `std`
（含一个 std-only SHA-256 实现，无需额外 `sha2` 依赖）。可将文件作为模块引入宿主项目：

```rust
mod host_stub;

use host_stub::{DEFAULT_INPUT_JSON, invoke_and_verify, validate_inspect_envelope};

fn host_tick(knot: &str, binary: &str, frame_input: &str) -> Result<(), host_stub::HostError> {
    let identity = host_stub::parse_embedded_inspect()?;
    assert_eq!(identity.module_hash, host_stub::MODULE_HASH);
    let evidence = invoke_and_verify(knot, binary, frame_input)?;
    assert_eq!(evidence.module_hash, identity.module_hash);
    assert_eq!(evidence.semantic_contract_hash, identity.semantic_contract_hash);
    assert_eq!(evidence.evidence_digest.len(), 64);
    Ok(())
}
```

主要 API 与断言：

| 符号 | 用途 |
|---|---|
| `INSPECT_JSON` | 生成时捕获的完整 inspect 信封字符串常量 |
| `ENTRY_SIGNATURE_JSON` / `DEFAULT_INPUT_JSON` | 入口签名与默认输入模板的 JSON 字符串 |
| `validate_inspect_envelope(&Value) -> Result<InspectIdentity, HostError>` | 用 `serde_json` 解析并校验 inspect 信封、类型表达式与规范 hex，且与生成常量一致 |
| `parse_embedded_inspect() -> Result<InspectIdentity, HostError>` | 解析内嵌的 `INSPECT_JSON` |
| `validate_run_envelope(&Value, i32) -> Result<RunEvidence, HostError>` | 与 Python 等价的 run 证据校验（含重算 `evidence_digest`、trap 与退出码关系） |
| `canonical_evidence_json` / `evidence_digest` / `sha256_hex` | 规范证据 JSON 与 `LBM02SC-EVIDENCE-V0.1` 域分离 SHA-256 |
| `invoke_and_verify(knot, binary, input_json)` | 调用 `knot run --target lbm02-sc --json --input ...` 并校验 |
| `#[cfg(test)] mod tests` | 常量、内嵌 inspect、默认输入与 FIPS SHA-256 已知向量的内置断言 |

自检在存在 `rustc` 时用 `rustc --edition 2024 --emit=metadata` 校验生成文件语法与类型
（使用临时目录中的最小 `serde_json` API shim，避免依赖仓库预编译产物）；无 `rustc`
时输出 `SKIP` 并说明原因。

## 5. 证据校验边界

Stub 验证的是**单次内核执行**的证据链，不是整个宿主程序的正确性：

* `ExecutionEvidence` 与 `evidence_digest` 只覆盖 `abi_version`、`module_hash`、
  `semantic_contract_hash`、`policy_hash`、`verifier_version`、`status`、
  `outputs_digest`、`outputs_count`、`emitted_count`、`fuel_consumed`、
  `memory_peak`、`timestamp`。宿主帧循环、输入调度、键盘/渲染、外部状态与外部 I/O
  **不进入 LBM02SC 证据链**。
* `policy_hash` 是执行时绑定的宿主策略哈希；它说明内核按给定策略运行，但
  **不证明宿主的确定性、公平性或业务正确性**。
* 因此宿主确定性必须靠外部约束：固定编译产物与 `--effect`/`--grant` 策略、
  记录/重放每帧 typed JSON 输入序列、把每步 `outputs` 与 `evidence_digest` 写入
  可复现的重放日志、用独立 oracle 复核状态转移（如 `06-snake-kernel/play.py`），
  并用独立 TCB `lbm-sc-cli` 交叉比对 `module_hash`、`semantic_contract_hash` 与
  `evidence_digest`。任何跳过 stub 校验直接采信 `outputs` 的宿主路径都会破坏这条边界。

## 6. 与 `scripts/examples.sh` 的集成方式

本节只描述推荐用法，不改动 `scripts/examples.sh`。现有套件在
`target/examples/structured-domain/` 下产出 `inspect.json`、`a.lbm02sc`、
`template.json`、`run-template.json`、`sc-run-template.json` 等文件，可直接作为
生成器的输入与 stub 的验证目标：

```sh
./scripts/examples.sh --example structured-domain

OUT=target/examples/structured-domain
python3 scripts/gen-host-stub.py \
  --inspect "$OUT/inspect.json" \
  --out "$OUT/host-stub" --lang all
python3 "$OUT/host-stub/host_stub.py" --binary "$OUT/a.lbm02sc"
```

若希望把生成与校验纳入自动化，可在 `scripts/examples.sh` 的 E4 `structured_domain()`
完成 `inspect.json` / `a.lbm02sc` 产出之后追加上述两步（以及
`sc-run-template.json` 与 stub 摘要的 `evidence_digest` 一致性比对）；E6
`snake-kernel` 的 `play.py` 说明宿主帧循环如何消费内核输出。保持
`scripts/examples.sh` 与 `scripts/check.sh` 现有基线不变时，可直接用
`python3 scripts/gen-host-stub.py --self-test` 独立执行同一套 fail-closed 验证，
不改动示例套件的产物和退出码契约。
