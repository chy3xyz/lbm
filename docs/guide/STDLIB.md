# KnotLang 标准库模块目录

`stdlib/knotlang/` 提供一组纯函数、无能力调用、可复用的模块。所有顶层声明均
显式标注 `pub`，可直接配合 `--require-pub` 使用（ADR-036）。模块名与文件名
一致，`import "<name>"` 解析为 `<module-path>/<name>.knot`；由于链接器采用扁平
符号表，跨模块函数名不得重名。

## 模块清单

| 模块 | 目标 | 导出函数 | 说明 |
|------|------|----------|------|
| `math` | LBM 0.1 / 0.2 Stage A | `min`, `max`, `clamp`, `abs_diff` | `u64` 纯算术；`clamp` 要求 `lo <= hi` |
| `logic` | LBM 0.1 / 0.2 Stage A | `select`, `both`, `either`, `negate` | 布尔组合与短路 `&&` / `||` |
| `option` | 仅 0.2 Stage A | `option_unwrap_or`, `option_is_some`, `option_is_none`, `option_map_u64`, `option_to_result` | `Option<u64>` 解包、判定、变换与转换 |
| `result` | 仅 0.2 Stage A | `result_unwrap_or`, `result_is_ok`, `result_err_unwrap_or`, `result_map_u64`, `result_to_option` | `Result<u64, u64>` 解包、判定、变换与转换 |
| `array` | 仅 0.2 Stage A | `sum2`, `sum3`, `sum4`, `get_or`, `get_or4`, `set2`, `set4`, `contains4`, `max2` | 固定长度数组读取、成员判定与函数式更新；越界 `get_or*` 返回 `fallback`，越界 `set4` 返回原数组 |
| `bytes` | 仅 0.2 Stage A | `bytes_eq`, `bytes_ne`, `hash_eq`, `hash_of_bytes` | `bytes` / `hash256` 结构相等与 `hash()` 摘要；仅用 Stage A 已有 `==` / `!=` 与 `hash()`，无新 opcode |

`Option` / `Result` 变体由 Stage A 内建枚举定义；`Result<u64, u64>` 的 `Err`
分支可通过 typed JSON 输入（如 `{"case":"Err","payload":9}`）传入。`bytes` /
`hash256` 输入使用 canonical typed JSON 的 `"0x"` 小写前缀（`bytes` 为偶数位
十六进制，`hash256` 为 64 位十六进制）；`bytes` / `hash256` 的相等比较与
`hash(bytes)` 仅适用于 0.2 Stage A（ABI 2）。

## 用法

```bash
knot check examples/knotlang/08-stdlib/main.knot \
  --target lbm02-sc --require-pub --module-path stdlib/knotlang
knot run examples/knotlang/08-stdlib/main.knot \
  --target lbm02-sc --require-pub --module-path stdlib/knotlang \
  --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50},4]' --json
```

0.1 目标下只需导入 `math` 与 `logic`（仍可叠加 `--require-pub`）；导入任何
Stage A 专属模块时，0.1 目标按既有 `K301 DEFERRED` 边界拒绝。

## 验收

- `scripts/examples.sh --example stdlib`（E9）：`fmt --check`、双入口编译与独立
  TCB 验证、12 组独立 Python oracle（含 `bytes` / `hash256` typed JSON 输入）、
  fail-closed 非法输入与两套 CLI 证据一致性。
- `tests/suite/tests/knotlang_stdlib.rs`：目录格式化幂等与 31 个 `pub fn` 签名
  目录、Stage A 六模块双入口确定性链接与独立验证、样例输出与证据摘要一致性、
  冻结 0.1 下标量模块验证。

标准库只提供语言内可表达的确定性纯函数，不引入宿主 I/O、能力授权或运行期状态；
生产放行仍受 ADR-020 / ADR-023 / ADR-034 D9 门禁约束。
