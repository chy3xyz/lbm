# KnotLang 确定性格式化器（`knot fmt`）

`knot fmt` 提供幂等、只改空白字符的源码格式化。它保留全部 token、字符串字面量
与注释原文，仅规范化缩进、行尾空白、连续空行与行尾符（统一为 LF）。

## 设计边界

- **词法失败即拒绝**：先调用 `knot_lexer::tokenize`，任何诊断（如 `K001`
  未闭合块注释）直接以统一 JSON envelope 失败退出，不产出半格式化文件。
- **只改空白**：按 `{` / `}` token 计算嵌套深度（自动忽略字符串与注释中的
  花括号），每行缩进为 4 空格 × 深度；连续空行压为一个，首尾空行删除。
- **不重排表达式**：`LBM02SC` canonical 编码绑定源码 span 与 `source_hash`，
  保持 token 与注释原文可让格式化变更完全可审计，避免隐式改写程序结构。
- **幂等**：`fmt(fmt(s)) == fmt(s)`；格式化保持可编译性与执行输出一致，
  但会改变源码 span 与 `module_hash`，因此应当显式执行而非在验证链中隐式触发。

## 用法

```bash
knot fmt <file>                 # 将格式化结果输出到 stdout
knot fmt <file> --write         # 原地更新文件
knot fmt <file> --check         # 仅检查，未规范化时退出码 1
knot fmt <file> --check --json  # 统一 JSON envelope
```

`--check` 与 `--write` 互斥；`--json` 输出包含 `command`、`ok`、`input`、
`changed`、`check`、`write` 与 `formatted` 字段。

## CI 与示例

`scripts/examples.sh --example stdlib` 会对 `stdlib/knotlang/*.knot` 与
`examples/knotlang/08-stdlib/main.knot` 执行 `knot fmt --check`，
`tests/suite/tests/knotlang_stdlib.rs` 则在 Rust 层校验全部文件的幂等性。
不对既有冻结夹具与 golden vector 源文件批量重排，以保持 0.1 / 0.2 哈希基线不变。
