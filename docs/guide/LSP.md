# KnotLang LSP 桥接（`scripts/knot-lsp.py`）

`scripts/knot-lsp.py` 提供仅依赖 Python 标准库的 LSP 3.17 子集实现，作为 `knot`
CLI 的薄客户端：诊断来自 `knot check --json`，格式化来自 `knot fmt --json`，
hover 诊断码说明来自 `knot explain --json`，补全来自语言关键字、内建与
`stdlib/knotlang/` 导出函数。它不绕过编译器或验证器，也不引入独立语义实现。

## 启动

```bash
python3 scripts/knot-lsp.py --stdio [--target lbm01|lbm02-sc] [--module-path <dir>]
python3 scripts/knot-lsp.py --self-test
```

编辑器可将上述 `--stdio` 命令配置为 KnotLang 语言服务器；`--target` 与
`--module-path` 会透传给 `knot check`，以支持 0.2 Stage A 与外部标准库目录。

## 支持的能力

| 方法 | 行为 |
|---|---|
| `initialize` / `initialized` / `shutdown` / `exit` | 标准生命周期；`exit` 在未 `shutdown` 时返回 1 |
| `textDocument/didOpen` / `didChange` / `didSave` | 维护内存文档并发布 `textDocument/publishDiagnostics` |
| `textDocument/didClose` | 清除文档并发布空诊断 |
| `textDocument/formatting` | 返回整篇 `TextEdit`；已规范格式时返回空数组 |
| `textDocument/hover` | 诊断码 `K...` 返回目录说明；关键字、内建与类型返回简述 |
| `textDocument/completion` | 关键字、内建、类型与标准库 `pub fn` 导出 |

诊断 range 由 `knot check --json` 的 `location`（`file:line:column`，1-based）
映射到 LSP 0-based 行列；无位置的三源/Harmony 诊断落在 `(0,0)` 并保留完整消息
与 `help`。列偏移按源码字节近似，非 ASCII 行请按字节位置理解。

## 边界与验收

- 仅处理 `Content-Length` 分帧的 JSON-RPC 2.0；畸形帧、缺失长度或超长帧直接
  失败关闭，不产出半条响应。
- 未知请求返回 `-32601 Method not found`；通知不回包。
- 源码保存在临时目录并逐份清理；LSP 不修改用户文件（`formatting` 只返回编辑）。
- `scripts/examples.sh --example lsp`（E10）执行 9 项 `--self-test` 与真实
  stdio 握手；编辑器可用性不替代生产放行门禁。

参见 `docs/guide/FORMATTER.md`、`docs/guide/STDLIB.md` 与 `docs/guide/HOST-STUBS.md`。
