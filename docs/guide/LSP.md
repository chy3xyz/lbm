# KnotLang LSP 桥接（`scripts/knot-lsp.py`）

`scripts/knot-lsp.py` 提供仅依赖 Python 标准库的 LSP 3.17 子集实现，作为 `knot`
CLI 的薄客户端：诊断来自 `knot check --json`，格式化来自 `knot fmt --json`，
诊断码说明来自 `knot explain --json`。语义导航（文档符号、跳转定义、签名帮助、
符号感知 hover/补全）仅从当前文档、`import` 的模块与 `stdlib/knotlang/` 目录
静态推导；它不绕过编译器或验证器，也不引入独立语义实现。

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
| `textDocument/didOpen` / `didChange` / `didSave` | 维护内存文档并发布 `textDocument/publishDiagnostics`（当前文档、导入模块及依赖方分别归属；未保存缓冲区优先于磁盘内容） |
| `textDocument/didClose` | 清除文档、发布空诊断并刷新依赖方诊断（回退磁盘模块内容） |
| `textDocument/formatting` | 返回整篇 `TextEdit`；已规范格式时返回空数组 |
| `textDocument/documentSymbol` | 返回 `fn`（含 ADR-039 `<T, U>` 类型参数）、`struct`/`enum`/`type`、`let`、`capability` 符号及行列范围 |
| `textDocument/definition` | 当前文档声明优先（取光标之前最近声明）；否则解析 `import "<name>";` 对应 `<name>.knot` 的 `pub` 声明并返回其 `file://` URI 与范围 |
| `textDocument/signatureHelp` | 在 `name(...)` 或 `name<T>(...)` 调用内返回函数签名（含类型参数）与 0-based `activeParameter`；覆盖本模块与已导入模块 |
| `textDocument/hover` | 文档/导入符号签名（含泛型声明）优先，其次诊断码目录、关键字、内建与类型 |
| `textDocument/completion` | 关键字、内建（含 ADR-038 `bytes_*` 与 ADR-039 泛型 stdlib API）、类型、标准库 `pub fn`、当前文档与导入模块符号；在 `Enum::` 后仅返回该 enum 的变体补全 |

`import` 解析只接受不含路径分隔符与 `..` 的简单模块名（与 `knot-compiler`
的 `<module-path>/<name>.knot` 映射一致），最多 16 个模块、单模块 1 MiB；
无法读取或解码时 fail-closed 地跳过，不伪造定义。

诊断 range 由 `knot check --json` 的 `location`（`file:line:column`，1-based）
映射到 LSP 0-based 行列；无位置的三源/Harmony 诊断落在 `(0,0)` 并保留完整消息
与 `help`。列偏移按源码字节近似，非 ASCII 行请按字节位置理解。

多模块诊断路由与未保存缓冲区：`knot check` 运行在临时副本上，桥接器会把当前
文档所在目录插到 `--module-path` 最前面（与语义补全/定义解析顺序一致），避免
同目录 `import "helper";` 被误报为 `K201 unknown module`。对导入链上编辑器
已打开的模块，桥接器将其未保存内存内容物化到最高优先级的临时 overlay 目录，
使 `knot check`、补全、定义与 hover 都基于同一份内存快照；关闭文档后回退到
磁盘内容。诊断按 `location` 的文件部分归属到当前文档或已解析的导入模块 URI
（优先命中编辑器已打开的文档 URI），并在 `didChange` / `didClose` 时同步刷新
导入该模块的其他已打开文档；无法解析归属位置的诊断直接丢弃，不再错误挂到
当前文档行号上。导入解析集合仍受上述路径干净性与大小上限约束，fail-closed。

## 边界与验收

- 仅处理 `Content-Length` 分帧的 JSON-RPC 2.0；畸形帧、缺失长度或超长帧直接
  失败关闭，不产出半条响应。
- 未知请求返回 `-32601 Method not found`；通知不回包。
- 源码保存在临时目录并逐份清理；LSP 不修改用户文件（`formatting` 只返回编辑）。
- `scripts/examples.sh --example lsp`（E10）执行 `--self-test` 与真实 stdio
  握手，覆盖能力声明、文档符号、本地与导入定义、签名帮助、语义补全、enum 变体
  补全、泛型声明与 `name<T>(...)` 调用的符号/签名/hover、多模块诊断路由、未保存
  缓冲区覆盖与依赖方诊断刷新；编辑器可用性不替代生产放行门禁。

参见 `docs/guide/FORMATTER.md`、`docs/guide/STDLIB.md` 与 `docs/guide/HOST-STUBS.md`。
