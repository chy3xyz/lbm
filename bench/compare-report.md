# Cross-language workload comparison

- schema: `lbm-compare/1` · host: `macos/aarch64` · seed: `12345` · expected `step(seed)`: `903711`
- workload: `step(x) = ((x * 48271 + 1) % 1000003) + branch on (y % 7 == 0)`
- cold runs per implementation: 15

| Implementation | Runtime | Cold single (µs) | Kernel (ns/step) | × fastest (report) | Output | Note |
|---|---|---:|---:|---:|---:|---|
| KnotLang 0.1 (LBM ABI 1) | knot 0.3.0 (KnotLang 0.1, KSIR 0.1, LBM 0.1) | 2630.0 | 628 | 157.0 | 903711 | verified module + deterministic evidence on every call |
| KnotLang 0.2 Stage A (LBM02SC ABI 2) | knot 0.3.0 (KnotLang 0.1, KSIR 0.1, LBM 0.1) | 2217.4 | 1211 | 302.8 | 903711 | verified module + semantic contract hash + deterministic evidence |
| Rust (rustc -O) | rustc 1.100.1 (20ddd0171 2026-11-25) | 2476.7 | 4 | 1.0 | 903711 | unverified in-process loop; slope removes process start-up |
| C (clang -O2) | Apple clang version 21.0.0 (clang-2100.5.3.3) | 1454.7 | 4 | 1.0 | 903711 | unverified in-process loop; slope removes process start-up |
| LuaJIT | LuaJIT | 2614.2 | 9 | 2.2 | 903711 | unverified in-process loop; slope removes process start-up |
| Node.js (V8) | v22.23.4 | 24396.7 | 26 | 6.5 | 903711 | unverified in-process loop; slope removes process start-up |
| Bun (JavaScriptCore/V8) | 1.4.5 | 6238.0 | 7 | 1.8 | 903711 | unverified in-process loop; slope removes process start-up |
| Python 3 | Python 3.13.12 | 29656.3 | 54 | 13.5 | 903711 | unverified in-process loop; slope removes process start-up |

## Interpretation

- single_ns is median cold process latency; kernel_ns is incremental ns/step.
- KnotLang calls execute a verified, metered module and emit deterministic evidence every step.
- Competitor kernel_ns measures an unverified in-process function via two-point slope.
- kernel_ratio is relative to the fastest kernel_ns within this report.
- Ratios quantify the verification/evidence and runtime cost, not instruction-level equivalence.
