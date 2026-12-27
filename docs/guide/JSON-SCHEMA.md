# JSON Schema validation of committed artifacts

`lbm-schema` validates the shape of committed machine-readable exports against
JSON Schema Draft 2020-12 documents in `tests/schemas/`. Generator drift
(`--check` / `--replay` in each producing tool) and structural shape are
**complementary gates**: a generator can produce a well-formed document with a
wrong field name, and a schema can catch a hand-edited or externally received
document without running the generator at all.

```sh
cargo run -q -p lbm-schema -- --root .            # validate the manifest (CI + check.sh)
cargo run -q -p lbm-schema -- --root . --list     # list schema → artifact pairs
cargo run -q -p lbm-schema -- --root . --json     # lbm-schema-report/1 summary
```

Every check reads the schema document, verifies `$schema` is
`https://json-schema.org/draft/2020-12/schema`, `$id` matches the manifest
entry, the artifact's `schema` field matches `$id`, then validates the full
document. Any failure exits nonzero and prints JSONPath-like locations
(`$.vectors[3].expect`).

## Manifest

| Schema ($id) | Schema document | Artifact |
|---|---|---|
| `lbm-vectors/1` | `tests/schemas/lbm-vectors-1.schema.json` | `tests/vectors/vectors.json` |
| `lbm-cli/1` | `tests/schemas/lbm-cli-1.schema.json` | `tests/schemas/examples/lbm-cli-1.json` (captured `lbm-cli version --json` output) |
| `lbm-capval-report/1` | `tests/schemas/lbm-capval-report-1.schema.json` | `tests/capval/report.json` |
| `lbm-capval-components/1` | `tests/schemas/lbm-capval-components-1.schema.json` | `tests/capval/components.json` |
| `lbm-capval-diagnostics/1` | `tests/schemas/lbm-capval-diagnostics-1.schema.json` | `tests/capval/diagnostics.json` |

The manifest is declared in `lbm_schema::ARTIFACTS`. Adding an export means
adding a schema document, a committed artifact (or example), a manifest entry
and a suite assertion. The manifest is checked for uniqueness and for
`$schema` / `$id` / `schema` consistency by `tests/suite/tests/schema.rs`.

## Supported Draft 2020-12 subset

The validator has no new third-party dependencies and implements a closed,
documented subset; unknown annotation keywords are ignored, while unsupported
`$ref` targets and unknown `type` names fail closed:

* `$defs`, `$ref` (`#/$defs/...` only);
* `type` (string or array of strings over `null`, `boolean`, `object`,
  `array`, `string`, `integer`, `number`);
* `properties`, `required`, `additionalProperties` (`true` / `false` / schema);
* `items`, `minItems`, `maxItems`, `minLength`, `maxLength`, `minimum`,
  `maximum`, `const`, `enum`, `anyOf`, `allOf`.

`pattern` and `format` are intentionally unsupported (they would require a
regex or IANA-format dependency); schemas use `minLength`/`maxLength` and
generator replay for exact hex/digest content. Recursion is bounded by
`MAX_DEPTH`, so cyclic `$ref` graphs fail closed rather than overflowing.

## Scope boundary

* `tests/schemas/*` is **not a specification change** but a structural contract;
  `docs/specification/` remains normative for 0.1.
* The non-normative 0.2 prototype artifacts are validated here, but are
  deliberately **not** folded into `lbm-vectors` (the 0.1 golden conformance
  corpus). Likewise, `capval_codec` coverage-guided fuzzing is separate from
  the 72-hour TCB release gate (`docs/security/FUZZ-CAMPAIGN.md`).
