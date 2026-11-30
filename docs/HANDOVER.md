# Handover — `sure-core` invariant spec

> From: sure-master hub · To: `sure-core` owner
> Project: `<sure-core checkout>`
> Brain: `sure-core` (`uuid 4575ff7e-b38a-4997-b692-868a4744b873`,
> profile `long_term`, embed `lexical`)
> Wave: 1 · Status: handover

## What I did (owner-agent note)

- Queried the per-project brain first (`positronic_info`, `positronic_recall`,
  `positronic_query`). It is initialized but **empty** (0 results); proceeded
  from the hub handover, repo files and the `sure-mail` parser sources.
- Read `README.md`, `SECURITY.md`, `docs/security-validation.md`,
  `docs/dependency-licenses.md`, manifests, all `crates/sure-mime/src/*`, tests,
  fuzz target, both CI workflows, `deny.toml` and `sbom.cdx.json`.
- Wrote `docs/INVARIANTS.md` (template `PART-SPEC.md`) and
  `spec/invariants.yaml` with 28 stable IDs (`SURE-MIME-*`, `SURE-CORE-*`) and
  16 `OPEN-SURE-CORE-*` items.
- Added only the minimal missing evidence tests: `tests/parity.rs` over the five
  shared `sure-mail` fixtures (fixtures copied MIT/synthetic), a repeated-parse
  determinism test, and an error-echo test. No parser behaviour changed.
- Verified locally on 2026-11-30: `cargo test --all-features` (137 pass),
  `cargo clippy ... -D warnings`, `cargo fmt --check`, both Wasm target checks,
  and grep gates. Fuzzing, release tests, docs and supply-chain jobs were **not**
  run in this pass and are not claimed.
- Parser parity decision: **dual, with `sure-mime` canonical for the security
  boundary**; divergence list D1-D14 with required fixtures is in
  `docs/INVARIANTS.md` §5.2.
- Did not commit or push. Did not modify parser behaviour. Did not touch
  `.positronic/`.

## Mission

Write the watertight invariant spec for `sure-core`, including the canonical
subset of `sure-mime` and its relationship to the `sure-mail` core parser.
Do **not** expand the implementation in this pass unless a missing test or
evidence link is required to make an invariant checkable.

## Brain-first rule

Before reading files, query this project's brain (the tools accept `dir`):

```js
tools.positronic_info({ dir: "<sure-core checkout>" })
tools.positronic_recall({ dir: "<sure-core checkout>", text: "sure-core parser invariants bounds" })
tools.positronic_query({ dir: "<sure-core checkout>", objects: true })
```

If the brain is empty, say so and proceed. Do not use the `sure-master` brain
for this work; the hub handover is the only cross-project context you need.

## Research inputs

- `README.md`, `SECURITY.md`, `docs/security-validation.md`,
  `docs/dependency-licenses.md`, `Cargo.toml`, `crates/sure-mime/`,
  `crates/sure-mime/fuzz/`, CI workflow(s), `sbom.cdx.json`, `deny.toml`.
- The architecture workspace's `PHASE-1-BUILD-SPEC.md` is **not** in this repo.
  Record that as an external dependency; do not invent its contents.
- `sure-mail` parser for parity:
  `<sure-mail checkout>/packages/core/src/mime/parse.ts`,
  `.../mime/parse-handler.ts`, `packages/core/test/fixtures/mime/*.eml`,
  `packages/core/test/mime-parse.test.mjs`.
- `sure-store` only if parser/output interacts with storage; otherwise leave it
  to its own handover.

## Required invariants (minimum set)

Propose at least these, with IDs `SURE-MIME-*` and `SURE-CORE-*`:

1. No `unsafe`, no filesystem/network/process/clock/environment access.
2. No panic/`unwrap`/`expect` on input paths; stable error taxonomy.
3. Every allocation, emitted chunk, header/part count, depth, boundary length,
   and decoded size is bounded by `Limits`; define the memory ceiling.
4. Streaming resumability: arbitrary chunk boundaries produce the same event
   sequence and terminal result as one-shot parsing.
5. Determinism: identical bytes produce identical output.
6. Attachment bytes are never retained by the parser; ownership is explicit.
7. `no_std` + `alloc`; builds for `wasm32-unknown-unknown` and
   `wasm32-wasip2` with no default features.
8. Unsupported constructs fail closed or degrade exactly as documented.
9. Parser parity with the `sure-mail` AssemblyScript parser for the supported
   subset, or an explicit divergence list with fixtures.
10. Versioning: grammar/limits/error-code changes are breaking; compatibility
    policy and deprecation.

For each: statement, type, enforcement, evidence, status, failure mode.

## Deliverables

1. `docs/INVARIANTS.md` — use the hub template
   (`sure-master/spec/templates/PART-SPEC.md`), filled in.
2. `spec/invariants.yaml` — machine-readable registry:
   `id, title, statement, type, enforcement[], evidence[], status, failure`.
3. `docs/HANDOVER.md` — copy of this handover plus a short “what I did” note.
4. A short report to the hub:
   - invariants specified vs already enforced
   - evidence gaps (tests/fuzz/CI that do not exist)
   - parser parity result or required fixtures
   - open questions with owners/dates
   - exact files changed

## Constraints

- Do not commit or push.
- Do not change parser behaviour to make a spec pass. If a test is missing,
  add the smallest test that proves the invariant, or record it as an evidence
  gap.
- Do not copy proprietary code or secrets. Public/checked-in fixtures only.
- Keep the existing “implemented subset, not full RFC conformance” honesty.
- If a fact is unknown, use `OPEN-SURE-CORE-*`; do not assert it.

## Acceptance for this handover

- Every invariant has a unique ID and a status.
- Every `hardened` claim links to a test/target that exists.
- The sure-mail parity decision is explicit: canonical, transitional, or dual
  with fixtures.
- The hub can add the spec to `spec/parts.yaml` without editing prose.
