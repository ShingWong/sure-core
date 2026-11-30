# sure-core — invariant spec

> Status: specified
> Owner: `sure-core` owner (OpenCode subagent) · Version: 0.1.0 · License: MIT
> Depends on: external architecture `PHASE-1-BUILD-SPEC.md` (not in this repo);
> `sure-mail` parser fixtures for parity · Consumers: `sure-mail`, `sure-store`,
> Wasm/native hosts
> Brain: `sure-core` (`positronic_* --dir <sure-core checkout>`)

**Evidence snapshot:** 2026-11-30. This document specifies the whole of
`sure-core`; only the `sure-mime` 0.1 crate exists today. Statements about
crates that do not exist are marked `OPEN-SURE-CORE-*`, never asserted.

---

## 1. Purpose

`sure-core` is the foundational, portable Rust layer of the Sure stack. Its
first and only shipped crate, `sure-mime` 0.1, is a pure, bounded,
streaming MIME / RFC 5322 parser with DKIM canonicalization primitives
(formatting only). It converts untrusted message bytes into a deterministic
event stream and bounded metadata without ambient authority, without `unsafe`,
and without unbounded allocation.

`sure-mime` is deliberately **an implemented subset of MIME, not a claim of
full RFC 5322 / RFC 2045-2049 conformance**. This spec preserves that honesty:
the invariants below describe the subset that exists, the degradation that is
allowed outside it, and the explicit OPEN items for the rest of the crate set.

## 2. Non-goals

`sure-core` must never become, without a new spec revision:

- a full RFC 5322 / MIME conformance claim, or a certificate of correctness for
  inputs outside the documented subset;
- a cryptographic implementation: no DKIM signing/verification, hashing, key
  handling, SPF/DMARC/ARC (`sure-crypt` / `sure-mail` own that);
- an I/O or runtime crate: no filesystem, network, sockets, processes, clock,
  environment, threads, async runtime, or randomness;
- a charset-conversion library beyond US-ASCII, UTF-8 and ISO-8859-1 for
  parameters/encoded words;
- a MIME serializer, HTML sanitiser, URL filter, malware scanner, archive
  reader, or storage engine;
- a CPU/fuel governor. The crate bounds **bytes**, not instructions; hosts must
  impose time/fuel limits at the Wasm/task boundary;
- a place to accumulate one-off parsers for every format in the stack. New
  crates require an entry in this spec and in `spec/parts.yaml`.

## 3. Owned state / forbidden state

| State | Owner | Notes |
|---|---|---|
| Accepted-input grammar (the documented subset) | this part | changing it is a compatibility event |
| `Limits` defaults and validation rules | this part | hosts may lower; raising is a capacity decision |
| Parser event ordering and payload ownership | this part | `Event` values own their byte chunks |
| Error taxonomy (`Error`, `LimitKind`, sub-errors) | this part | no numeric codes; Rust enum is the contract |
| `PartPath` encoding (fixed 32×`u16`) | this part | root is the empty path |
| Attachment/blob bytes | host sink | parser never retains them after emission |
| Charset tables beyond the 3 documented charsets | host edge | must be audited; pass UTF-8 in |
| DKIM private keys, signatures, policy | `sure-crypt` / `sure-mail` | **must not** appear here |
| Message storage, thread keys, IMAP flags | `sure-store` / `sure-mail` | **must not** be written here |
| Wall clock, fuel, cancellation, backpressure | host | parser is synchronous and sink-driven |

## 4. Public contracts

| Contract | Version | Shape | Consumers |
|---|---|---|---|
| `sure_mime::MessageParser` | 0.1 | `new(Limits) -> Result<Self>`, `push(&[u8], &mut FnMut(Event))`, `finish(...) -> Result<MessageSummary>` | hosts, `sure-mail` |
| `sure_mime::parse_message` | 0.1 | `(&[u8], &Limits) -> Result<ParsedMessage>`; bounded convenience, drops attachment chunks | hosts, tests |
| `sure_mime::Event` | 0.1 | `MessageStart`, `Headers`, `PartStart`, `BodyChunk`, `AttachmentChunk`, `Preamble`, `Epilogue`, `PartEnd`, `MessageEnd` | hosts |
| `sure_mime::Limits` | 0.1 | 11 `usize` bounds + `Default`, `hardened()`, `validate()` | hosts |
| Header/param/address/DKIM helpers | 0.1 | pure functions returning typed results or bounded `String` | hosts, `sure-mail` |
| `sure_mime::Error` | 0.1 | exhaustive Rust enums; `Display` is log-safe | hosts |
| CLI / FFI / C ABI / WIT | — | **none in 0.1** | `OPEN-SURE-CORE-001` |

### 4.1 Error taxonomy

| Layer | Values | Contract |
|---|---|---|
| `Error` | `InvalidLimits`, `LimitExceeded{limit,max,observed}`, `Header`, `Decode`, `Param`, `Address`, `Multipart`, `Dkim`, `UnsupportedTransferEncoding`, `AlreadyFailed`, `Finished` | exhaustive match; `Display` never includes input bytes |
| `LimitKind` | `HeaderBytes`, `HeaderCount`, `HeaderLineLength`, `MimeDepth`, `PartCount`, `MessageBytes`, `DecodedBytes`, `BodyBytes`, `AttachmentBytes`, `BoundaryLength`, `ChunkBytes` | stable `as_str()` log names |
| `HeaderError` | `MissingColon`, `EmptyName`, `InvalidNameByte(u8)`, `ContinuationWithoutField`, `NulByte`, `UnexpectedBlankLine` | field-level |
| `DecodeError` | `InvalidBase64`, `InvalidPadding`, `TrailingData`, `InvalidQuotedPrintable`, `TruncatedQuotedPrintable`, `InvalidHex` | fail closed |
| `ParamError` | 14 values (quote/escape/2231/section/charset) | fail closed |
| `AddressError` | 10 values (syntax + `TooLong`/`TooManyAddresses`) | fail closed |
| `MultipartError` | `MissingBoundary`, `InvalidBoundary`, `Unterminated`, `BoundaryAfterClose`, `TransferEncoding`, `UnexpectedContent`, `HeaderBlockUnterminated` | fail closed |
| `DkimError` | `MissingHeader`, `OutputLimit`, `Finished` | formatting only |

Rules:

- Errors never carry caller-controlled text. `LimitKind` carries numbers; the
  sub-errors carry at most one byte (`InvalidNameByte(u8)`).
- The enum is the API. There are no numeric error codes, and no enum is
  `#[non_exhaustive]`; see §9 for the compatibility consequence.
- A parser that returns any error becomes permanently unusable
  (`Error::AlreadyFailed`); `finish` twice returns `Error::Finished`.

### 4.2 Versioning rules (normative)

- Semantic versioning applies to the **accepted-input grammar**, the default
  `Limits`, the event shapes, and the error enums.
- A change that accepts previously rejected bytes, rejects previously accepted
  bytes, renames/removes an enum variant, or changes a default limit is a
  **breaking** change, even when it looks like a bug fix. It requires a minor
  bump before 1.0, a migration note, and fixture updates.
- Adding an enum variant is breaking because the enums are exhaustive.
  Addition therefore ships only in a minor release (or after a deliberate
  `#[non_exhaustive]` decision, `OPEN-SURE-CORE-007`).
- Deprecation: mark `#[deprecated]` for at least one minor release before
  removal; document the replacement in this file and the changelog.
- MSRV bumps are minor and announced; see `SURE-CORE-002`.
- `1.0.0` requires: a completed crate-set spec, a differential parity harness,
  a recorded fuzz campaign, and an allocation-ceiling measurement
  (`OPEN-SURE-CORE-003/004/005`).

## 5. Invariants

Status vocabulary: `proposed` → `specified` → `implemented` → `tested` →
`hardened` → `frozen`. `hardened` requires passing evidence that runs in CI.
This pass produced local evidence on 2026-11-30; statuses below reflect that,
not a claim that CI has run the new test yet.

| ID | Statement | Type | Enforcement | Evidence | Status |
|---|---|---|---|---|---|
| `SURE-MIME-001` | The crate contains no `unsafe` code, in any target or feature combination. | safety | compile-time `#![forbid(unsafe_code)]` + workspace lint + clippy `-D warnings` | `crates/sure-mime/src/lib.rs:31`; `.github/workflows/ci.yml` | hardened |
| `SURE-MIME-002` | The parser performs no filesystem, network, process, clock, environment, thread, or randomness access. | security | architecture (only `core` + `alloc`); zero runtime deps; grep gate | `crates/sure-mime/Cargo.toml`; `cargo tree -p sure-mime` (single node); local grep (0 hits) | implemented |
| `SURE-MIME-003` | No input path panics or calls `unwrap`/`expect`/`panic!`; every malformed input returns a typed `Error`. | safety | crate-level `deny(clippy::unwrap_used, expect_used, panic)`; clippy in CI; property + malformed tests | `tests/malformed.rs` (`arbitrary_small_inputs_never_panic`, `error_display_never_echoes_attacker_bytes`); `tests/properties.rs::arbitrary_bytes_never_panic` | tested |
| `SURE-MIME-004` | Every retained allocation is bounded by `Limits`; the analytic resident ceiling is `max_body_bytes + max_message_bytes + 4·max_header_bytes + (max_mime_depth+2)·(max_boundary_len + 2·max_chunk_bytes + 1024) + 64·max_parts + 4096` bytes (≈101 MiB at defaults, ≈12.5 MiB hardened). | resource | limit checks at every growth point; checked/saturating counters; analytic bound | `src/limits.rs`; `src/parser.rs`; `tests/limits.rs`; **no allocation measurement yet** (`OPEN-SURE-CORE-005`) | specified |
| `SURE-MIME-005` | Every emitted `BodyChunk`, `AttachmentChunk`, `Preamble` and `Epilogue` is ≤ `max_chunk_bytes`; chunk segmentation may differ between push patterns. | resource | `data.chunks(chunk_size)` and output flush at `chunk_size` | `tests/limits.rs::chunk_size_bounds_every_emitted_chunk` | tested |
| `SURE-MIME-006` | Header bytes per block ≤ `max_header_bytes`, fields per block ≤ `max_header_count`, physical line ≤ `max_header_line_len`; the exact boundary is accepted. | resource | collector + `parse_header_block` checks before growth | `tests/headers.rs` (3 limit tests); `tests/limits.rs` (3 limit tests); `tests/malformed.rs::header_bomb_is_bounded` | tested |
| `SURE-MIME-007` | Nesting depth ≤ `max_mime_depth` ≤ 32, total parts ≤ `max_parts` ≤ 65 535, and `PartPath` is a fixed 32×`u16` value with no heap allocation. | resource | `PartPath::child` depth check; `register_part`; `Limits::validate` | `src/path.rs`; `tests/limits.rs::enforces_depth`/`enforces_part_count`; `tests/malformed.rs::deeply_nested_multipart_is_rejected`; `tests/multipart.rs` | tested |
| `SURE-MIME-008` | A boundary matches only at a line start; open and close delimiters and trailing transport padding are recognised; the CRLF before a delimiter belongs to the delimiter, not the part body; accepted boundary length is 1..=70 printable bytes. | security | `Scanner` state machine; `build_meta` boundary validation; `Limits::max_boundary_len` | `tests/multipart.rs` (`boundary_like_body_text_is_not_a_delimiter`, `accepts_trailing_whitespace_on_delimiters`, `accepts_lf_and_bare_cr_line_endings`); `tests/malformed.rs::boundary_in_body_is_only_a_delimiter_at_line_start` | tested |
| `SURE-MIME-009` | Transfer decoders carry state across arbitrary chunk boundaries; the CRLF immediately before a boundary is removed with the delimiter; incomplete or invalid base64/QP at `finish` returns a typed `Decode` error rather than guessed bytes. | safety | streaming `Base64Decoder` / `QuotedPrintableDecoder` state machines; `finish` validates tail | `tests/decode.rs` (`base64_split_at_every_byte`, `quoted_printable_split_at_every_byte`, `rejects_invalid_base64`, `rejects_invalid_quoted_printable`) | tested |
| `SURE-MIME-010` | For a fixed byte stream and `Limits`, any `push` segmentation yields the same semantic result: same success/failure, same ordered `Headers`/`PartStart`/`PartEnd`/`MessageEnd` sequence, same per-path concatenation of `BodyChunk`/`AttachmentChunk`/`Preamble`/`Epilogue` bytes, and the same `MessageSummary`. Chunk segmentation itself may vary. | determinism | single incremental state machine; no push-boundary-dependent decisions | `tests/streaming.rs` (`split_at_every_byte_matches_whole_message`, `nested_split_at_every_byte`, `arbitrary_split_points_match_whole_message`); `tests/properties.rs::chunking_preserves_success_or_failure`; `tests/multipart.rs::split_at_every_byte_matches_single_push` | tested |
| `SURE-MIME-011` | Identical bytes, limits and call sequence produce byte-identical output; the crate uses no RNG, clock, hash-map iteration or global mutable state. | determinism | pure functions; ordered `Vec`; no globals | `tests/streaming.rs::repeated_parses_are_byte_identical`; `src/` inspection | tested |
| `SURE-MIME-012` | Attachment bytes are never retained by the parser: each chunk is emitted once to the sink and ownership transfers to the host; `parse_message` drops attachment chunks immediately and retains metadata only. | security | `flush_part` moves the `Vec` out; `parse_message` arm discards; `AttachmentMeta` has no bytes | `src/parser.rs` (`flush_part`, `parse_message`); `tests/multipart.rs::attachment_bytes_are_not_in_the_body`; **peak-memory claim not measured** | tested |
| `SURE-MIME-013` | The library is `no_std` + `alloc` and builds with `--no-default-features` for `wasm32-unknown-unknown` and `wasm32-wasip2`. | portability | `#![cfg_attr(not(test), no_std)]`; `extern crate alloc`; CI target checks | `src/lib.rs:30-35`; `.github/workflows/ci.yml` wasm steps; local checks PASS 2026-11-30 | tested |
| `SURE-MIME-014` | Unsupported constructs either fail closed with a typed error or degrade exactly as documented in §7; no silent reinterpretation of security-relevant metadata. | compat | explicit matches for CTE, boundary, disposition, charset, multipart state | `tests/malformed.rs`; `tests/params.rs`; `tests/addresses.rs`; §7 table | tested |
| `SURE-MIME-015` | Errors are typed, exhaustive and log-safe: no attacker-controlled bytes appear in `Display` or `Debug`. | security | error types carry only enums/numbers/one byte | `src/error.rs`; `tests/malformed.rs::error_display_never_echoes_attacker_bytes` | tested |
| `SURE-MIME-016` | For the shared `sure-mail` fixture corpus, `sure-mime` produces the expected structure, attachment metadata, decoded sizes and text bodies; every intentional divergence is listed in §5.2 with the fixture that demonstrates it. | parity | golden fixture test; divergence list; no cross-language oracle yet | `tests/parity.rs`; `tests/fixtures/parity/*.eml`; §5.2 | tested |
| `SURE-MIME-017` | Grammar, default `Limits`, event shape and error-enum changes are breaking and follow the compatibility policy in §4.2/§9. | compat | review + this spec; no automated enforcement yet | §4.2, §9; **no `CHANGELOG.md`** (`OPEN-SURE-CORE-014`) | specified |
| `SURE-MIME-018` | The shipped crate has zero runtime dependencies; the repository is MIT; the dependency graph stays inside the `deny.toml` allowlist and excludes GPL/AGPL/SSPL. | licensing | empty `[dependencies]`; `deny.toml`; CI `cargo-deny`; SBOM script | `crates/sure-mime/Cargo.toml`; `deny.toml`; `.github/workflows/ci.yml` supply-chain job; `sbom.cdx.json`; `docs/dependency-licenses.md` | tested |
| `SURE-MIME-019` | Malformed RFC 2047 encoded words are preserved literally, output is capped at `max_output` on a UTF-8 boundary, and the fallback is linear in the input (no repeated rescans). | security | bounded copy of the shaped word/token; single pass | `src/encoded_word.rs`; `tests/decode.rs` (`preserves_malformed_encoded_words`, `bounds_encoded_word_output`); `tests/properties.rs::encoded_word_output_is_bounded` | tested |
| `SURE-MIME-020` | Address lists are capped at 10 000 entries (groups included), display names at 1 024 bytes, local parts at 64 bytes and domains at 255 bytes. | resource | explicit constants + checks | `src/address.rs`; `tests/addresses.rs::bounds_address_count`; `tests/properties.rs::addresses_are_never_unbounded` | tested |
| `SURE-MIME-021` | DKIM support is canonicalization (formatting) only and makes no authentication or cryptographic claim. | security | code scope; no crypto deps; docs | `src/dkim.rs`; `tests/dkim.rs`; `SECURITY.md` | specified |
| `SURE-MIME-022` | Parser lifecycle is a deterministic state machine: one terminal success; any error poisons the instance (`AlreadyFailed`); a second `finish` returns `Finished`. | api | `failed` / `finished` flags checked at entry | `tests/malformed.rs` (`parser_cannot_be_reused_after_error`, `parser_cannot_finish_twice`); `tests/streaming.rs::finish_without_any_input_is_empty_message` | tested |
| `SURE-MIME-023` | `Limits::validate` rejects zero, inconsistent or unrepresentable sets instead of clamping, and exact-boundary values are accepted. | api | explicit validation before parser construction | `src/limits.rs`; `tests/limits.rs` (`rejects_invalid_limits`, `accepts_exactly_the_message_byte_limit`) | tested |
| `SURE-CORE-001` | The workspace ships exactly one crate, `sure-mime` 0.1, and describes it as an implemented subset; no other crate is claimed. | compat | workspace manifest + README status table | `Cargo.toml`; `README.md`; hub `sure-master/spec/parts.yaml` | specified |
| `SURE-CORE-002` | Edition 2021, MSRV 1.81, stable toolchain, workspace-wide `unsafe_code = "forbid"` and denial of `dbg!`/`todo!`/`unimplemented!`. | portability | `rust-toolchain.toml`, workspace lints, CI stable | `Cargo.toml`; `rust-toolchain.toml`; **MSRV 1.81 not actually built in CI** (`OPEN-SURE-CORE-006`) | specified |
| `SURE-CORE-003` | Every change passes format, clippy `-D warnings`, debug and release tests, docs, both Wasm target checks, and the supply-chain job; the external security gate is pinned by SHA. | process | `.github/workflows/ci.yml`; `.github/workflows/security-gate.yml` | CI files; **release tests/doc/supply-chain not run in this pass**; **grep gates claimed in docs are absent from CI** (`OPEN-SURE-CORE-015`) | specified |
| `SURE-CORE-004` | Only public/checked-in fixtures are used; no proprietary code, secrets, credentials or private filter terms are stored in this repository. | security | external pinned security gate; fixture provenance noted | `crates/sure-mime/tests/fixtures/parity/` (MIT, synthetic); `SECURITY.md` §Repository leak gate | specified |
| `SURE-CORE-005` | Cross-crate compatibility is governed by this spec and the hub registry; a part cannot claim `hardened` without linked evidence. | compat | hub review; manifest schema | hub `sure-master/spec/parts.yaml`; this file §5; `spec/invariants.yaml` | specified |

### 5.1 Invariant detail — resource ceiling (`SURE-MIME-004`)

```yaml
id: SURE-MIME-004
statement: >
  All retained memory is a function of the caller's Limits, never of
  attacker-declared lengths. Attachment and body bytes are streamed, not
  accumulated. The analytic resident ceiling is
  max_body_bytes + max_message_bytes + 4*max_header_bytes
  + (max_mime_depth+2)*(max_boundary_len + 2*max_chunk_bytes + 1024)
  + 64*max_parts + 4096.
type: resource
enforcement:
  - every Vec growth is preceded by a limit check
  - decoded/encoded/body counters use checked or saturating arithmetic
  - attachment chunks are moved to the sink, never accumulated
evidence:
  - crates/sure-mime/src/limits.rs
  - crates/sure-mime/src/parser.rs
  - crates/sure-mime/tests/limits.rs
status: specified      # analytic, not measured
failure: LimitExceeded{limit, max, observed} on the first breached bound
```

At defaults the ceiling is ≈101 MiB (32 MiB body + 64 MiB header-derived
metadata + ~5 MiB working set); at `Limits::hardened()` it is ≈12.5 MiB.
The dominant term is retained per-part metadata derived from headers; it is
bounded by `max_message_bytes` because headers are input bytes. This is a
design bound, not a measurement (`OPEN-SURE-CORE-005`).

### 5.2 Parser parity with `sure-mail` (`SURE-MIME-016`)

**Decision: dual, with `sure-mime` canonical for the security boundary.**
For v0.1, `sure-mail`'s AssemblyScript parser remains the product-path parser;
`sure-mime` is the canonical reference for the supported subset and the only
parser permitted to make bounds/fail-closed claims. Parity is defined at the
semantic level on a shared fixture corpus. The divergences below are
intentional and must not be "fixed" by weakening `sure-mime`. The long-term
target is a single canonical parser with `sure-mail` consuming it
(`OPEN-SURE-CORE-003`).

Shared fixtures already passing (`crates/sure-mime/tests/parity.rs`):
`ascii-simple`, `nested-multipart`, `reply-chain`, `unicode-attachment`,
`utf8-quoted`.

| # | Construct | `sure-mail` (AS) | `sure-mime` | Fixture needed |
|---|---|---|---|---|
| D1 | Unknown `Content-Transfer-Encoding` | passes bytes through | `Error::UnsupportedTransferEncoding` | `cte-unknown.eml` |
| D2 | Invalid base64 payload | falls back to raw body text | `Error::Decode` | `base64-invalid.eml` |
| D3 | Unterminated multipart | treats body as leaf text | `MultipartError::Unterminated` | `multipart-unterminated.eml` |
| D4 | `multipart/*` without boundary | treats as non-multipart leaf | `MultipartError::MissingBoundary` | `multipart-missing-boundary.eml` |
| D5 | No depth/part/size limits | unbounded (host-dependent) | typed `LimitExceeded` | generated deep-nesting + bombs |
| D6 | Charset outside UTF-8/Latin-1 | host `decode_text` decides | `ParamError::UnsupportedCharset` / literal fallback | `charset-unknown.eml`, `charset-latin1.eml` |
| D7 | Body selection | first text → `bodyText`, first HTML → `bodyHtml` | concatenated non-attachment `body` | `nested-multipart.eml` (API difference) |
| D8 | Encoded words | `Headers.get` decodes implicitly | raw unfolded bytes; explicit decoder | `utf8-quoted.eml` (API difference) |
| D9 | Invalid address syntax | tolerant object, no error | typed `AddressError` | `address-obs-syntax.eml`, `address-group.eml` |
| D10 | `message/rfc822` | excluded from attachments and never recursed; bytes dropped from text/HTML | leaf part; bytes appear in `body`; never recursed | `message-rfc822.eml` |
| D11 | `multipart/digest`, `multipart/signed` | generic multipart; no verification | generic multipart; no verification | `multipart-digest.eml`, `multipart-signed.eml` |
| D12 | Bare-CR line endings | only LF starts a line | bare CR accepted as a terminator | `bare-cr.eml` |
| D13 | Folded header whitespace | folds join with one space, leading WSP trimmed | unfolded bytes retain the original WSP (tab preserved) | `header-fold-tab.eml` |
| D14 | Base64 non-canonical unused bits | decoder-dependent | padding validated; unused bits not checked | `base64-unused-bits.eml` |

Required evidence to move `SURE-MIME-016` to `hardened`: the 12 new fixtures
above, a differential harness that runs both parsers over the corpus, and a
recorded result set. The current test pins only the `sure-mime` side.

## 6. Bounds and concurrency

- **Model:** single-threaded, synchronous, sink-driven. No threads, no async,
  no interior mutability, no global state. One `MessageParser` instance is
  used by one caller at a time; `push` and `finish` take `&mut self`.
- **Reentrancy:** the sink is `FnMut(Event)` and may retain or forward chunks,
  but it must not call back into the same parser. A sink panic propagates; the
  parser makes no panic-safety guarantee across a panicking sink.
- **Ordering:** events are emitted in wire order: `MessageStart`, per-part
  `Headers` then `PartStart`, then body events, then `PartEnd`, then
  `MessageEnd`. Preamble/epilogue events belong to their container path.
- **Byte bounds:** see `SURE-MIME-004`–`007`, `019`, `020`.
- **Time:** not bounded. No instruction/fuel accounting. Hosts must apply a
  timeout or Wasm fuel limit (`OPEN-SURE-CORE-006`).
- **Open handles:** none. The crate opens nothing.
- **Allocation failure:** `alloc` OOM aborts per the global allocator; the
  crate does not catch it. Limits are the defence against allocator pressure.

Default and hardened limits (must stay in sync with `src/limits.rs`):

| Limit | Default | Hardened | Failure |
|---|---:|---:|---|
| `max_header_bytes` | 1 MiB | 64 KiB | `LimitKind::HeaderBytes` |
| `max_header_count` | 1 000 | 256 | `HeaderCount` |
| `max_header_line_len` | 4 096 | 2 048 | `HeaderLineLength` |
| `max_mime_depth` | 32 | 8 | `MimeDepth` |
| `max_parts` | 1 000 | 128 | `PartCount` |
| `max_message_bytes` | 64 MiB | 8 MiB | `MessageBytes` |
| `max_decoded_bytes` | 64 MiB | 8 MiB | `DecodedBytes` |
| `max_body_bytes` | 32 MiB | 4 MiB | `BodyBytes` |
| `max_attachment_bytes` | 32 MiB | 4 MiB | `AttachmentBytes` |
| `max_boundary_len` | 70 | 70 | `Multipart(InvalidBoundary)` |
| `max_chunk_bytes` | 16 KiB | 8 KiB | not an error; chunk bound |

## 7. Failure and degradation

| Input / condition | Behaviour | Classification |
|---|---|---|
| Empty message; header-only message | valid: empty headers/body, one part | accept |
| CRLF, LF, bare CR line endings | accepted; `raw` normalised to CRLF | accept |
| Folded headers, duplicates | accepted; wire order preserved | accept |
| Unknown header field | accepted; stored verbatim | accept |
| Header line without colon / empty name / NUL / bad name byte | `Header(HeaderError)` | fail closed |
| Header bytes/count/line over limit | `LimitExceeded` | fail closed |
| `multipart/*` without boundary | `MultipartError::MissingBoundary` | fail closed |
| Boundary empty / >70 / non-printable | `MultipartError::InvalidBoundary` | fail closed |
| Unterminated multipart; boundary after close | `MultipartError::Unterminated` / `BoundaryAfterClose` | fail closed |
| Non-identity CTE on a multipart container | `MultipartError::TransferEncoding` | fail closed |
| Unknown CTE | `Error::UnsupportedTransferEncoding` | fail closed |
| Invalid/truncated base64 or QP | `Error::Decode` | fail closed |
| Malformed/unterminated parameter quote, bad % escape, duplicate/non-contiguous 2231 section, duplicate param | `Error::Param` | fail closed |
| Charset outside US-ASCII/UTF-8/ISO-8859-1 | `ParamError::UnsupportedCharset` (params); literal preservation (encoded words) | fail closed / documented degrade |
| Malformed RFC 2047 word | preserved literally, output bounded | documented degrade |
| Address obs-syntax, source route, UTF-8 local part | `AddressError` | fail closed |
| Unknown `Content-Disposition` token | accepted as `DispositionKind::Other` | documented degrade |
| `message/rfc822` | not recursed; treated as a leaf, no attachment semantics; bytes included in `body` | documented degrade |
| `multipart/digest`, `multipart/signed` | parsed as generic multipart; signatures not verified | documented degrade |
| Preamble/epilogue | emitted as bounded events; not interpreted | documented degrade |
| Attachment > `max_attachment_bytes`; total decoded > `max_decoded_bytes`; body > `max_body_bytes` | `LimitExceeded` | fail closed |
| Parser reused after error / after finish | `AlreadyFailed` / `Finished` | fail closed |
| Host sink panics | panic propagates; no guarantee | host contract |

No silent fallback is allowed to violate a bound. The only lenient behaviour is
explicit: literal preservation of malformed encoded words, acceptance of
unknown disposition tokens, acceptance of unknown header fields, and
line-ending tolerance.

## 8. Security, privacy, data classes, licensing

- **Data classes:** message bytes (untrusted, may contain personal data),
  attachment bytes (untrusted), parsed metadata (headers, filenames, content
  IDs). The parser is a pure in-process function; it retains metadata and
  streams content, but it does not decide retention or storage location.
- **Retention:** the parser retains no attachment bytes after emission.
  `parse_message` retains decoded non-attachment bytes up to
  `max_body_bytes`; hosts handling large mail must use the event API.
- **Telemetry:** none. No logging, no metrics, no network. Errors are inert
  values; hosts choose what to log.
- **Secrets:** none handled; no keys, no credentials. DKIM canonicalization is
  not authentication.
- **Metadata trust:** `is_attachment`, `filename`, content types and
  `sanitize_filename` output are untrusted hints. The sanitizer removes path
  separators/control bytes and truncates to 255 UTF-8 bytes, but it is **not**
  a filesystem path and does not prevent every host-side path attack.
- **Licensing:** MIT (root `LICENSE`). Runtime dependencies: none. Dev
  dependency `proptest` is MIT/Apache-2.0. The dependency graph is constrained
  by `deny.toml`; `sbom.cdx.json` is generated in CI. Test fixtures copied from
  `sure-mail` are synthetic, MIT-licensed example.com data.
- **Supply chain:** the external security gate is pinned to
  `ShingWong/sure-ci-gate@1b7c7b0`.
- **Metadata:** the stale `AGPL-3.0-or-later OR LicenseRef-Commercial` /
  "Project lextelligent" header in `.github/workflows/security-gate.yml` was
  corrected to MIT on 2026-11-30 during hub review. It was a comment only.

## 9. Compatibility and migration

- **Version line:** `sure-mime` 0.1.x. Pre-1.0 semver applies: minor releases
  may break API/grammar; patch releases are limited to fixes that do not change
  the accepted-input set, default limits, event shapes or error enums.
- **Compatibility surface:** the accepted subset, default `Limits`, the six
  event payloads, `MessageSummary`, `PartPath`, and the exhaustive error enums.
- **Breaking changes:** require a minor bump, a migration note here and in the
  changelog, updated fixtures, and a review of `spec/parts.yaml` consumers.
- **Adding enum variants:** breaking today because no error enum is
  `#[non_exhaustive]`. Consumers must either match exhaustively and accept
  churn, or use `_` arms; the crate must not add variants in a patch
  (`OPEN-SURE-CORE-007`).
- **Limit defaults:** treated as API. Hosts that pin defaults must re-review on
  a minor bump. Raising a default is a capacity decision, never a silent fix.
- **Deprecation window:** one minor release with `#[deprecated]` and a
  documented replacement before removal.
- **Rollback:** the crate is stateless; rollback is a dependency-version
  change. No schema or data migration is owned here.
- **No deprecation has occurred yet.** There is no `CHANGELOG.md`
  (`OPEN-SURE-CORE-014`).

## 10. Test plan

| Layer | Required | Current evidence |
|---|---|---|
| Unit | yes | pure modules exercised through integration tests |
| Property | yes | `tests/properties.rs`, 6 properties × 128 cases |
| Fuzz | yes for `hardened` | target + 6-file corpus committed; **no fuzz run** (`OPEN-SURE-CORE-004`) |
| Integration | yes | 137 tests across 11 files (130 pre-existing + 5 parity + 2 added) |
| Adversarial / negative | yes | `tests/malformed.rs`, `tests/limits.rs`, maximal-input cases |
| Streaming equivalence | yes | split-at-every-byte for parser and both decoders |
| Wasm targets | yes | `cargo check` for both targets, no-default-features |
| Allocation ceiling | yes for `hardened` | analytic only; no instrumentation (`OPEN-SURE-CORE-005`) |
| Differential parity | yes for `hardened` | golden fixtures only; no cross-language oracle (`SURE-MIME-016`) |
| CPU/time | host-owned | no in-crate fuel/timeout |

Commands run for this spec (local, 2026-11-30):

```text
cargo test --all-features              # PASS, 137 tests
cargo clippy --all-targets --all-features -- -D warnings   # PASS
cargo fmt --all --check                # PASS
cargo check --target wasm32-unknown-unknown --no-default-features  # PASS
cargo check --target wasm32-wasip2 --no-default-features           # PASS
grep unsafe/unwrap/expect/panic/std::fs|net|process|env|time in src # 0 hits
cargo tree -p sure-mime --edges normal # single node
```

Not run in this pass: release tests, docs, `cargo-deny`, `cargo-audit`, SBOM
regeneration, fuzzing. A `hardened` status is not claimed on those.

## 11. OPEN items

| ID | Question | Owner | Due |
|---|---|---|---|
| `OPEN-SURE-CORE-001` | What is the complete `sure-core` crate set beyond `sure-mime` (JSON, bytes, HTTP, IDs, etc.), and what are their contracts? Only `sure-mime` is specified here. | hub / architecture | 2026-12-15 |
| `OPEN-SURE-CORE-002` | `PHASE-1-BUILD-SPEC.md` is referenced by README but absent from this repo. Which crate list and phase gates does it require? | architecture workspace | 2026-12-15 |
| `OPEN-SURE-CORE-003` | Which parser is canonical long-term, and who owns the differential harness? Current decision: dual, `sure-mime` canonical for security, `sure-mail` transitional. | `sure-core` + `sure-mail` | 2026-12-31 |
| `OPEN-SURE-CORE-004` | Run and record a fuzz campaign (`cargo +nightly fuzz run parse`) with corpus and duration; nightly/cargo-fuzz are not installed. | `sure-core` | 2026-12-15 |
| `OPEN-SURE-CORE-005` | Measure the real peak allocation for defaults and `hardened()` against the analytic ceiling; add an allocation-count/peak test. | `sure-core` | 2026-12-31 |
| `OPEN-SURE-CORE-006` | MSRV 1.81 is declared but CI builds only stable. Add a 1.81 check job or raise the declared MSRV. | `sure-core` | 2026-12-15 |
| `OPEN-SURE-CORE-007` | Should public error enums be `#[non_exhaustive]`? If not, variant additions stay minor-only; if yes, do it before 1.0. | `sure-core` | 2026-12-15 |
| `OPEN-SURE-CORE-008` | Base64 unused-bit policy: accept non-canonical trailing bits or reject them? Decide with corpus evidence. | `sure-core` | 2026-12-31 |
| `OPEN-SURE-CORE-009` | QP line-length / trailing-whitespace enforcement: required by the target profile or not? | `sure-core` | 2026-12-31 |
| `OPEN-SURE-CORE-010` | `message/rfc822` policy: keep opaque (current), or recurse with a depth bound? Interacts with depth/part limits. | `sure-core` | 2027-01-15 |
| `OPEN-SURE-CORE-011` | `multipart/digest` special-casing and `multipart/signed` verification boundary with `sure-crypt`. | `sure-core` + `sure-crypt` | 2027-01-15 |
| `OPEN-SURE-CORE-012` | Charset coverage: add an audited edge decoder or keep the 3-charset rejection policy? | `sure-core` | 2027-01-15 |
| `OPEN-SURE-CORE-013` | Body API divergence: `bodyText`/`bodyHtml` selection (`sure-mail`) vs concatenated `body` (`sure-mime`). Which consumer contract wins? | `sure-mail` + `sure-core` | 2026-12-31 |
| `OPEN-SURE-CORE-014` | Add `CHANGELOG.md` and a release checklist; define who signs off breaking grammar/limit changes. | `sure-core` | 2026-12-15 |
| `OPEN-SURE-CORE-015` | CI drift: `docs/security-validation.md` claims grep gates "encoded in CI", but `ci.yml` has none. Add the gates or correct the docs. (The stale AGPL/lextelligent header was fixed during hub review.) | `sure-core` | 2026-12-08 |
| `OPEN-SURE-CORE-016` | Error-variant equality under different push segmentation is asserted only at the success/failure level. Add a test comparing terminal `Error` values. | `sure-core` | 2026-12-15 |

## 12. Change log

| Date | Change | Version |
|---|---|---|
| 2026-11-30 | Initial invariant spec extracted from README/SECURITY/security-validation and source review. Added shared-fixture parity test, determinism test and error-echo test. No parser behaviour changed. | 0.1.0 |
