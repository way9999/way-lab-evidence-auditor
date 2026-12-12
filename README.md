# Evidence Auditor

Offline, standard-library-only source/evidence/claim integrity audit. No HTTP requests, package installation, model calls, or truth certification.

## State and measured scope

Working offline implementation; the private copied snapshot and synthetic mutation checks have executed successfully as checks, not as truth certification. The snapshot audit itself reports structural errors, as detailed below. The bundle requires only Python's standard library and the files in this directory; no private captures are distributed.

Current bounded iteration fixes safe web-extraction path aliases incorrectly rejected as invalid locators. Synthetic selfchecks retain every prior consumer regression and add exact/wrong-quote/wrong-source/wrong-label cases for four path forms. Run `python selfcheck.py` in this standalone directory for current separate control/corruption denominators; warning-only mismatches are also recorded separately by the capture oracle. No private captures, sibling paths or network access are required; no claim of real-corpus accuracy, demand, truth or external exactly-once effects follows from these synthetic checks.

Measured private scope: one copied research snapshot, 59 sources, 152 evidence records, 68 claims and 165 files read. The initial run verified 107 direct quotes and 43 metadata projections in 0.721 seconds. All 165 trusted input hashes matched before and after audit. Findings: 1 metadata projection mismatch, 3 repeated evidence references, 7 unverified-provenance warnings and 1 unsupported-computation warning. The mismatch involved the display string `Unknown` versus a missing license object projected as null; this tool intentionally performs exact projection, not display normalization. Audit `ok` was false. No independently labeled real-corpus false-positive or miss rate is available.

Final expanded synthetic measurement: **50/50 checks passed**, comprising 7 controls, 37 corruptions and 6 CLI/manifest checks; **0/7 false positives**, **0/37 missed corruptions**, 12.089 seconds internally measured. The final snapshot audit took 1.153 seconds with unchanged finding counts and matching input hashes before and after. Cases include captured-file substitution, missing source/claim tables, repeated references, matching CRLF captures, inline excerpts, and a semantically false claim with structurally valid citations. Measurements are single executions, not performance benchmarks. Synthetic fixtures validate integrity invariants, not demand or factual accuracy.

Iteration 7 adds an independent synthetic oracle with 1 control and 7 corruptions, separate from the original fixture generator. Its pre-fix execution observed NUL-path and oversized-locator exceptions, failure to classify surrogate paths as unsafe, and a missed Git blob hash mismatch when distinct source records shared a capture. The implementation now rejects NUL/surrogate paths, reports integer conversion limits as invalid locators, and scopes binding caches by source record and evidence kind. Selfcheck runs this oracle through both the API and real CLI, including malformed trusted-manifest paths, and includes it in separate false-positive/missed-corruption totals. These synthetic cases do not establish real-corpus accuracy or demand. Historical measurements above remain scoped to the earlier corpus; run selfcheck for current totals.

Iteration 9 addresses independent feedback: JSONL is split only at LF, preserving literal U+2028/U+2029 inside valid JSON strings. Sibling metadata without its own registered source capture/hash is now explicitly unverified rather than complete. The supplied held-out oracle observed 2/38 false positives and 1/48 missed corruptions before this fix, with no crashes against the current baseline; its fixed seed remains 601306. The release regression corpus adds Unicode IDs across all tables, CRLF JSONL, directly registered metadata, unbound/replaced metadata, registered-hash mismatch and cross-source metadata. Warning-only provenance cases require `ok=true, complete=false`; they are counted as corruption detections, not structural errors. Generate current measurements with selfcheck; historical totals above describe earlier executions only. No synthetic result establishes real-corpus accuracy or demand.

Post-fix iteration 9 execution: the supplied independent oracle passed **86/86** cases, **0/38 false positives**, **0/48 missed corruptions**, and no crashes. Release selfcheck and an isolated copy each passed **66/66** checks: 12 controls, 48 corruptions and 6 other CLI/manifest checks, with **0/12 false positives** and **0/48 missed corruptions**. These corpora overlap; their denominators must not be pooled. The private snapshot retained 59 sources, 152 evidence records, 68 claims and 165 files read; 107 quotes and 43 metadata projections were checked in a single 0.439-second audit. All 165 trusted hashes matched before and after. Its 4 structural errors remained; warnings now total 52 (51 unverified provenance, 1 unsupported locator), including 44 newly exposed unbound metadata captures. Real-corpus error rates remain unknown; this is integrity checking, not source authentication or factual validation.



Iteration 10 retains the iteration 9 audit implementation and regression corpus. The private workspace also challenges a copied SQLite queue; those independent findings are not evidence-audit false positives or missed corruptions and are not included in this public bundle. Current audit measurements must remain scoped to the private snapshot and synthetic provenance fixtures separately. The isolated quick start below does not depend on any challenge inputs.

Iteration 10 execution again passed **66/66** checks in both the workspace and the isolated release: false positives **0/12**, missed corruptions **0/48**. The private snapshot audit took 0.403 seconds in that single execution, with 4 structural errors and 52 warnings unchanged from iteration 9; all 165 trusted input hashes matched before and after. Real accuracy remains unknown. The queue challenge is separate and contributes no audit-accuracy denominator.

Iteration 11 fixes two confirmed independent-feedback misses: a multi-line quote starting partway through its first line, and a nonnumeric HTTP(S) port. Before the fix, the supplied 43-case oracle (seed 8012026) observed 0/22 false positives, 2/21 missed corruptions, and no crashes; the previously fixed Unicode JSONL controls already passed. Release selfcheck adds complete versus offset LF/CRLF multi-line quotes, literal U+0085 JSONL, text/negative/out-of-range ports, and valid explicit ports (80, 0, 65535) plus IPv6. Port validation is syntax-only and never opens a connection. Current executable measurements are generated by `python selfcheck.py --output check-results`; separate control/corruption denominators must not be pooled with overlapping independent corpora. Real-corpus accuracy remains unknown.

Iteration 12 keeps the audit implementation unchanged. Run the isolated commands below to obtain current synthetic provenance measurements; private snapshot counts and historical measurements above are scoped, not ground-truth accuracy estimates. A separate private copied-queue challenge is excluded from this release and from all audit false-positive/missed-corruption denominators. No queue findings or synthetic fixtures establish real demand. The release contains only the audit implementation, synthetic generators/checks, this README and the MIT license.

Iteration 13 replays the latest supplied independent oracle unchanged (seed 12132026) against an isolated copy of the current six-file release: **74/74** cases passed before new edits, with **0/32 false positives**, **0/42 missed corruptions**, and no crashes, including 13 CLI cases. The previously fixed multi-line and URL-port findings do not recur. This oracle overlaps release regressions; do not pool denominators or interpret the result as real-corpus accuracy.

New malformed-type checks exposed API exceptions and empty CLI stdout for array/object `evidence_type` values. The audit now requires a nonblank string before evidence dispatch or binding-cache use. Missing, null, array, object, number, boolean and blank values produce `invalid_evidence_type` errors with normal CLI JSON/exit 1. Unknown nonblank strings still produce `unsupported_evidence_type` warnings (`ok=true, complete=false`). Selfcheck exercises all seven malformed cases and the unknown-string warning via API, CLI and input hash comparisons. Generate current results with the commands below; no private corpus or feedback generator is needed for these release checks.

Iteration 14 retains the audit implementation and all consumer-visible regressions. The preceding iteration's workspace and isolated synthetic selfchecks each passed **86/86** (19 controls, 61 corruptions, 6 CLI/manifest checks), with **0/19 false positives** and **0/61 missed corruptions**; these are historical bounded measurements, not real-corpus accuracy. Run the commands below for current measurements. Private copied-queue response-loss and concurrency experiments are not shipped, do not contribute to these denominators, and establish neither factual truth nor real demand.

Iteration 15 fixes the independently reproduced physical-line framing defect: before the change, a supplied 71-case byte-based oracle observed **16/25 false positives**, **16/45 missed corruptions**, no crashes, and one correctly incomplete provenance case. Unicode/control separators were incorrectly treated as line boundaries. Quote locators now count only LF; CRLF bytes are retained, and standalone CR, U+2028/U+2029, NEL and other control separators remain ordinary line content. A final LF does not create a phantom extra line. Standalone CR in an inline quote does not require a line-start match. Existing LF/CRLF multiline anchoring remains strict.

The public regression generator adds full/inline/displaced-locator triples for nine separators (including CR), and seven EOF/empty-line cases. Every case checks API, script-entry JSON/exit status and immutable inputs. Run the commands below for current measurements; synthetic cases do not certify truth, real accuracy or demand. The private iteration retains the supplied oracle's independent post-fix measurements separately rather than pooling overlapping denominators. Real snapshot scope and unresolved structural findings above remain distinct from synthetic validation.

Iteration 16 addresses a supervisor-observed 45-second selfcheck timeout. All independent cases still exercise API and the real script entry point with JSON/exit-code assertions, but use `runpy` with isolated stdout/stderr and restored argv rather than starting an interpreter for each case. Four real subprocess smoke checks remain: audit success/failure and trusted-manifest success/failure. Script-entry coverage is not subprocess isolation. No cases or assertions were removed; audit behavior and input formats are unchanged. Current timings and synthetic counts are emitted by selfcheck; historical timings above are not performance baselines.

Iteration 16 observed results: default workspace selfcheck **120/120**, **26.493 seconds** end-to-end (20.904 seconds inside the check); isolated release **120/120**, **22.261 seconds** end-to-end. Each reported false positives **0/41** and missed corruptions **0/73**. The immutable private snapshot's **165/165** hashes matched before and after, with 59 sources, 152 evidence records and 68 claims; audit verified 107 quotations and 43 metadata projections and retained 4 errors and 52 warnings. Real false-positive and missed-corruption rates remain unknown. These are single local executions, not a latency guarantee or demand validation. No publishing was performed.

Iteration 17 handles the independent report of uncaught `RecursionError` for 20,000-level complete/truncated JSON in table records, captures and local manifests. JSON decode boundaries now return structured diagnostics: `invalid_json` for records/captured objects/local manifest, `invalid_manifest` for explicit trusted-manifest verification, and `invalid_data_point` for a metadata projection quotation. No global recursion limit is increased and there is no top-level catch-all. Selfcheck retains all previous cases and adds the six reported boundaries, complete/truncated metadata quotations, and a valid 32-level nested extra field. Each checks API, script-entry JSON/exit code, immutable inputs and unchanged recursion limit; deep manifests also exercise the explicit verification API/entry point. Four real subprocess smoke checks remain. Generate current measurements below; synthetic completeness and integrity do not establish real accuracy, truth or demand.

Iteration 19 replays the latest supplied independent oracle unchanged (seed 18132026): all 65 cases (24 controls, 41 corruptions) passed before new edits, with no false positives, misses or crashes. This includes complete/truncated deeply nested metadata projection quotations; it confirms existing fixes rather than a new accuracy improvement.

A separate independent duplicate-member oracle observed 8/8 corrupt inputs accepted as complete before the fix, with 0/1 false positives. JSON decoding now rejects repeated member names within the same object, including escaped-equivalent names, nested members and identical repeated values. This applies to all three tables, captured objects, metadata projection quotations, and both local and explicit trusted manifests. Different objects may reuse a key. Diagnostics use `invalid_json`, `invalid_data_point` for projection quotations, and `invalid_manifest` for explicit manifests. Registered byte hashes do not resolve ambiguous JSON interpretation. The public regression corpus adds one valid sibling-object control and nine corruptions without removing prior assertions. Generate current measurements using the isolated commands below; overlapping synthetic denominators must not be pooled, and real accuracy and demand remain unmeasured.

Iteration 20 retains all audit consumer regressions and the six-file standalone MIT release. Current scoped results are generated by the commands below; historical private snapshot measurements remain separate from synthetic provenance checks. A private read-only SQLite queue challenge is not distributed and contributes no audit accuracy denominator. Passing synthetic integrity checks do not establish factual truth, external exactly-once delivery or demand.

Iteration 21 fixes raw URL controls before parsing: C0, DEL and whitespace are rejected before `urlsplit` can strip them. Percent-encoded controls remain encoded and accepted; no network request or URL decoding is performed. The latest supplied independent oracle (seed 20132026) reproduced three accepted corruptions before the fix, with 0/26 false positives, 3/46 missed corruptions and no crashes across 72 cases. Its eight complete/truncated deep-JSON cases already returned structured rejections on the current baseline, so no new decoder fix is claimed. The public regression corpus adds eight raw-control corruptions and one percent-encoded control; each checks API, script-entry JSON/exit status and input immutability. Run the commands below for current measurements. Independent feedback, regression cases and private snapshot measurements have distinct, overlapping scopes; do not pool denominators or infer truth or demand.


Iteration 22 leaves the audit API and all existing consumer regressions unchanged. A separate private copied-queue experiment uses a typed memory model and bounded exhaustive serialization of three-process mixed-operation histories. Neither the copied implementation nor challenge data is part of this release. Queue outcomes do not contribute to audit false-positive or missed-corruption rates. Run the commands below for current synthetic audit results; the historical real snapshot measurements above remain scoped, with no independently labeled real accuracy or demand claim.

Iteration 23 fixes independently reproduced non-JSON constants, lossy metadata decimal comparison, and raw URI backslashes/malformed percent escapes. Before repair, one supplied 89-case corpus measured false positives 0/26 and misses 23/63; a separate 75-case corpus measured false positives 0/18 and misses 14/57, plus one diagnostic mismatch. Neither crashed; previously fixed raw URL controls already passed. These overlapping synthetic corpora are not pooled and do not measure real accuracy or demand. Current results are produced by the commands below.

All JSON decode boundaries now reject bare NaN/Infinity/-Infinity, including unused fields; quoted strings remain valid. Decimal and exponent tokens use standard-library Decimal without binary rounding, preserving unequal large/fractional/overflowing values. Integer, decimal and boolean categories remain distinct; equal decimals with different exponent/trailing-zero spellings match. Unrepresentable decimal exponents return structured JSON diagnostics. Raw URI backslashes and percent signs not followed by two hexadecimal digits are rejected in every component; encoded controls/backslashes remain encoded, never fetched or decoded. Selfcheck retains previous regressions and adds table/capture/manifest/projection constants, exact numeric controls/mutations and URI syntax cases through API and script entry points, with immutable-input assertions.

Iteration 24 retains the audit implementation and every consumer regression. The private workspace independently tests a copied SQLite queue, including BEGIN/COMMIT lock-failure atomicity and same-connection retries; neither the target nor its challenge artifacts are distributed here. Queue results are excluded from audit-accuracy denominators. Run the isolated commands below for current synthetic provenance results. Historical private measurements remain explicitly scoped; no independently labeled real accuracy, factual truth or demand is claimed.

Iteration 24 observed synthetic execution: workspace and an isolated six-file copy both passed all checks, with **0/49 false positives** and **0/131 missed corruptions**. Internal check times were **19.060 seconds** and **21.112 seconds** in single local executions, not latency guarantees. The private snapshot retained 59 sources, 152 evidence records and 68 claims; all **165/165** trusted input hashes matched before/after. A single audit took **0.322 seconds**, verifying 107 quotations and 43 metadata projections while reporting **4 structural errors and 52 warnings**. Real false-positive/miss rates remain unknown without independent labels. Queue challenges are separate from these measurements; no publishing was performed.

Iteration 25 replays two supplied independent corpora unchanged against isolated copies of the current implementation: **89/89** (26 controls, 63 corruptions, seed 24132026) and **94/94** (26 controls, 68 corruptions, seed 18132026), with no false positives, misses or crashes. The latter includes seven real CLI calls. These confirm existing strict JSON, exact numeric and URL fixes, not a new accuracy improvement. Overlapping denominators are not pooled; real accuracy remains unknown.

The release adds `byte_oracle.py`: 48 seeded synthetic cases (12 controls, 36 corruptions, seed 25132026), deriving expected quotation validity by enumerating UTF-8 byte offsets and physical LF starts rather than the auditor's string/regex locator. Paired cases cover LF/CRLF, Unicode/control content, presence/absence of final LF, full multiline quotes, inline excerpts, absent text, displaced locators and offset multiline starts. Every case checks API, in-process script-entry JSON/exit status and input hashes. Selfcheck includes all cases and retains its four real CLI subprocess checks. No new audit implementation change or observed audit defect is claimed. Synthetic integrity checks do not establish demand, truth or real-corpus accuracy.

## Iteration 27: independent feedback boundaries

Two supplied synthetic oracles were replayed unchanged against isolated copies. Before repair, the 92-case corpus (seed 20132026) observed **3/19 false positives**, **28/73 missed corruptions**, and no crashes; the 70-case corpus (seed 28132026) observed **0/20 false positives**, **11/50 missed corruptions**, and no crashes. Bare nonstandard JSON constants already passed rejection on this baseline, so no new constant-decoder repair is claimed. Overlapping denominators are not pooled. Current post-repair measurements are emitted by `python selfcheck.py`; private independent replay logs are not distributed.

JSONL blank records now accept only JSON whitespace (space, TAB, CR between LF boundaries); other Unicode/control whitespace is invalid JSON, not silently skipped. Exact metadata projection compares nested JSON types and values without Python bool/int or integer/decimal coercion. Object order remains irrelevant and equal decimal spellings remain valid. Safe relative aliases resolving to the same registered capture retain verified provenance; traversal restrictions and per-source hash checks still apply.

Canonical locators use ASCII RFC 3986 URI component syntax, not a permissive browser/IRI parser: percent-encode Unicode text and use IDNA for non-ASCII domains. IP literal brackets belong only in authority. Query/fragment may contain `/` and `?`; raw pipes, braces, quotes and other disallowed characters are rejected in all components. Percent encodings remain encoded, with no access or truth certification. Regression checks cover invalid/valid framing in all tables, nested typed projections, path aliases, and URI characters in authority/path/query/fragment, including encoded and delimiter controls. No private captures or account identifiers are included; real snapshot accuracy remains unknown.

The first post-fix isolated selfcheck exceeded its 45-second limit, while workspace checks and both independent corpora passed. The script-entry harness now compiles the immutable CLI script once and executes it in a fresh namespace per case instead of repeatedly loading/compiling it. Every case still executes the real `__main__` guard and asserts JSON/exit status; four real subprocess checks remain. This is in-process entry coverage, not per-case process isolation. No timeout was raised and no cases were removed.

## Iteration 28: release scope

The audit implementation and all consumer regressions are retained. Generate current synthetic provenance measurements with the isolated commands below; false positives and missed corruptions have separate denominators. Historical private snapshot measurements above are not independently labeled accuracy estimates. A private copied-queue challenge checks cross-API/CLI idempotency and payload isolation; neither that target nor its fixtures/logs are included here, and queue outcomes do not enter audit accuracy denominators. This seven-file MIT bundle needs no private data, sibling project or network access. Synthetic provenance checks do not validate demand, factual truth or external exactly-once effects; publishing is not performed by this tool.

## Iteration 29: RFC 3986 IP-literals and ports

Two latest supplied independent corpora passed unchanged against the pre-edit current release: **59/59** (20 controls, 39 corruptions, seed 30132026) and **98/98** (22 controls, 76 corruptions, seed 22132026), with no false positives, misses or crashes. These confirm existing JSONL, typed-projection, path-alias and URI-component repairs, not new accuracy gains. Overlapping denominators are not pooled.

A new 20-case synthetic IP-literal/authority probe observed **3/8 false positives** and **5/12 missed corruptions** before repair. Uppercase IPvFuture prefixes, valid IPvFuture sub-delimiters and a valid port with 5,000 leading zeros were rejected; IPv6 zone/percent suffixes and percent-encoded IPvFuture addresses were accepted. The release now validates RFC 3986 IPv6/IPvFuture syntax directly: IPvFuture `v` is case-insensitive and its address allows unreserved characters, sub-delimiters and colon, not percent encoding. IPv6 zone identifiers, including encoded ones from the separate RFC 6874 extension, are deliberately unsupported under this strict RFC 3986 contract. Leading zeros do not change a port's value; 0–65535 is checked without converting arbitrarily long integers or changing interpreter limits. No DNS, HTTP or reachability check occurs.

Selfcheck retains all consumer regressions and adds these 20 cases with API, in-process script-entry JSON/exit and input-immutability assertions. Four actual CLI subprocess checks remain. Run the isolated commands below for current post-repair measurements. Synthetic integrity cases do not establish real-corpus accuracy, factual truth or demand. Private snapshot counts and unresolved findings above remain separately scoped; no private captures are shipped and no publishing is performed.

The first final workspace check exceeded its 45-second deadline; it is recorded as a failed check, not a pass. A five-audit micro-profile found repeated path resolution on already cached file reads (45 path validations and 50 resolve calls). Reads now reuse only the same audit's existing validated byte cache; fixture hash scans use standard-library directory walking to avoid redundant per-entry stat calls. No cross-audit cache, cases removed or timeout increase; per-case immutable-input comparisons and real CLI checks remain.

## Iteration 30: unchanged audit release

The audit implementation and all consumer regressions are unchanged. The preceding iteration passed **317/317** checks in both the workspace and an isolated release, with synthetic false positives **0/80** and missed corruptions **0/231**. Those are historical bounded measurements, not independently labeled real accuracy or demand. Run the commands below for current results. The private snapshot remains separately scoped: 59 sources, 152 evidence records, 68 claims, 165 files; its preceding audit reported four errors and 52 warnings, and all trusted hashes matched before and after.

A separate private copied-queue experiment examines per-call UTC, process termination, fencing and mixed concurrent histories with an independent oracle. Neither that target nor its inputs or logs are distributed here; queue outcomes never enter audit accuracy denominators. This seven-file MIT release runs without private data or sibling paths. Synthetic provenance fixtures do not certify truth, link accessibility, demand or external exactly-once effects. Publishing is performed externally, not by this tool.

## Independent capture-binding checks

`python provenance_oracle.py --output provenance-results` generates 75 seeded synthetic cases (seed 31132026): 24 complete controls, 42 structural corruptions and 9 unverified-provenance warnings. Different captures deliberately share the entire quoted excerpt but differ in surrounding bytes. Cases cover capture deletion/tampering/substitution, derived-file and source substitution, newline conversion, safe path aliases, license labels, source-level Git blob hashes and metadata line presence. Unregistered sibling metadata, unsupported encoding and unreproduced web extraction remain warning-only and incomplete; missed warnings are reported separately from structural errors. Every case checks API, in-process script entry JSON/exit status and input immutability; selfcheck retains four actual subprocess checks.

Coordinated changes to a capture, derived bytes and the registered local hash are complete structural controls, not proof of authenticity. An external pre-change baseline must independently detect both changed files. This distinction prevents local integrity checks from being presented as source identity or truth certification. Measurements emitted by selfcheck keep false positives and missed corruptions separate; synthetic results do not validate real accuracy or demand.

Two latest supplied independent corpora passed unchanged before this addition: 64/64 (25 controls, 39 corruptions, seed 34132026) and 119/119 (37 controls, 82 corruptions, seed 24132026), with no false positives, misses or crashes. They confirm the existing IPvFuture repairs rather than new implementation fixes. Their overlapping denominators are not pooled. The standalone MIT release now contains eight files and requires no private data or sibling paths. Current measurements are generated by the commands below; the private snapshot measurements above retain their stated historical scope.

The first verification passed all 353 workspace checks but the isolated default selfcheck reached its 45-second deadline. A five-audit small-input profile attributed 0.031 seconds to 70 path validations and 0.026 seconds to 75 resolves. Validated safe paths are now cached only within one read-only audit, never across audits; the byte oracle reuses its post-audit snapshot instead of scanning it twice. No cases, input-immutability assertions or deadlines are removed. Current results require a fresh successful execution, not the timed-out check.


## Iteration 32: historical release scope

The audit implementation and all consumer-visible regressions remain unchanged in this iteration. Run the isolated commands below to obtain current synthetic measurements, with false positives and missed corruptions reported separately. The previous execution passed 353/353 checks in both the workspace and an isolated release, with false positives 0/92 and missed corruptions 0/255; those are historical synthetic results, not real-corpus accuracy or demand evidence. The private 59-source, 152-evidence, 68-claim snapshot still requires independent human labels.

A separate private copied-queue challenge examines failed SQLite COMMIT, deadline resampling and multi-row reclaim rollback. That target, its inputs and logs are excluded from this eight-file MIT bundle and from all audit accuracy denominators. This directory remains self-contained with synthetic provenance fixtures only; no private captures, account identifiers, workstation paths or sibling dependencies are required. At-least-once queue behavior does not imply exactly-once external side effects, and synthetic integrity checks do not certify factual truth or demand.

## Current release scope

Two independent feedback corpora reproduced consumer-visible misses before repair: 141 cases (46 controls, 95 corruptions, seed 26132026) with 0/46 false positives and 9/95 misses; 67 cases (29 controls, 38 corruptions, seed 36132026) with 0/29 false positives and 7/38 misses. Neither crashed. Metadata now requires an explicit `line: null`; absence is not null. Registered Git blob integrity is checked per source, even when evidence quotes the raw capture, uses a safe alias, or never references that source. Decoded captures are cached only within an audit; each source retains its own hash comparison.

The synthetic capture oracle adds 39 cases (13 recipes in three groups) for these boundaries, including unsupported encoding warnings and invalid/missing base64 content errors. Existing consumer regressions remain. Run the commands below for current measurements; overlapping corpora are not pooled. Real snapshot scope remains 59 sources, 152 evidence records, 68 claims and 165 files, without independent human accuracy labels. This eight-file MIT bundle contains synthetic fixtures only, no private captures or sibling dependencies. Integrity does not certify truth, source identity, link accessibility or demand; the tool does not publish.

## Current verification scope

The audit implementation and all existing consumer regressions are retained. The preceding execution passed 392/392 checks in both the workspace and an isolated release, with synthetic false positives 0/104 and missed corruptions 0/282. These are historical bounded synthetic results, not real accuracy or demand evidence. Run the commands below for current measurements. The private snapshot remains separately scoped: 59 sources, 152 evidence records, 68 claims, 165 files; its preceding audit reported four errors and 52 warnings, with all trusted hashes matching before and after. Real false-positive and miss rates remain unknown without independent labels.

A separate private copied-queue experiment examines SQLite VM cancellation, rollback, same-connection retries, real process termination and concurrent histories with an independent memory oracle. The target and challenge inputs/logs are excluded from this eight-file MIT bundle and from audit accuracy denominators. Passing exercised cases does not imply arbitrary-failure recovery, factual truth, demand or exactly-once external effects. This directory remains self-contained and does not publish.

## Capture structure boundary coverage

The latest independent feedback was replayed unchanged against the current baseline: 76/76 cases (25 controls, 51 corruptions, seed 38132026) and 165/165 (58 controls, 107 corruptions, seed 28132026), with no false positives, misses, diagnostic mismatches or crashes; 20 actual CLI calls agreed. These confirm existing fixes, not new accuracy improvements. The corpora overlap other checks and must not be pooled.

The capture oracle now adds 24 synthetic cases crossing derived/raw/safe-alias/unreferenced modes with unsupported, absent or array-valued encoding, truncated/duplicate-member JSON, and array-valued base64 content. Unsupported encoding must remain warning-only and incomplete; malformed JSON/content must be a structural error even without evidence references. Every case compares API and in-process script-entry JSON/exit status and input hashes; the four existing real CLI subprocess checks remain. Run the commands below for current measurements. Private snapshot measurements remain separately scoped above; real accuracy, authenticity, factual truth and demand are not certified.

## Current standalone verification

The audit API and every existing consumer regression are unchanged. The preceding execution passed 416/416 synthetic checks in both the workspace and an isolated release: false positives 0/104, missed corruptions 0/306. These are historical bounded integrity measurements, not real-corpus accuracy or demand. Current counts and separate denominators are emitted by `python selfcheck.py`. The private snapshot remains scoped to 59 sources, 152 evidence records, 68 claims and 165 files, without independent human labels.

A separate private copied-queue challenge exercises hot rollback-journal recovery after dirty-page spill and real process termination, including concurrent reopening and an independent state oracle. Its target, inputs and logs are excluded from this eight-file MIT release and audit accuracy denominators. No arbitrary-failure, power-loss, truth, source-identity or external exactly-once guarantee follows. This bundle needs no private data or sibling paths and performs no publishing.

## Strict base64 transport wrapping

Independent feedback reproduced eight accepted corruptions in a 58-case corpus (seed 30132026): false positives 0/14, missed corruptions 8/44, crashes 0 before repair. Unicode whitespace splitting silently erased non-ASCII characters from captured base64. A separate 76-case oracle (seed 42132026; 29 controls, 47 corruptions) already passed; overlapping denominators must not be pooled.

Capture decoding now requires ASCII and removes only transport SP, HT, CR and LF before strict base64 validation. Non-ASCII characters, vertical tab and form feed produce `invalid_capture`; LF/CRLF wrapping remains valid. The synthetic capture oracle adds 56 API/script-entry/input-immutability cases crossing four supported wrappers and ten invalid separators with derived/raw/safe-alias/unreferenced sources. Every existing regression and four real CLI subprocess checks remain. Run `python selfcheck.py` for current separate false-positive/miss denominators. Real-corpus accuracy and source authenticity remain unknown; synthetic cases establish neither factual truth nor demand.

The first isolated default selfcheck reached the existing 45-second deadline after the workspace check passed. A one-case profile attributed 0.068 of 0.132 seconds to two file-hash snapshots. Selfcheck now runs its three independent oracle scripts concurrently in separate processes and disjoint directories, retaining all API/script-entry, real CLI and input-hash assertions and complete per-oracle logs. The overall verification deadline is unchanged; single-run timings are not performance guarantees.

## Safe web-path aliases

Independent replay of the latest 84-case corpus (seed 44132026) confirmed three safe web aliases wrongly returned `invalid_locator`: leading `./`, repeated slashes and an interior `./`. The 25 complete controls and 43 corruptions passed; the three failures belonged to the 16 warning-only cases, not the complete-control false-positive denominator. A separate 104-case corpus (seed 34132026; 23 complete, 78 corrupt, 3 warning-only) already passed. These overlapping synthetic corpora are not pooled or presented as real accuracy.

Locator labels now classify root-relative POSIX path components consistently with capture binding. The capture oracle adds 16 cases crossing plain/leading-dot/double-slash/interior-dot paths with exact quotation, altered quotation, same-text source substitution and incorrect locator label. Exact web quotes remain warning-only (`ok=true, complete=false`): HTML extraction is still not independently reproduced. Existing path safety, exact-byte quotation and source-binding checks remain. Every added case checks API, script-entry JSON/exit status and input immutability; four existing real subprocess checks remain. Generate current measurements with the isolated commands below.

## Isolated quick start

Python 3.10+; no dependencies. Copy this directory's contents into an otherwise empty directory. All commands below work without private data or sibling paths:

```console
python fixtures.py example
python project.py audit example
python selfcheck.py
python selfcheck.py --output check-results
python -m py_compile project.py selfcheck.py fixtures.py
python adversarial.py --output independent-results
python byte_oracle.py --output byte-results
python provenance_oracle.py --output provenance-results
```

`example` and `check-results` must not exist beforehand. `fixtures.py` is the small synthetic provenance fixture generator distributed with the release. Default selfcheck uses and removes a temporary directory. `--output` retains each separate case and its complete report, CLI logs, manifest checks, and `measurements.json`.

For your own local corpus:

```console
python project.py audit corpus
python project.py verify-inputs corpus trusted-hashes.json
```

The hash manifest is a JSON object mapping corpus-relative POSIX file paths to lowercase SHA-256 digests. Keep the trusted copy separately. `audit` reads an optional manifest only if it is inside its own root; it never searches parent directories.

## API and schema

```python
from pathlib import Path
from project import audit
report = audit(Path('example'))
```

Corpus tables are UTF-8 JSONL objects, separated by LF (CRLF is also accepted). Literal Unicode line/paragraph separators inside JSON strings do not delimit records:

| Table | Required integrity fields |
| --- | --- |
| sources.jsonl | source_id, canonical_locator, raw_file, sha256 |
| evidence.jsonl | evidence_id, source_id, evidence_type, local_path, locator, line, quote |
| claims.jsonl | claim_id, evidence_ids, source_ids |

IDs must be nonempty and unique within each table. References must resolve; a claim's declared sources must equal the sources of its referenced evidence. `evidence_type` must be a nonblank string; malformed or missing values are structural errors, while unknown nonblank kinds remain unverified warnings. Absolute file paths, traversal, backslashes, colon-containing file paths, NUL, Unicode surrogate code points and symlinks leaving the root are rejected. Input is never executed or interpreted as instructions.

JSON objects must not contain duplicate member names at any nesting level, even if their values match or names use different escape spellings. Names are compared after JSON escape decoding; no Unicode normalization is applied. Reusing a name in distinct objects remains valid.

Bare NaN/Infinity/-Infinity are invalid JSON. Decimal/exponent tokens are compared without binary floating-point rounding; integer versus decimal and boolean versus integer remain distinct. JSON number spelling is not a byte quotation: mathematically equal decimals may use different trailing zeros or exponents.

For `direct_quote`, use a positive one-based `line` and `filename:Lstart` or `filename:Lstart-Lend`. Lines are delimited only by LF, retaining CRLF bytes; standalone CR and Unicode/control separators are line content, not new lines. Empty files have no lines, and a trailing LF does not create another empty line. Exact excerpts of an anchored line are supported. Quotes crossing LF must start at the beginning of the anchored line; single-line excerpts (including standalone CR) may start within it. Whitespace, Unicode and newline bytes are never normalized. Filename labels must match the local file; compatibility labels are `LICENSE` / `LICENSE.md` for `LICENSE.txt`, and `extracted text` for `derived/web/*.txt`.

Captured documents at `raw/projects/NAME/readme.json` or `license.json` contain `response.encoding = base64` and `response.content`. Base64 must be ASCII; only SP, HT, CR and LF transport whitespace may be removed before strict decoding. Their derived paths are respectively `derived/projects/NAME/README.md` and `LICENSE.txt`. Decoded bytes must match the derived file. Optional `git_blob_sha` is checked per registered source using Git blob hashing, independent of evidence representation or reference presence. Unsupported encoding keeps the audit incomplete; invalid base64 is an error. Distinct captures with the same quoted text cannot be substituted merely because the quote still matches.

`data_point` with locator `GitHub repository metadata` checks the four-field JSON projection `archived`, `full_name`, `id`, `license_spdx_api` against `response` in the local capture; `line` must be present and explicitly null. To verify provenance, register that metadata file itself as a source's `raw_file` with its SHA-256 and reference that source. Sibling metadata has only a directory mapping, not a registered content binding: projection can match, but `provenance_unverified` keeps `complete=false`. A different source directory is rejected as `source_substitution`. Other computations and evidence types remain explicitly unverified warnings.

Output includes `counts`, `issue_counts`, and `issues` with code/severity/location/detail. `ok` means no structural errors; `complete` additionally means no unverified warnings. CLI emits JSON and exits 0 for no errors, 1 for errors. Neither success field certifies claim truth. `truth_certified` and `network_accessed` are always false.

## Verification design

Selfcheck creates a fresh independent corpus for every mutation. It requires the expected diagnostic code rather than merely an error exit. Cases cover deletion of captures, derived documents and all three tables; altered quotations; newline conversion/insertion/mismatch; invalid locators; duplicate identifiers and references; source/file/capture substitution despite matching text; captured-byte tampering; missing references; claim/source disagreement; path escape; malformed records and metadata corruption. Controls cover unchanged input, exact multi-line quotations, matching CRLF captures, inline excerpts, unreachable URL syntax and harmless JSON formatting. A semantically false claim with valid quotations remains structurally valid, with `truth_certified=false`. Audit and trusted-manifest CLI success/error JSON and exit status are checked separately.

`measurements.json` reports false positives and missed corruptions separately, with control/corruption denominators. It also records input immutability per case. Run the commands above to generate measurements on your machine; the private corpus is neither required nor included.

The scope differs from file/line or symbol citation resolution: this tool checks the captured-byte hash, supported capture-to-derived binding, exact anchored excerpt and claim reference chain. That is still not semantic entailment or evidence of a new market need.

## Limitations

- Hashes detect differences against a trusted baseline, not authenticity. Coordinated changes to data and an unsigned manifest can evade detection.
- Web capture-to-extracted-text mapping is checked, but HTML extraction is not reproduced; this yields `provenance_unverified` warnings.
- Unknown computed statistics are not recomputed; warnings keep `complete` false.
- No semantic entailment, context, author identity, legal interpretation, demand validation, or factual truth assessment.
- URL syntax, including explicit port syntax/range (0–65535), is checked offline. Raw C0/DEL, whitespace, backslashes and malformed percent triplets are rejected before parsing; percent-encoded controls and backslashes are not decoded. Link accessibility is neither tested nor evidence of truth.
- No real-corpus false-positive or miss rate is available without independently labeled ground truth.

License: MIT; see LICENSE.
