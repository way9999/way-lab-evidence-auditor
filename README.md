# Evidence Auditor

Offline, standard-library-only source/evidence/claim integrity audit. No HTTP requests, package installation, model calls, or truth certification.

## State and measured scope

Working offline implementation; the private copied snapshot and synthetic mutation checks have executed successfully as checks, not as truth certification. The snapshot audit itself reports structural errors, as detailed below. The bundle requires only Python's standard library and the files in this directory; no private captures are distributed.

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

## Isolated quick start

Python 3.10+; no dependencies. Copy this directory's contents into an otherwise empty directory. All commands below work without private data or sibling paths:

```console
python fixtures.py example
python project.py audit example
python selfcheck.py
python selfcheck.py --output check-results
python -m py_compile project.py selfcheck.py fixtures.py
python adversarial.py --output independent-results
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

For `direct_quote`, use a positive one-based `line` and `filename:Lstart` or `filename:Lstart-Lend`. Exact excerpts of an anchored line are supported. Quotes crossing LF or CRLF must start at the beginning of the anchored line; a single-line excerpt may start within it. Multi-line quotes preserve newline bytes after UTF-8 decoding; whitespace and Unicode are never normalized. Filename labels must match the local file; compatibility labels are `LICENSE` / `LICENSE.md` for `LICENSE.txt`, and `extracted text` for `derived/web/*.txt`.

Captured documents at `raw/projects/NAME/readme.json` or `license.json` contain `response.encoding = base64` and `response.content`. Their derived paths are respectively `derived/projects/NAME/README.md` and `LICENSE.txt`. Decoded bytes must match the derived file; optional `git_blob_sha` is checked using Git blob hashing. The synthetic generator shows this format. Distinct captures with the same quoted text cannot be substituted merely because the quote still matches.

`data_point` with locator `GitHub repository metadata` checks the four-field JSON projection `archived`, `full_name`, `id`, `license_spdx_api` against `response` in the local capture; `line` must be null. To verify its provenance, register that metadata file itself as a source's `raw_file` with its SHA-256 and reference that source. A sibling `metadata.json` in another capture's source directory has only a directory mapping, not a registered content binding: projection can match, but `provenance_unverified` keeps `complete=false`. A different source directory is rejected as `source_substitution`. Other computations and evidence types remain explicitly unverified warnings.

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
- URL syntax, including explicit port syntax/range (0–65535), is checked offline. Link accessibility is neither tested nor evidence of truth.
- No real-corpus false-positive or miss rate is available without independently labeled ground truth.

License: MIT; see LICENSE.
