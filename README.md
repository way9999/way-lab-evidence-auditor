# Evidence Auditor

Offline, standard-library-only source/evidence/claim integrity audit. No HTTP requests, package installation, model calls, or truth certification.

## State and measured scope

Working offline implementation; the private copied snapshot and synthetic mutation checks have executed successfully as checks, not as truth certification. The snapshot audit itself reports structural errors, as detailed below. The bundle requires only Python's standard library and the files in this directory; no private captures are distributed.

Measured private scope: one copied research snapshot, 59 sources, 152 evidence records, 68 claims and 165 files read. The initial run verified 107 direct quotes and 43 metadata projections in 0.721 seconds. All 165 trusted input hashes matched before and after audit. Findings: 1 metadata projection mismatch, 3 repeated evidence references, 7 unverified-provenance warnings and 1 unsupported-computation warning. The mismatch involved the display string `Unknown` versus a missing license object projected as null; this tool intentionally performs exact projection, not display normalization. Audit `ok` was false. No independently labeled real-corpus false-positive or miss rate is available.

Final expanded synthetic measurement: **50/50 checks passed**, comprising 7 controls, 37 corruptions and 6 CLI/manifest checks; **0/7 false positives**, **0/37 missed corruptions**, 12.089 seconds internally measured. The final snapshot audit took 1.153 seconds with unchanged finding counts and matching input hashes before and after. Cases include captured-file substitution, missing source/claim tables, repeated references, matching CRLF captures, inline excerpts, and a semantically false claim with structurally valid citations. Measurements are single executions, not performance benchmarks. Synthetic fixtures validate integrity invariants, not demand or factual accuracy.

Iteration 7 adds an independent synthetic oracle with 1 control and 7 corruptions, separate from the original fixture generator. Its pre-fix execution observed NUL-path and oversized-locator exceptions, failure to classify surrogate paths as unsafe, and a missed Git blob hash mismatch when distinct source records shared a capture. The implementation now rejects NUL/surrogate paths, reports integer conversion limits as invalid locators, and scopes binding caches by source record and evidence kind. Selfcheck runs this oracle through both the API and real CLI, including malformed trusted-manifest paths, and includes it in separate false-positive/missed-corruption totals. These synthetic cases do not establish real-corpus accuracy or demand. Historical measurements above remain scoped to the earlier corpus; run selfcheck for current totals.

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

Corpus tables are UTF-8 JSONL objects:

| Table | Required integrity fields |
| --- | --- |
| sources.jsonl | source_id, canonical_locator, raw_file, sha256 |
| evidence.jsonl | evidence_id, source_id, evidence_type, local_path, locator, line, quote |
| claims.jsonl | claim_id, evidence_ids, source_ids |

IDs must be nonempty and unique within each table. References must resolve; a claim's declared sources must equal the sources of its referenced evidence. Absolute file paths, traversal, backslashes, colon-containing file paths, NUL, Unicode surrogate code points and symlinks leaving the root are rejected. Input is never executed or interpreted as instructions.

For `direct_quote`, use a positive one-based `line` and `filename:Lstart` or `filename:Lstart-Lend`. Exact excerpts of an anchored line are supported. Multi-line quotes preserve newline bytes after UTF-8 decoding; whitespace and Unicode are never normalized. Filename labels must match the local file; compatibility labels are `LICENSE` / `LICENSE.md` for `LICENSE.txt`, and `extracted text` for `derived/web/*.txt`.

Captured documents at `raw/projects/NAME/readme.json` or `license.json` contain `response.encoding = base64` and `response.content`. Their derived paths are respectively `derived/projects/NAME/README.md` and `LICENSE.txt`. Decoded bytes must match the derived file; optional `git_blob_sha` is checked using Git blob hashing. The synthetic generator shows this format. Distinct captures with the same quoted text cannot be substituted merely because the quote still matches.

`data_point` with locator `GitHub repository metadata` checks the four-field JSON projection `archived`, `full_name`, `id`, `license_spdx_api` against `response` in the same source directory's `metadata.json`; `line` must be null. Other computations and evidence types are explicitly unverified warnings, not treated as exact quotations.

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
- URL syntax is checked offline. Link accessibility is neither tested nor evidence of truth.
- No real-corpus false-positive or miss rate is available without independently labeled ground truth.

License: MIT; see LICENSE.
