"""Independent hostile-input oracle: no dependency on the main fixture generator."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

if __package__:
    from .project import audit, verify_inputs
else:
    from project import audit, verify_inputs


CASES = {
    'pristine': None,
    'nul-source-path': 'unsafe_path',
    'nul-evidence-path': 'unsafe_path',
    'surrogate-path': 'unsafe_path',
    'oversized-start': 'invalid_locator',
    'oversized-end': 'invalid_locator',
    'aliased-blob-hash': 'blob_hash_mismatch',
    'nul-manifest-path': 'unsafe_path',
}


def build(root: Path, case: str):
    root.mkdir(parents=True, exist_ok=False)
    content = b'Header\nIndependent quote.\n'
    raw = 'raw/projects/oracle/readme.json'
    local = 'derived/projects/oracle/README.md'
    capture = json.dumps({'response': {'encoding': 'base64', 'content': base64.b64encode(content).decode()}}).encode()
    for name, data in ((raw, capture), (local, content)):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    blob = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
    source = dict(source_id='oracle', canonical_locator='https://example.invalid/oracle', raw_file=raw,
                  sha256=hashlib.sha256(capture).hexdigest(), git_blob_sha=blob)
    evidence = dict(evidence_id='quote', source_id='oracle', evidence_type='direct_quote', local_path=local,
                    locator='README.md:L2', line=2, quote='Independent quote.')
    sources, quotes = [source], [evidence]
    claim = dict(claim_id='claim', evidence_ids=['quote'], source_ids=['oracle'])
    if case == 'nul-source-path':
        source['raw_file'] = 'raw/invalid\0.json'
    elif case == 'nul-evidence-path':
        evidence['local_path'] = 'derived/invalid\0.md'
    elif case == 'surrogate-path':
        evidence['local_path'] = 'derived/invalid\ud800.md'
    elif case == 'oversized-start':
        evidence['locator'] = 'README.md:L' + '9' * 5000
    elif case == 'oversized-end':
        evidence['locator'] = 'README.md:L2-L' + '9' * 5000
    elif case == 'aliased-blob-hash':
        sources.append(dict(source, source_id='alias', git_blob_sha='0' * 40))
        quotes.append(dict(evidence, evidence_id='alias-quote', source_id='alias'))
        claim.update(evidence_ids=['quote', 'alias-quote'], source_ids=['oracle', 'alias'])
    elif case not in ('pristine', 'nul-manifest-path'):
        raise ValueError(case)
    for name, rows in (('sources', sources), ('evidence', quotes), ('claims', [claim])):
        (root / (name + '.jsonl')).write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    if case == 'nul-manifest-path':
        (root / 'input_hashes.json').write_text(json.dumps({'invalid\0': '0' * 64}), encoding='utf-8')


def snapshot(root: Path):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file()}


def run(output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    outcomes, false_positives, missed = [], [], []
    cli = Path(__file__).with_name('project.py')
    for case, expected in CASES.items():
        root = output / case
        build(root, case)
        before = snapshot(root)
        outcome = dict(case=case, expected_code=expected)
        try:
            report = audit(root)
            valid = (report['ok'] and report['complete']) if expected is None else (
                not report['ok'] and report['issue_counts'].get(expected, 0) > 0)
            outcome['api_passed'] = bool(valid and report['truth_certified'] is False and report['network_accessed'] is False)
            (output / (case + '.json')).write_text(json.dumps(report, indent=2), encoding='utf-8')
        except Exception as error:
            outcome.update(api_passed=False, exception=type(error).__name__, detail=str(error))
        args = [sys.executable, str(cli), 'audit', str(root)]
        completed = subprocess.run(args, capture_output=True, text=True, encoding='utf-8', timeout=5)
        (output / (case + '.log')).write_text(completed.stdout + completed.stderr, encoding='utf-8')
        try:
            report = json.loads(completed.stdout)
            outcome['cli_passed'] = completed.returncode == (0 if expected is None else 1) and (
                report['ok'] if expected is None else report['issue_counts'].get(expected, 0) > 0)
        except ValueError:
            outcome['cli_passed'] = False
        if case == 'nul-manifest-path':
            try:
                report = verify_inputs(root, root / 'input_hashes.json')
                outcome['manifest_api_passed'] = not report['ok'] and any(x['code'] == expected for x in report['issues'])
            except Exception as error:
                outcome.update(manifest_api_passed=False, manifest_exception=type(error).__name__)
            completed = subprocess.run([sys.executable, str(cli), 'verify-inputs', str(root), str(root / 'input_hashes.json')],
                                       capture_output=True, text=True, encoding='utf-8', timeout=5)
            (output / 'manifest-cli.log').write_text(completed.stdout + completed.stderr, encoding='utf-8')
            try:
                report = json.loads(completed.stdout)
                outcome['manifest_cli_passed'] = completed.returncode == 1 and any(x['code'] == expected for x in report['issues'])
            except ValueError:
                outcome['manifest_cli_passed'] = False
        outcome['input_unchanged'] = before == snapshot(root)
        outcome['passed'] = all(value for key, value in outcome.items() if key.endswith('_passed')) and outcome['input_unchanged']
        if not outcome['passed']:
            (false_positives if expected is None else missed).append(case)
        outcomes.append(outcome)
    result = dict(scope='independent synthetic hostile-input oracle; not real-corpus accuracy',
                  ok=all(x['passed'] for x in outcomes), controls=1, corruptions=len(CASES) - 1,
                  false_positives=false_positives, missed_corruptions=missed, checks=outcomes)
    (output / 'measurements.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    result = run(parser.parse_args().output)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['ok'] else 1)
