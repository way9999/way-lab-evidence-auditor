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
    'json-unicode-line-separator': None,
    'json-unicode-paragraph-separator': None,
    'jsonl-crlf': None,
    'metadata-registered': None,
    'metadata-unbound': 'provenance_unverified',
    'metadata-substitution': 'provenance_unverified',
    'metadata-hash-mismatch': 'hash_mismatch',
    'metadata-cross-source': 'source_substitution',
    'json-unicode-next-line': None,
    'multiline-full-lf': None,
    'multiline-full-crlf': None,
    'multiline-offset-lf': 'quote_mismatch',
    'multiline-offset-crlf': 'quote_mismatch',
    'url-port-text': 'invalid_source_locator',
    'url-port-negative': 'invalid_source_locator',
    'url-port-overflow': 'invalid_source_locator',
    'url-port-http': None,
    'url-port-zero': None,
    'url-port-max': None,
    'url-port-ipv6': None,
    'evidence-type-array': 'invalid_evidence_type',
    'evidence-type-object': 'invalid_evidence_type',
    'evidence-type-null': 'invalid_evidence_type',
    'evidence-type-number': 'invalid_evidence_type',
    'evidence-type-boolean': 'invalid_evidence_type',
    'evidence-type-blank': 'invalid_evidence_type',
    'evidence-type-missing': 'invalid_evidence_type',
    'evidence-type-unknown': 'unsupported_evidence_type',
}
WARNING_CASES = {'metadata-unbound', 'metadata-substitution', 'evidence-type-unknown'}


def build(root: Path, case: str):
    root.mkdir(parents=True, exist_ok=False)
    content = b'Header\nIndependent quote.\n'
    if case.startswith('multiline-'):
        content = b'Header\nPrefix Independent quote.\nFinal line.\n'
        if case.endswith('crlf'):
            content = content.replace(b'\n', b'\r\n')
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
    if case.startswith('multiline-'):
        newline = '\r\n' if case.endswith('crlf') else '\n'
        prefix = 'Prefix ' if case.startswith('multiline-full-') else ''
        evidence.update(locator='README.md:L2-L3', quote=prefix + 'Independent quote.' + newline + 'Final line.')
    elif case.startswith('url-port-'):
        endpoint = {'text': 'example.invalid:not-a-port', 'negative': 'example.invalid:-1',
                    'overflow': 'example.invalid:65536', 'http': 'example.invalid:80',
                    'zero': 'example.invalid:0', 'max': 'example.invalid:65535',
                    'ipv6': '[2001:db8::1]:443'}[case.removeprefix('url-port-')]
        source['canonical_locator'] = 'https://' + endpoint + '/oracle'
    if case.startswith('evidence-type-'):
        value = {'array': [], 'object': {}, 'null': None, 'number': 1, 'boolean': True,
                 'blank': ' ', 'missing': None, 'unknown': 'unrecognized-kind'}[case.removeprefix('evidence-type-')]
        evidence['evidence_type'] = value
        if case == 'evidence-type-missing':
            del evidence['evidence_type']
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
    elif case.startswith('json-unicode-'):
        separator = {'json-unicode-line-separator': '\u2028', 'json-unicode-paragraph-separator': '\u2029',
                     'json-unicode-next-line': '\u0085'}[case]
        source['source_id'] += separator + 'source'
        evidence.update(evidence_id='quote' + separator + 'evidence', source_id=source['source_id'])
        claim.update(claim_id='claim' + separator + 'id', claim='Text' + separator + 'inside JSON',
                     evidence_ids=[evidence['evidence_id']], source_ids=[source['source_id']])
    elif case.startswith('metadata-'):
        local = 'raw/projects/oracle/metadata.json'
        metadata = dict(id=17, full_name='synthetic/oracle', archived=False, license={'spdx_id': 'MIT'})
        path = root / local
        path.write_text(json.dumps({'response': metadata}), encoding='utf-8')
        registered = case in ('metadata-registered', 'metadata-hash-mismatch')
        if registered:
            sources.append(dict(source_id='metadata-source', canonical_locator='https://example.invalid/oracle',
                                raw_file=local, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        if case in ('metadata-substitution', 'metadata-hash-mismatch'):
            metadata.update(id=99, full_name='synthetic/unrelated', archived=True)
            path.write_text(json.dumps({'response': metadata}), encoding='utf-8')
        quotes.append(dict(evidence_id='metadata', source_id='metadata-source' if registered else 'oracle',
                           evidence_type='data_point', local_path=local, locator='GitHub repository metadata',
                           line=None, quote=json.dumps(dict(id=metadata['id'], full_name=metadata['full_name'],
                                                           archived=metadata['archived'], license_spdx_api='MIT'))))
        claim['evidence_ids'].append('metadata')
        if registered:
            claim['source_ids'].append('metadata-source')
        if case == 'metadata-cross-source':
            other = root / 'raw/projects/unrelated/metadata.json'
            other.parent.mkdir(parents=True)
            other.write_bytes(path.read_bytes())
            quotes[-1]['local_path'] = 'raw/projects/unrelated/metadata.json'
    elif case not in ('pristine', 'nul-manifest-path', 'jsonl-crlf') and not case.startswith(('multiline-', 'url-port-', 'evidence-type-')):
        raise ValueError(case)
    for name, rows in (('sources', sources), ('evidence', quotes), ('claims', [claim])):
        newline = '\r\n' if case == 'jsonl-crlf' else '\n'
        (root / (name + '.jsonl')).write_bytes(''.join(
            json.dumps(row, ensure_ascii=not case.startswith('json-unicode-')) + newline for row in rows).encode('utf-8'))
    if case == 'nul-manifest-path':
        (root / 'input_hashes.json').write_text(json.dumps({'invalid\0': '0' * 64}), encoding='utf-8')


def snapshot(root: Path):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file()}


def matches(report: dict, case: str, expected: str | None) -> bool:
    if report['truth_certified'] is not False or report['network_accessed'] is not False:
        return False
    if expected is None:
        return report['ok'] and report['complete']
    return (report['ok'] == (case in WARNING_CASES) and not report['complete']
            and report['issue_counts'].get(expected, 0) > 0)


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
            valid = matches(report, case, expected)
            outcome['api_passed'] = valid
            (output / (case + '.json')).write_text(json.dumps(report, indent=2), encoding='utf-8')
        except Exception as error:
            outcome.update(api_passed=False, exception=type(error).__name__, detail=str(error))
        args = [sys.executable, str(cli), 'audit', str(root)]
        completed = subprocess.run(args, capture_output=True, text=True, encoding='utf-8', timeout=5)
        (output / (case + '.log')).write_text(completed.stdout + completed.stderr, encoding='utf-8')
        try:
            report = json.loads(completed.stdout)
            outcome['cli_passed'] = completed.returncode == (0 if expected is None or case in WARNING_CASES else 1) and matches(report, case, expected)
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
                  ok=all(x['passed'] for x in outcomes), controls=sum(code is None for code in CASES.values()),
                  corruptions=sum(code is not None for code in CASES.values()),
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
